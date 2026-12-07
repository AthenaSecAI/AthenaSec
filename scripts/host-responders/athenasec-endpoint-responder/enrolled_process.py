"""Linux process identity, observation and bounded termination for enrolled assets."""

import os
import select
import signal
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    uid: int
    login_uid: int
    start_ticks: int
    executable_device: int
    executable_inode: int
    boot_id: str


class ProcessGone(LookupError):
    pass


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _proc_stat(directory):
    raw = Path(directory, "stat").read_text()
    end = raw.rfind(")")
    if end < 0:
        raise ValueError("Malformed procfs identity")
    fields = raw[end + 2:].split()
    if len(fields) < 20:
        raise ValueError("Incomplete procfs identity")
    return fields[0], int(fields[19])


def observe(pid):
    if type(pid) is not int or not 2 <= pid <= 4194304:
        raise ValueError("Invalid Linux process ID")
    current_boot = boot_id()
    directory = Path("/proc", str(pid))
    try:
        before = _proc_stat(directory)
        if before[0] in {"Z", "X", "x"}:
            raise ProcessGone()
        status = Path(directory, "status").read_text().splitlines()
        ownership, = [line.split()[1:] for line in status if line.startswith("Uid:")]
        if len(ownership) != 4 or len(set(ownership)) != 1:
            raise PermissionError("Elevated or switching process credentials")
        uid = int(ownership[0])
        login_uid = int(Path(directory, "loginuid").read_text())
        executable = Path(directory, "exe").stat()
        after = _proc_stat(directory)
    except FileNotFoundError as exc:
        # A missing executable can also mean a kernel thread; only report gone
        # if a fresh stat cannot find a live process.
        try:
            state, _ = _proc_stat(directory)
        except FileNotFoundError:
            raise ProcessGone() from None
        if state in {"Z", "X", "x"}:
            raise ProcessGone() from None
        raise PermissionError("Process executable or identity is unavailable") from exc
    if before[1] != after[1] or after[0] in {"Z", "X", "x"} or boot_id() != current_boot:
        raise PermissionError("Process changed during observation")
    return ProcessIdentity(pid, uid, login_uid, after[1], executable.st_dev, executable.st_ino, current_boot)


def _exited(fd):
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(0))


def terminate(expected, *, allowed_uids, protected_uids, observed_at, max_age=120):
    age = time.time() - observed_at
    if not 0 <= age <= max_age:
        raise PermissionError("Process evidence is stale")
    if (expected.uid < 1000 or expected.uid not in allowed_uids or expected.uid in protected_uids
            or expected.login_uid != expected.uid or expected.pid in {1, os.getpid(), os.getppid()}):
        raise PermissionError("Protected process or ownership outside enrollment scope")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("Linux pidfd signaling is required")
    fd = os.pidfd_open(expected.pid)
    try:
        if _exited(fd) or observe(expected.pid) != expected or _exited(fd):
            raise PermissionError("Process identity changed before termination")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    finally:
        os.close(fd)


def verify_terminated(expected):
    """Observe whether the original process instance is absent or dead."""
    if boot_id() != expected.boot_id:
        return "BOOT_CHANGED"
    try:
        _, start = _proc_stat(Path("/proc", str(expected.pid)))
        state, actual_start = _proc_stat(Path("/proc", str(expected.pid)))
    except FileNotFoundError:
        return "ABSENT"
    if start != actual_start:
        raise RuntimeError("Process changed during verification")
    if actual_start != expected.start_ticks:
        return "PID_REUSED"
    return "EXITED" if state in {"Z", "X", "x"} else "STILL_PRESENT"
