"""Reversible suspension of a verified local systemd logind session."""

import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from enrolled_process import boot_id


@dataclass(frozen=True)
class SessionIdentity:
    session_id: str
    uid: int
    scope: str
    control_group: str
    cgroup_device: int
    cgroup_inode: int
    leader_pid: int
    created_monotonic_usec: int
    boot_id: str


_FIELDS = ("Id", "User", "Leader", "Scope", "Remote", "Class", "TimestampMonotonic")
_CGROUP_ROOT = Path("/sys/fs/cgroup")


def _command(*argv):
    return subprocess.run(argv, check=True, text=True, capture_output=True, timeout=8).stdout


def _values(output):
    values = dict(line.split("=", 1) for line in output.splitlines() if line)
    return values


def observe_session(session_id):
    if not isinstance(session_id, str) or not re.fullmatch(r"[A-Za-z0-9]{1,40}", session_id):
        raise ValueError("Invalid logind session identity")
    first = _values(_command("/usr/bin/loginctl", "show-session", "--no-pager", session_id,
                             *("--property=" + field for field in _FIELDS)))
    uid = int(first["User"])
    scope = first["Scope"]
    if (first["Id"] != session_id or first["Remote"] != "no" or first["Class"] != "user"
            or scope != f"session-{session_id}.scope" or uid < 1000):
        raise PermissionError("Session is outside the supported local user scope")
    loaded = _values(_command("/usr/bin/systemctl", "show", "--no-pager", "--property=ActiveState",
                              "--property=ControlGroup", scope))
    group = f"/user.slice/user-{uid}.slice/{scope}"
    if loaded != {"ActiveState": "active", "ControlGroup": group}:
        raise PermissionError("Session scope or cgroup association is unavailable")
    anchor = _CGROUP_ROOT / group.lstrip("/")
    if (_CGROUP_ROOT / "cgroup.controllers").is_file() is False or anchor.resolve(strict=True) != anchor:
        raise PermissionError("Verified cgroup v2 session scope is required")
    info = anchor.stat()
    return SessionIdentity(session_id, uid, scope, group, info.st_dev, info.st_ino, int(first["Leader"]),
                           int(first["TimestampMonotonic"]), boot_id())


def verify_frozen(expected):
    if observe_session(expected.session_id) != expected:
        raise PermissionError("Session identity changed")
    lines = (_CGROUP_ROOT / expected.control_group.lstrip("/") / "cgroup.events").read_text().splitlines()
    value, = [line.split()[1] for line in lines if line.startswith("frozen ")]
    if value not in {"0", "1"} or observe_session(expected.session_id) != expected:
        raise PermissionError("Session state changed during observation")
    return value == "1"


def set_suspension(expected, *, suspend, allowed_uids, protected_uids):
    if type(suspend) is not bool or expected.uid not in allowed_uids or expected.uid in protected_uids:
        raise PermissionError("Session is outside enrolled local user scope")
    if observe_session(expected.session_id) != expected:
        raise PermissionError("Session identity changed before execution")
    own_group = Path(f"/proc/{os.getpid()}/cgroup").read_text()
    if any(line.partition("::")[2].startswith(expected.control_group) for line in own_group.splitlines()):
        raise PermissionError("Session contains the response service")
    _command("/usr/bin/systemctl", "freeze" if suspend else "thaw", expected.scope)
    return "SUSPEND_UNVERIFIED" if suspend else "RESUME_UNVERIFIED"


def prior_session_ended(expected):
    """Observe disappearance of an original cgroup without touching a replacement."""
    if boot_id() != expected.boot_id:
        return True
    anchor = _CGROUP_ROOT / expected.control_group.lstrip("/")
    try:
        info = anchor.stat()
    except FileNotFoundError:
        return True
    return (info.st_dev, info.st_ino) != (expected.cgroup_device, expected.cgroup_inode)


def suspension_deadline(duration_minutes, *, clock=time.time):
    if type(duration_minutes) is not int or not 1 <= duration_minutes <= 60:
        raise ValueError("Session suspension requires a bounded duration")
    return int(clock()) + 60 * duration_minutes


def observe_enrolled_session(session_id, *, expected_account, enrolled_accounts, protected_uids):
    from enrolled_local_account import observe_account_status

    session = observe_session(session_id)
    if session.uid != expected_account.uid:
        raise PermissionError("Session owner differs from the enrolled account")
    observe_account_status(expected_account, enrolled=enrolled_accounts, protected_uids=protected_uids)
    if observe_session(session_id) != session:
        raise PermissionError("Session identity changed during account verification")
    return session
