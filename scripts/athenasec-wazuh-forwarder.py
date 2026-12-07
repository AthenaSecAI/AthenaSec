#!/usr/bin/env python3
"""Forward alerts from explicitly configured Wazuh agents to AthenaSec."""
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path("/opt/athenasec")
SOURCE = Path("/var/ossec/logs/alerts/alerts.json")
STATE = ROOT / "testing/evidence/wazuh-forwarder-state.json"
PIN_DIRECTORY = SOURCE.parent / ".athenasec-forwarder-retained"
MAX_SEGMENTS = 64
MAX_LINE = 4 * 1024 * 1024
URL = "http://127.0.0.1:8010/api/v1/integrations/wazuh/alerts"

def configured_agents(value):
    agents = frozenset(item.strip() for item in value.split(","))
    if any(not agent or not agent.isascii() or not agent.isdecimal() for agent in agents):
        raise ValueError("Wazuh forwarding requires an explicit comma-separated list of numeric agent IDs.")
    return agents


def native_manager_ssh_success(alert, agent, rule):
    """Retain native Manager SSH success as evidence without admitting unrelated low-level events."""
    predecoder, decoder, manager = (alert.get(key) for key in ("predecoder", "decoder", "manager"))
    groups = rule.get("groups")
    return (
        agent.get("id") == "000"
        and alert.get("location") == "journald"
        and str(rule.get("id")) == "5715"
        and isinstance(groups, list)
        and "authentication_success" in groups
        and isinstance(decoder, dict) and decoder.get("name") == "sshd"
        and isinstance(predecoder, dict) and isinstance(manager, dict)
        and isinstance(predecoder.get("hostname"), str) and bool(predecoder["hostname"])
        and predecoder["hostname"] == agent.get("name") == manager.get("name")
    )


def eligible_alert(alert, agents):
    if not isinstance(alert, dict) or not alert.get("id"):
        return False
    agent, rule = alert.get("agent"), alert.get("rule")
    if not isinstance(agent, dict) or not isinstance(rule, dict):
        return False
    try:
        return str(agent.get("id")) in agents and (
            int(rule.get("level", 0)) >= 5 or native_manager_ssh_success(alert, agent, rule)
        )
    except (TypeError, ValueError, OverflowError):
        return False


def log(message):
    print(message, flush=True)

class RecoveryRequired(RuntimeError):
    """The saved delivery boundary cannot safely be advanced."""


def file_identity(info):
    return info.st_dev, info.st_ino


def durable_state(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=".cursor-", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with temporary.open("w") as handle:
            json.dump(value, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def integer(value):
    return type(value) is int and value >= 0


class AlertTail:
    def __init__(self, source, state, pins, *, require_checkpoint=True):
        self.source, self.state, self.pins = source, state, pins
        pins.mkdir(mode=0o700, exist_ok=True)
        metadata = pins.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise RecoveryRequired("Retained log directory must be private and owned by the forwarder.")
        try:
            saved = json.loads(state.read_text())
        except FileNotFoundError:
            if require_checkpoint:
                raise RecoveryRequired("Existing Wazuh checkpoint required before forwarding.")
            current = source.stat()
            self.segments = [self.retain(source, current.st_size, expected=file_identity(current))]
            self.save()
            log("Starting at current EOF; historical alerts excluded")
            return
        except (ValueError, OSError) as exc:
            raise RecoveryRequired("Checkpoint unreadable; preserve it for operator recovery.") from exc
        if not isinstance(saved, dict):
            raise RecoveryRequired("Malformed checkpoint; preserve the saved delivery boundary.")
        if "version" not in saved and integer(saved.get("inode")) and integer(saved.get("offset")):
            match = self.find_legacy_inode(saved["inode"])
            self.segments = [self.retain(match, saved["offset"])]
            self.validate_segment(self.segments[0])
            self.save()
            return
        self.segments = saved.get("segments")
        if saved.get("version") != 2 or not isinstance(self.segments, list) or not 1 <= len(self.segments) <= MAX_SEGMENTS:
            raise RecoveryRequired("Unknown checkpoint format; preserve the saved delivery boundary.")
        identities = set()
        for segment in self.segments:
            if (not isinstance(segment, dict)
                    or not all(integer(segment.get(key)) for key in ("device", "inode", "offset"))
                    or type(segment.get("anchor_size", 0)) is not int
                    or not 0 <= segment.get("anchor_size", 0) <= min(segment["offset"], 128)):
                raise RecoveryRequired("Malformed retained segment in checkpoint.")
            identity = (segment["device"], segment["inode"])
            if identity in identities:
                raise RecoveryRequired("Repeated log generation in checkpoint.")
            identities.add(identity)

        if file_identity(source.stat()) != (self.segments[-1]["device"], self.segments[-1]["inode"]):
            log("Source rotated during downtime; draining known retained generations. Check Wazuh archives for any intermediate log not observed by the forwarder.")

    def save(self, segments=None):
        updated = self.segments if segments is None else segments
        durable_state(self.state, {"version": 2, "segments": updated})
        self.segments = updated

    def pin_path(self, segment):
        return self.pins / f"{segment['device']}-{segment['inode']}.json"

    def find_legacy_inode(self, inode):
        current = self.source.stat()
        if current.st_ino == inode:
            return self.source
        # Resolve only by actual inode, never by date or compressed archive name.
        # Wazuh may already have compressed the old file, losing that identity.
        candidates = self.source.parent.glob("**/ossec-alerts-*.json")
        for index, path in enumerate(candidates):
            if index >= 2048:
                break
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and file_identity(info) == (current.st_dev, inode):
                return path
        raise RecoveryRequired(f"Saved inode {inode} is unavailable; recover the exact unread log before moving the cursor.")

    def retain(self, path, offset, *, expected=None):
        original = path.resolve(strict=True)
        info = original.stat()
        if (not original.is_relative_to(self.source.parent.resolve()) or not stat.S_ISREG(info.st_mode)
                or (expected is not None and file_identity(info) != expected)):
            raise RecoveryRequired("Unexpected source identity while retaining Wazuh log.")
        segment = {"device": info.st_dev, "inode": info.st_ino, "offset": offset}
        pinned = self.pin_path(segment)
        try:
            os.link(original, pinned, follow_symlinks=False)
            sync_directory(self.pins)
        except FileExistsError:
            pass
        except OSError as exc:
            raise RecoveryRequired("Cannot pin the Wazuh generation on its filesystem.") from exc
        self.validate_segment(segment)
        return segment

    def validate_segment(self, segment):
        path = self.pin_path(segment)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise RecoveryRequired(f"Retained log {path.name} is unavailable; checkpoint held.") from exc
        with os.fdopen(fd, "rb") as handle:
            self.check_boundary(handle, segment)

    def check_boundary(self, handle, segment):
        info = os.fstat(handle.fileno())
        offset = segment["offset"]
        anchor_size = segment.get("anchor_size", 0)
        if (not stat.S_ISREG(info.st_mode) or file_identity(info) != (segment["device"], segment["inode"])
                or info.st_size < offset):
            raise RecoveryRequired("Retained log identity changed or log was truncated; checkpoint held.")
        if offset:
            handle.seek(offset - max(1, anchor_size))
            anchor = handle.read(max(1, anchor_size))
            if not anchor.endswith(b"\n") or (anchor_size and hashlib.sha256(anchor).hexdigest() != segment.get("anchor")):
                raise RecoveryRequired("Saved boundary does not match retained log content; checkpoint held.")

    def observe_rotation(self):
        current = self.source.stat()
        if file_identity(current) == (self.segments[-1]["device"], self.segments[-1]["inode"]):
            return
        if len(self.segments) >= MAX_SEGMENTS:
            raise RecoveryRequired("Retained generation limit reached; checkpoint held.")
        previous = {(row["device"], row["inode"]) for row in self.segments}
        if file_identity(current) in previous:
            raise RecoveryRequired("Wazuh source returned to an earlier generation; checkpoint held.")
        pending = self.retain(self.source, 0, expected=file_identity(current))
        self.save([*self.segments, pending])
        log("Pinned a new Wazuh generation; draining retained logs in checkpoint order")

    def step(self, agents, send, *, limit=32):
        self.observe_rotation()
        segment = self.segments[0]
        path = self.pin_path(segment)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise RecoveryRequired(f"Retained log {path.name} is unavailable; checkpoint held.") from exc
        with os.fdopen(fd, "rb") as handle:
            self.check_boundary(handle, segment)
            handle.seek(segment["offset"])
            for _ in range(limit):
                line = handle.readline(MAX_LINE + 1)
                if not line:
                    if len(self.segments) > 1:
                        self.save(self.segments[1:])
                        path.unlink()
                        sync_directory(self.pins)
                    return
                if len(line) > MAX_LINE:
                    raise RecoveryRequired("Wazuh log record exceeds the bounded reader; checkpoint held.")
                if not line.endswith(b"\n"):
                    if len(self.segments) > 1:
                        raise RecoveryRequired("Retired Wazuh log has an incomplete record; checkpoint held.")
                    return
                try:
                    alert = json.loads(line)
                except (ValueError, UnicodeError) as exc:
                    raise RecoveryRequired("Invalid complete Wazuh JSON line; checkpoint held.") from exc
                if eligible_alert(alert, agents):
                    send(alert)
                anchor = line[-128:]
                segment = {**segment, "offset": handle.tell(), "anchor_size": len(anchor),
                           "anchor": hashlib.sha256(anchor).hexdigest()}
                self.save([segment, *self.segments[1:]])


def submit(alert, key):
    request = urllib.request.Request(
        URL,
        data=json.dumps(alert).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-AthenaSec-Integration-Key": key,
            "X-AthenaSec-Wazuh-Delivery": "durable",
        },
        method="POST",
    )
    class RejectRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RejectRedirect())
    with opener.open(request, timeout=5) as response:
        if response.status != 202:
            raise RuntimeError("Unexpected HTTP status")
        result = json.load(response)
    expected = "wazuh:" + str(alert["id"])
    if not isinstance(result, dict) or result.get("alert_id") != expected or result.get("receipt") != "durable":
        raise RuntimeError("Backend alert identity mismatch")
    return result

def checkpoint_check(*, project_legacy=False):
    saved = json.loads(STATE.read_text())
    current = SOURCE.stat()
    if "version" not in saved:
        if not integer(saved.get("inode")) or not integer(saved.get("offset")):
            raise RecoveryRequired("Malformed legacy checkpoint.")
        if project_legacy:
            return
        tail = object.__new__(AlertTail)
        tail.source = SOURCE
        path = tail.find_legacy_inode(saved["inode"])
        with path.open("rb") as handle:
            info = os.fstat(handle.fileno())
            tail.check_boundary(handle, {
                "device": info.st_dev, "inode": saved["inode"], "offset": saved["offset"],
            })
        return
    if not PIN_DIRECTORY.is_dir():
        raise RecoveryRequired("The private directory for retained generations is unavailable.")
    tail = AlertTail(SOURCE, STATE, PIN_DIRECTORY)
    for segment in tail.segments:
        tail.validate_segment(segment)
    if project_legacy:
        generation, *backlog = tail.segments
        if backlog or file_identity(current) != (generation["device"], generation["inode"]):
            raise RecoveryRequired("Rollback would abandon retained log generations. Drain known backlog first.")
        durable_state(STATE, {"inode": generation["inode"], "offset": generation["offset"]})


def main():
    if sys.argv[1:] == ["--check-state"]:
        checkpoint_check()
        return
    if sys.argv[1:] == ["--project-legacy-for-rollback"]:
        checkpoint_check(project_legacy=True)
        return
    if sys.argv[1:]:
        raise SystemExit("Unexpected argument")
    agents = configured_agents(os.environ.get("ATHENASEC_WAZUH_FORWARD_AGENT_IDS", "001")) | {"000", "001"}
    key = os.environ.get("ATHENASEC_WAZUH_INGEST_KEY")
    if not key:
        raise RuntimeError("Wazuh integration key not configured")
    require_checkpoint = os.environ.get("ATHENASEC_WAZUH_REQUIRE_CHECKPOINT", "true").strip().lower() != "false"
    tail = AlertTail(SOURCE, STATE, PIN_DIRECTORY, require_checkpoint=require_checkpoint)
    log(f"AthenaSec durable Wazuh forwarder started ({len(agents)} configured agent IDs)")
    while True:
        try:
            tail.step(agents, lambda alert: submit(alert, key))
        except RecoveryRequired as exc:
            log(f"RECOVERY REQUIRED: {exc}")
        except (OSError, RuntimeError, ValueError) as exc:
            log(f"RETRY: {type(exc).__name__}; the unacknowledged record remains pending")
        time.sleep(2)


if __name__ == "__main__":
    main()
