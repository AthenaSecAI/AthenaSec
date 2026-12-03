#!/usr/bin/env python3
"""AthenaSec host-side account lock, a Wazuh 4.x Active Response script (Linux, root).

Reads one Wazuh AR JSON message on stdin, verifies the HMAC-signed command described in
platform/backend/docs/account-lock-contract.md, then locks or unlocks a local account.
Every failure is fail-closed. Exactly one JSON result line is appended to the result log.

Local mode (used by the systemd timer, root only, no signature):
    athenasec-account-lock.py fallback-unlock <action_id>
"""
import base64
import binascii
import dataclasses
import fcntl
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Callable

ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")
ACCOUNT = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
AGENT_ID = re.compile(r"^[0-9]{3,8}$")
NONCE = re.compile(r"^[0-9a-f]{32}$")
FIELDS = {"version", "action_id", "op", "agent_id", "account", "duration_minutes",
          "privileged", "issued_at", "expires_at", "nonce"}
ADMIN_GROUPS = ("sudo", "wheel", "admin")
SKEW = 60
FALLBACK_EXTRA_MINUTES = 5
UNIT_PREFIX = "athenasec-account-lock-"


class Refuse(Exception):
    pass


class Fail(Exception):
    pass


def run_command(argv, timeout=20):
    """Real runner: no shell, absolute path via shutil.which. Returns (rc, stdout)."""
    exe = shutil.which(argv[0]) or shutil.which(argv[0], path="/usr/sbin:/sbin:/usr/bin:/bin")
    if not exe:
        return 127, ""
    try:
        done = subprocess.run([exe, *argv[1:]], capture_output=True, text=True,
                              timeout=timeout, shell=False, env={"LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"})
    except (subprocess.TimeoutExpired, OSError):
        return 124, ""
    return done.returncode, done.stdout


@dataclasses.dataclass
class Env:
    key_file: str = "/etc/athenasec/secrets/endpoint/account-lock.key"
    client_keys: str = "/var/ossec/etc/client.keys"
    never_file: str = "/etc/athenasec/account-lock-never.txt"
    state_dir: str = "/var/lib/athenasec/account-lock"
    log_file: str = "/var/log/athenasec/account-lock.json"
    owner_uid: int = 0  # required owner of key, never-list and state dir
    runner: Callable = run_command
    now: Callable = time.time
    getpwnam: Callable = pwd.getpwnam
    getpwall: Callable = pwd.getpwall
    getgrnam: Callable = grp.getgrnam
    is_root: Callable = lambda: os.geteuid() == 0
    script: str = os.path.abspath(__file__)


# ---------- helpers ----------

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _private_file(path, env, what):
    info = os.lstat(path)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != env.owner_uid
            or info.st_mode & 0o077):
        raise PermissionError(what + " is not a private root-owned regular file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(65537)
    finally:
        os.close(fd)


def _dir(path, env):
    os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != env.owner_uid
            or info.st_mode & 0o077):
        raise PermissionError("untrusted state directory")


def _sub(env, name):
    path = os.path.join(env.state_dir, name)
    _dir(env.state_dir, env)
    _dir(path, env)
    return path


def _write_json(path, obj):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def local_agent_id(env):
    with open(env.client_keys) as f:
        first = f.readline().split()
    if not first or not AGENT_ID.fullmatch(first[0]):
        raise Refuse("cannot determine local agent id")
    return first[0]


def sh(env, *argv, timeout=20):
    return env.runner(list(argv), timeout)


# ---------- command verification ----------

def parse_envelope(line, env):
    """Wazuh AR message -> verified document. Raises Refuse."""
    try:
        msg = json.loads(line)
        if (not isinstance(msg, dict) or msg.get("version") != 1
                or msg.get("command") != "add"):
            raise ValueError
        extra = msg["parameters"]["extra_args"]
        if not isinstance(extra, list) or len(extra) != 1 or not isinstance(extra[0], str):
            raise ValueError
        enc = extra[0]
        if not 1 <= len(enc) <= 8192:
            raise ValueError
        env_obj = json.loads(base64.urlsafe_b64decode(enc.encode("ascii")))
        if not isinstance(env_obj, dict) or set(env_obj) != {"document", "signature"}:
            raise ValueError
        doc, sig = env_obj["document"], env_obj["signature"]
        if not isinstance(doc, dict) or not isinstance(sig, str):
            raise ValueError
    except (ValueError, KeyError, TypeError, UnicodeError, binascii.Error):
        raise Refuse("malformed message") from None
    try:
        key = _private_file(env.key_file, env, "key").strip()
    except OSError:
        raise Refuse("signing key unavailable or untrusted") from None
    if len(key) < 32:
        raise Refuse("signing key too short")
    expect = hmac.new(key, canonical(doc), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, sig):
        raise Refuse("bad signature")
    return doc


def validate_document(doc, env):
    if set(doc) != FIELDS:
        raise Refuse("unexpected document fields")
    isint = lambda v: type(v) is int
    if not isint(doc["version"]) or doc["version"] != 1:
        raise Refuse("unsupported version")
    if doc["op"] not in ("lock", "unlock"):
        raise Refuse("invalid op")
    dur = doc["duration_minutes"]
    if not isint(dur) or (doc["op"] == "lock" and not 1 <= dur <= 60) or (
            doc["op"] == "unlock" and dur != 0):
        raise Refuse("invalid duration")
    if type(doc["privileged"]) is not bool:
        raise Refuse("invalid privileged flag")
    for k, rx in (("action_id", ACTION_ID), ("agent_id", AGENT_ID),
                  ("account", ACCOUNT), ("nonce", NONCE)):
        if not isinstance(doc[k], str) or not rx.fullmatch(doc[k]):
            raise Refuse("invalid " + k)
    iat, exp = doc["issued_at"], doc["expires_at"]
    if not isint(iat) or not isint(exp) or exp != iat + 120:
        raise Refuse("invalid time window")
    now = env.now()
    if iat > now + SKEW:
        raise Refuse("document issued in the future")
    if exp < now - SKEW:
        raise Refuse("document expired")
    if doc["agent_id"] != local_agent_id(env):
        raise Refuse("agent id mismatch")


def record_replay(doc, env):
    digest = hashlib.sha256(
        "|".join((doc["action_id"], doc["op"], doc["nonce"])).encode()).hexdigest()
    path = os.path.join(_sub(env, "replay"), digest)
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        raise Refuse("replayed command") from None


# ---------- account inspection ----------

def passwd_status(env, user):
    rc, out = sh(env, "passwd", "-S", user)
    parts = out.split()
    if rc != 0 or len(parts) < 2:
        raise Fail("cannot read password status")
    return parts[1]


def is_locked(env, user):
    return passwd_status(env, user) in ("L", "LK")


def account_expiry(env, user):
    """None for 'never', else YYYY-MM-DD."""
    rc, out = sh(env, "chage", "-l", user)
    if rc != 0:
        raise Fail("cannot read account expiry")
    for line in out.splitlines():
        if line.lower().startswith("account expires"):
            val = line.split(":", 1)[1].strip()
            if val.lower() == "never":
                return None
            try:
                return datetime.strptime(val, "%b %d, %Y").strftime("%Y-%m-%d")
            except ValueError:
                raise Fail("cannot parse account expiry") from None
    raise Fail("cannot read account expiry")


def never_list(env):
    try:
        data = _private_file(env.never_file, env, "never-list")
    except FileNotFoundError:
        return set()
    except OSError:
        raise Refuse("never-list untrusted") from None
    return {l.strip() for l in data.decode("utf-8", "replace").splitlines()
            if l.strip() and not l.lstrip().startswith("#")}


def _admin_members(env):
    members, gids = set(), set()
    for name in ADMIN_GROUPS:
        try:
            g = env.getgrnam(name)
        except KeyError:
            continue
        members.update(g.gr_mem)
        gids.add(g.gr_gid)
    members.update(p.pw_name for p in env.getpwall() if p.pw_gid in gids)
    return members


def check_last_admin(account, env):
    members = _admin_members(env)
    if account not in members:
        return
    for other in sorted(members - {account}):
        try:
            p = env.getpwnam(other)
        except KeyError:
            continue
        if p.pw_uid < 1000 or p.pw_shell.endswith(("nologin", "/false")):
            continue
        try:
            if not is_locked(env, other):
                return
        except Fail:
            continue
    raise Refuse("would lock the last usable administrator")


# ---------- lock / unlock ----------

def _state_path(env, account):
    return os.path.join(_sub(env, "locks"), account + ".json")


def _load(path):
    with open(path) as f:
        return json.load(f)


def _restore(env, rec):
    """Undo our lock using the saved prior state, then verify. Raises Fail."""
    user = rec["account"]
    sh(env, "systemctl", "stop", rec["timer"] + ".timer")  # best effort
    if not rec["prior_locked"]:
        rc, _ = sh(env, "usermod", "-U", user)
        if rc != 0:
            raise Fail("usermod -U failed")
    rc, _ = sh(env, "usermod", "-e", rec["prior_expiry"] or "", user)
    if rc != 0:
        raise Fail("restoring account expiry failed")
    if is_locked(env, user) != rec["prior_locked"] or account_expiry(env, user) != rec["prior_expiry"]:
        raise Fail("prior state not restored")


def do_lock(doc, env):
    user = doc["account"]
    try:
        pw = env.getpwnam(user)
    except KeyError:
        raise Refuse("account does not exist") from None
    if user == "root" or pw.pw_uid == 0 or pw.pw_uid < 1000:
        raise Refuse("protected system account")
    if user in never_list(env):
        raise Refuse("account is on the never-lock list")
    check_last_admin(user, env)

    path = _state_path(env, user)
    if os.path.exists(path):
        rec = _load(path)  # already locked by us: keep the original prior state
        sh(env, "systemctl", "stop", rec["timer"] + ".timer")
    else:
        rec = {"account": user, "prior_locked": is_locked(env, user),
               "prior_expiry": account_expiry(env, user)}
    minutes = doc["duration_minutes"] + FALLBACK_EXTRA_MINUTES
    rec.update(action_id=doc["action_id"], duration_minutes=doc["duration_minutes"],
               timer=UNIT_PREFIX + doc["action_id"], locked_at=int(env.now()))
    _write_json(path, rec)  # persist prior state before touching the account

    try:
        for argv in (("usermod", "-L", user), ("usermod", "-e", "1", user)):
            if sh(env, *argv)[0] != 0:
                raise Fail(argv[0] + " " + argv[1] + " failed")
        sh(env, "loginctl", "terminate-user", user)
        sh(env, "pkill", "-KILL", "-u", user)  # rc 1 = nothing to kill
        rc, _ = sh(env, "systemd-run", "--on-active=%dm" % minutes, "--unit=" + rec["timer"],
                   "--timer-property=AccuracySec=1s", sys.executable, env.script,
                   "fallback-unlock", doc["action_id"])
        if rc != 0:
            raise Fail("could not schedule fallback unlock")
        if not is_locked(env, user):
            raise Fail("account not locked after lock")
    except Fail:
        try:
            _restore(env, rec)
            os.remove(path)
        except (Fail, OSError):
            pass
        raise
    return "LOCKED", True, ""


def _undo(rec, env, path):
    _restore(env, rec)
    os.remove(path)
    return "UNLOCKED", rec["prior_locked"], "" if not rec["prior_locked"] else "was locked before AthenaSec"


def do_unlock(doc, env):
    path = _state_path(env, doc["account"])
    if not os.path.exists(path):
        raise Refuse("no AthenaSec lock recorded for account")
    return _undo(_load(path), env, path)


# ---------- logging / entry ----------

def log_result(env, op, doc, status, locked, reason):
    def pick(key, rx):
        v = doc.get(key) if isinstance(doc, dict) else None
        return v if isinstance(v, str) and rx.fullmatch(v) else ""
    rec = {"athenasec_account_lock": {
        "action_id": pick("action_id", ACTION_ID), "op": op if op in ("lock", "unlock") else "",
        "agent_id": pick("agent_id", AGENT_ID), "account": pick("account", ACCOUNT),
        "status": status, "locked": bool(locked), "reason": reason[:200],
        "at": datetime.fromtimestamp(env.now(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}}
    os.makedirs(os.path.dirname(env.log_file), mode=0o750, exist_ok=True)
    fd = os.open(env.log_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def _locked_section(env):
    _dir(env.state_dir, env)
    f = open(os.path.join(env.state_dir, ".lock"), "a")
    fcntl.flock(f, fcntl.LOCK_EX)
    return f


def handle(line, env):
    doc, op = None, ""
    try:
        with _locked_section(env):
            doc = parse_envelope(line, env)
            op = doc.get("op", "") if isinstance(doc.get("op"), str) else ""
            validate_document(doc, env)
            record_replay(doc, env)
            status, locked, reason = (do_lock if doc["op"] == "lock" else do_unlock)(doc, env)
    except Refuse as e:
        status, locked, reason = "REFUSED", False, str(e)
    except (Fail, OSError, ValueError, KeyError) as e:
        status, locked, reason = "FAILED", False, str(e) or type(e).__name__
    return log_result(env, op, doc if status != "REFUSED" or doc else None, status, locked, reason)


def fallback_unlock(action_id, env):
    doc = {"action_id": action_id}
    account = ""
    try:
        if not env.is_root():
            raise Refuse("fallback-unlock must run as root")
        if not ACTION_ID.fullmatch(action_id):
            raise Refuse("invalid action id")
        with _locked_section(env):
            locks = _sub(env, "locks")
            for name in sorted(os.listdir(locks)):
                if name.endswith(".json"):
                    rec = _load(os.path.join(locks, name))
                    if rec.get("action_id") == action_id:
                        account = rec["account"]
                        break
            else:
                raise Refuse("no matching AthenaSec lock recorded")
            doc["account"] = account
            status, locked, reason = _undo(rec, env, os.path.join(locks, name))
            reason = reason or "fallback timer"
    except Refuse as e:
        status, locked, reason = "REFUSED", False, str(e)
    except (Fail, OSError, ValueError, KeyError) as e:
        status, locked, reason = "FAILED", False, str(e) or type(e).__name__
    return log_result(env, "unlock", doc, status, locked, reason)


def main(argv=None, stdin=None, env=None):
    argv = sys.argv[1:] if argv is None else argv
    env = env or Env()
    if len(argv) == 2 and argv[0] == "fallback-unlock":
        rec = fallback_unlock(argv[1], env)
    else:
        line = (stdin or sys.stdin).readline(16385)
        rec = handle(line if len(line) < 16385 else "", env)
    print(json.dumps({"status": rec["athenasec_account_lock"]["status"]}))
    return 0 if rec["athenasec_account_lock"]["status"] in ("LOCKED", "UNLOCKED") else 1


if __name__ == "__main__":
    sys.exit(main())
