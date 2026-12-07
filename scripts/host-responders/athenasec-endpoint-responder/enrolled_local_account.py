"""Scoped shadow-utils adapter for explicitly enrolled local Linux identities."""

import grp
import hmac
import os
import re
import secrets
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AccountIdentity:
    enrollment_id: str
    uid: int
    gid: int
    name: str
    home: str
    shell: str


def _local_entry(path, name, columns, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r") as stream:
        info = os.fstat(stream.fileno())
        unsafe = 0o027 if private else 0o022
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & unsafe:
            raise PermissionError("Untrusted local identity database")
        data = stream.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024:
        raise ValueError("Oversized local identity database")
    row, = [line.split(":") for line in data.splitlines() if line.partition(":")[0] == name]
    if len(row) != columns:
        raise ValueError("Invalid local identity record")
    return row


def observe_account(name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", name):
        raise ValueError("Invalid local account identifier")
    row = _local_entry(Path("/etc/passwd"), name, 7)
    marker, = [field.removeprefix("athenasec-id=") for field in row[4].split(",")
               if field.startswith("athenasec-id=")]
    if not re.fullmatch(r"[a-f0-9]{32}", marker) or int(row[2]) < 1000 or int(row[3]) < 1000 or row[1] != "x":
        raise PermissionError("Account lacks a supported immutable enrollment marker")
    if row[6] not in {"/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh", "/usr/bin/zsh", "/bin/zsh"}:
        raise PermissionError("Account shell is outside the enrolled interactive account contract")
    return AccountIdentity(marker, int(row[2]), int(row[3]), name, row[5], row[6])


def _trusted_account(expected, enrolled, protected_uids):
    if (expected.uid in protected_uids
            or enrolled.get(expected.enrollment_id) != expected or observe_account(expected.name) != expected):
        raise PermissionError("Local identity is untrusted or protected")
    escalation_groups = {"root", "sudo", "wheel", "docker", "lxd", "incus-admin", "libvirt"}
    privileged = {group.gr_gid for group in grp.getgrall() if group.gr_name in escalation_groups}
    if privileged.intersection(os.getgrouplist(expected.name, expected.gid)):
        raise PermissionError("Local account belongs to a privileged system group")


def _shadow(expected):
    row = _local_entry(Path("/etc/shadow"), expected.name, 9, private=True)
    if observe_account(expected.name) != expected:
        raise PermissionError("Local account identity changed")
    return row


def observe_account_status(expected, *, enrolled, protected_uids):
    _trusted_account(expected, enrolled, protected_uids)
    row = _shadow(expected)
    return {
        "password_locked": row[1].startswith(("!", "*")),
        "password_change_required": row[2] == "0",
        "expiry_day": int(row[7]) if row[7] else None,
    }


def _exec(*argv, secret_input=None):
    result = subprocess.run(argv, input=secret_input, capture_output=True, timeout=10, check=False)
    if result.returncode:
        raise RuntimeError("Scoped local account provider operation failed")
    return result.stdout


def set_account_expiry(expected, *, enrolled, protected_uids, from_day, to_day):
    """Suspend shadow/PAM logins with an account expiry or restore the prior expiry."""
    if to_day is not None and (type(to_day) is not int or not 1 <= to_day <= 365000):
        raise ValueError("Invalid Linux account expiry date")
    current = observe_account_status(expected, enrolled=enrolled, protected_uids=protected_uids)
    if current["expiry_day"] != from_day:
        raise PermissionError("Account expiry changed since authorization")
    _exec("/usr/bin/chage", "--expiredate", str(to_day) if to_day is not None else "-1", "--", expected.name)
    return "EXPIRY_CHANGE_UNVERIFIED"


def verify_account_expiry(expected, *, enrolled, protected_uids, expected_day):
    return observe_account_status(expected, enrolled=enrolled, protected_uids=protected_uids)["expiry_day"] == expected_day


def _hash_proof(key, shadow_record):
    return hmac.digest(key, b"athenasec/local-password-proof/v1\x00" + shadow_record.encode(), "sha256").hex()


def reset_credential(expected, *, enrolled, protected_uids, key, reserve):
    """Issue a new transient credential through a private, durable owner reservation."""
    if not isinstance(key, bytes) or len(key) < 32:
        raise PermissionError("Password evidence key unavailable")
    _trusted_account(expected, enrolled, protected_uids)
    before = _shadow(expected)
    if not before[1].startswith("$"):
        raise PermissionError("Locked or unset account credential")
    password = secrets.token_urlsafe(36).encode()
    hashed = _exec("/usr/bin/openssl", "passwd", "-6", "-stdin", secret_input=password + b"\n").strip()
    if not re.fullmatch(rb"\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}", hashed):
        raise RuntimeError("Invalid shadow provider credential format")
    proof = _hash_proof(key, hashed.decode("ascii"))
    if reserve(password, proof) is not True:
        raise PermissionError("Private credential delivery and durable reservation required")
    if _shadow(expected) != before:
        raise PermissionError("Credential changed after authorization")
    _exec("/usr/sbin/chpasswd", "-e", secret_input=expected.name.encode() + b":" + hashed + b"\n")
    require_credential_change(expected, enrolled=enrolled, protected_uids=protected_uids, key=key, proof=proof)
    return {"status": "ROTATED_UNVERIFIED", "reversible": False}


def require_credential_change(expected, *, enrolled, protected_uids, key, proof):
    """Resume force-change processing only while the reserved credential still matches."""
    _trusted_account(expected, enrolled, protected_uids)
    if not hmac.compare_digest(_hash_proof(key, _shadow(expected)[1]), proof):
        raise PermissionError("Reserved credential no longer matches the account")
    _exec("/usr/bin/chage", "--lastday", "0", "--", expected.name)


def verify_credential_reset(expected, *, enrolled, protected_uids, key, proof):
    _trusted_account(expected, enrolled, protected_uids)
    result = _shadow(expected)
    return result[2] == "0" and hmac.compare_digest(_hash_proof(key, result[1]), proof)


def set_password_lock(expected, *, enrolled, protected_uids, locked, expected_before):
    """Change Linux password authentication for this account only.

    Use account expiry for wider shadow/PAM account suspension. This operation
    deliberately does not claim to revoke active sessions or SSH public keys.
    """
    if type(locked) is not bool or type(expected_before) is not bool or locked == expected_before:
        raise ValueError("A concrete password-lock transition is required")
    _trusted_account(expected, enrolled, protected_uids)
    shadow = _shadow(expected)
    stored = shadow[1]
    if locked:
        valid = stored.startswith("$")
    else:
        valid = stored.startswith("!$")
    if not valid:
        raise PermissionError("Existing password state does not allow the requested safe transition")
    _exec("/usr/bin/passwd", "--lock" if locked else "--unlock", "--", expected.name)
    return "PASSWORD_LOCK_CHANGE_UNVERIFIED"


def verify_password_lock(expected, *, enrolled, protected_uids, locked):
    if type(locked) is not bool:
        raise ValueError("Expected password lock state must be Boolean")
    status = observe_account_status(expected, enrolled=enrolled, protected_uids=protected_uids)
    return status["password_locked"] == locked


def reserve_private_credential(directory, action_id, *, password, proof):
    """Create a new owner-only credential and verifier proof before passwd changes."""
    import json

    if (not re.fullmatch(r"PACT-[A-Za-z0-9-]{1,100}", action_id)
            or not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", password)
            or not re.fullmatch(r"[a-f0-9]{64}", proof)):
        raise ValueError("Invalid private credential reservation")
    handle = os.open(directory, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        info = os.fstat(handle)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("Credential delivery requires a root-only directory")
        body = json.dumps({"credential": password.decode("ascii"), "verification_proof": proof}).encode() + b"\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        file_handle = os.open(action_id + ".credential", flags, mode=0o600, dir_fd=handle)
        with os.fdopen(file_handle, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(handle)
        return True
    finally:
        os.close(handle)
