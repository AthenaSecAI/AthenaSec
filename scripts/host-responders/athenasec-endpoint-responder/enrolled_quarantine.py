"""Bounded file identity and reversible rename for a private enrolled spool."""

import ctypes
import hashlib
import os
import re
import stat
from dataclasses import dataclass


@dataclass(frozen=True)
class FileIdentity:
    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    size: int
    mtime_ns: int
    sha256: str


def _basename(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value):
        raise ValueError("A bounded file basename is required")
    return value


def open_private_directory(path, *, owner=0):
    """Anchor every path component and refuse symlink or untrusted directories."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("An absolute enrolled directory is required")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if info.st_uid != owner or info.st_mode & 0o022:
                raise PermissionError("Directory ownership or permissions are unsafe")
        return directory
    except BaseException:
        os.close(directory)
        raise


def _metadata(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
            info.st_size, info.st_mtime_ns)


def observe_file(directory, name, *, owner=0, max_bytes=32 * 1024 * 1024):
    fd = os.open(_basename(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != owner
                or before.st_mode & 0o6022 or before.st_size > max_bytes):
            raise PermissionError("File type, ownership, links, mode or size are outside quarantine scope")
        digest = hashlib.sha256()
        total = 0
        while data := stream.read(65536):
            total += len(data)
            if total > max_bytes:
                raise PermissionError("File exceeded the evidence size limit")
            digest.update(data)
        after = os.fstat(fd)
        if (after.st_ctime_ns != before.st_ctime_ns or _metadata(after) != _metadata(before)
                or total != before.st_size):
            raise PermissionError("File changed during observation")
        return FileIdentity(*_metadata(before), digest.hexdigest())


def _rename_no_replace(source_dir, source_name, destination_dir, destination_name):
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    result = rename(source_dir, os.fsencode(source_name), destination_dir, os.fsencode(destination_name), 1)
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def move_exact(source_dir, source_name, destination_dir, destination_name, expected, *, owner=0):
    """Move an exact file using open directory anchors and an atomic no-replace rename."""
    source_name = _basename(source_name)
    destination_name = _basename(destination_name)
    source = os.fstat(source_dir)
    destination = os.fstat(destination_dir)
    if (source.st_dev != destination.st_dev or source.st_ino == destination.st_ino
            or not all(stat.S_ISDIR(item.st_mode) and item.st_uid == owner and not item.st_mode & 0o022
                       for item in (source, destination))):
        raise PermissionError("Quarantine requires separate protected directories on the same filesystem")
    if observe_file(source_dir, source_name, owner=owner) != expected:
        raise PermissionError("File identity no longer matches the authorized target")
    _rename_no_replace(source_dir, source_name, destination_dir, destination_name)
    # File metadata, ACLs and xattrs remain on the moved inode. Do not overwrite
    # anything during recovery if the move reached the destination before an error.
    os.fsync(source_dir)
    os.fsync(destination_dir)


def verify_exact_move(source_dir, source_name, destination_dir, destination_name, expected, *, owner=0):
    """Verify the resulting filesystem state through a fresh independent observation."""
    try:
        os.stat(_basename(source_name), dir_fd=source_dir, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        return False
    try:
        return observe_file(destination_dir, destination_name, owner=owner) == expected
    except FileNotFoundError:
        return False


class QuarantineJournal:
    """Track mutation intents and reconcile exact state without overwriting a path."""

    def __init__(self, connection, source, vault, *, owner=0):
        self.db = connection
        self.source = source
        self.vault = vault
        self.owner = owner
        vault_info = os.fstat(vault)
        if vault_info.st_uid != owner or stat.S_IMODE(vault_info.st_mode) != 0o700:
            raise PermissionError("Quarantine storage must be private")
        self.anchors = {
            "source": (os.fstat(source).st_dev, os.fstat(source).st_ino),
            "vault": (vault_info.st_dev, vault_info.st_ino),
        }
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS quarantines (
              action_id TEXT PRIMARY KEY, binding TEXT NOT NULL, state TEXT NOT NULL
            )
        """)

    def _binding(self, action_id, asset_id, investigation_id, name, identity):
        import json
        from dataclasses import asdict

        return json.dumps({
            "action_id": _basename(action_id),
            "asset_id": _basename(asset_id),
            "investigation_id": _basename(investigation_id),
            "name": _basename(name),
            "identity": asdict(identity),
            "anchors": self.anchors,
        }, sort_keys=True)

    def _read(self, action_id, binding):
        row = self.db.execute("SELECT binding, state FROM quarantines WHERE action_id=?", (action_id,)).fetchone()
        if row is None or row[0] != binding:
            raise PermissionError("No matching authorized quarantine obligation")
        return row[1]

    def _transition(self, action_id, before, after):
        updated = self.db.execute("UPDATE quarantines SET state=? WHERE action_id=? AND state=?",
                                  (after, action_id, before))
        if updated.rowcount != 1:
            raise RuntimeError("Concurrent quarantine state transition")

    def quarantine(self, *, action_id, asset_id, investigation_id, name, identity):
        import sqlite3

        binding = self._binding(action_id, asset_id, investigation_id, name, identity)
        with self.db:
            try:
                self.db.execute("INSERT INTO quarantines VALUES (?, ?, 'QUARANTINE_RESERVED')",
                                (action_id, binding))
            except sqlite3.IntegrityError as exc:
                raise PermissionError("Duplicate quarantine action") from exc
        move_exact(self.source, name, self.vault, action_id, identity, owner=self.owner)
        return "QUARANTINE_UNVERIFIED"

    def restore(self, *, action_id, asset_id, investigation_id, name, identity):
        binding = self._binding(action_id, asset_id, investigation_id, name, identity)
        with self.db:
            state = self._read(action_id, binding)
            if state == "QUARANTINE_RESERVED" and verify_exact_move(
                self.source, name, self.vault, action_id, identity, owner=self.owner
            ):
                self._transition(action_id, state, "QUARANTINED")
                state = "QUARANTINED"
            if state not in {"QUARANTINED", "RESTORE_RESERVED"}:
                raise PermissionError("Verified quarantine must precede restoration")
            if state == "QUARANTINED":
                self._transition(action_id, state, "RESTORE_RESERVED")
        move_exact(self.vault, action_id, self.source, name, identity, owner=self.owner)
        return "RESTORE_UNVERIFIED"

    def verify(self, *, action_id, asset_id, investigation_id, name, identity, restored=None):
        binding = self._binding(action_id, asset_id, investigation_id, name, identity)
        with self.db:
            state = self._read(action_id, binding)
            if state in {"QUARANTINE_RESERVED", "QUARANTINED"}:
                if restored is True:
                    raise PermissionError("No matching restoration attempt to verify")
                if not verify_exact_move(self.source, name, self.vault, action_id, identity, owner=self.owner):
                    return "QUARANTINE_UNCONFIRMED"
                if state == "QUARANTINE_RESERVED":
                    self._transition(action_id, state, "QUARANTINED")
                return "QUARANTINED"
            if state in {"RESTORE_RESERVED", "RESTORED"}:
                if restored is False:
                    raise PermissionError("Quarantine is no longer the active obligation")
                if not verify_exact_move(self.vault, action_id, self.source, name, identity, owner=self.owner):
                    return "RESTORE_UNCONFIRMED"
                if state == "RESTORE_RESERVED":
                    self._transition(action_id, state, "RESTORED")
                return "RESTORED"
            raise RuntimeError("Unexpected quarantine state")
