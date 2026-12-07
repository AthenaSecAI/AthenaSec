"""Durable recovery reservations shared by exact, time-bounded endpoint actions."""

import fcntl
import json
import os
import stat
import re
import sqlite3
import time
from contextlib import closing, contextmanager

from enrolled_process import boot_id


@contextmanager
def recovery_lock(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise PermissionError("Untrusted endpoint recovery lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


class TimedRecoveryJournal:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path, timeout=5)) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS timed_recovery (
                    action_id TEXT PRIMARY KEY,
                    operation TEXT NOT NULL,
                    binding TEXT NOT NULL,
                    deadline INTEGER NOT NULL,
                    boot_id TEXT NOT NULL,
                    monotonic_deadline REAL NOT NULL,
                    state TEXT NOT NULL
                )
            """)

    def reserve(self, *, action_id, operation, binding, duration_minutes):
        caps = {"isolate_host": 240, "suspend_user_session": 60, "lock_account": 60}
        if not isinstance(action_id, str) or not re.fullmatch(r"PACT-[A-Za-z0-9-]{1,100}", action_id):
            raise ValueError("Invalid durable recovery identity")
        if operation not in caps or type(duration_minutes) is not int or not 1 <= duration_minutes <= caps[operation]:
            raise ValueError("Invalid timed response operation or duration")
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM timed_recovery WHERE operation=? AND state<>'RESTORED_VERIFIED' LIMIT 1",
                (operation,),
            ).fetchone():
                raise PermissionError("An existing recovery obligation requires reconciliation")
            try:
                db.execute("INSERT INTO timed_recovery VALUES (?, ?, ?, ?, ?, ?, 'RESERVED')",
                           (action_id, operation, json.dumps(binding, sort_keys=True),
                            int(time.time()) + duration_minutes * 60, boot_id(),
                            time.clock_gettime(time.CLOCK_BOOTTIME) + duration_minutes * 60))
            except sqlite3.IntegrityError as exc:
                raise PermissionError("Timed operation was already reserved") from exc
        return True

    def binding(self, action_id, *, operation, active_only=False):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            row = db.execute("SELECT binding, state FROM timed_recovery WHERE action_id=? AND operation=?",
                             (action_id, operation)).fetchone()
        if row is None or (active_only and row[1] == "RESTORED_VERIFIED"):
            raise PermissionError("Missing active authorized recovery obligation")
        return json.loads(row[0])

    def was_restored(self, action_id, *, operation, binding):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return db.execute("SELECT 1 FROM timed_recovery WHERE action_id=? AND operation=? "
                              "AND binding=? AND state='RESTORED_VERIFIED'",
                              (action_id, operation, json.dumps(binding, sort_keys=True))).fetchone() is not None

    def due(self, *, now=None):
        current = int(time.time()) if now is None else now
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            rows = db.execute(
                "SELECT action_id, operation, binding FROM timed_recovery "
                "WHERE (deadline<=? OR boot_id<>? OR monotonic_deadline<=?) "
                "AND state<>'RESTORED_VERIFIED' ORDER BY deadline, action_id",
                (current, boot_id(), time.clock_gettime(time.CLOCK_BOOTTIME)),
            ).fetchall()
        return [(action_id, operation, json.loads(binding)) for action_id, operation, binding in rows]

    def mark_restored(self, action_id, *, operation, binding):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            result = db.execute("UPDATE timed_recovery SET state='RESTORED_VERIFIED' "
                                "WHERE action_id=? AND operation=? AND binding=?",
                                (action_id, operation, json.dumps(binding, sort_keys=True)))
            if result.rowcount != 1:
                raise PermissionError("Restoration evidence does not match the durable obligation")
