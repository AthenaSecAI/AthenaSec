#!/usr/bin/env python3
"""Manager 000 receiver with local peer authentication and durable, one-shot execution."""

import hmac
import json
import logging
import os
import pwd
import re
import socket
import socketserver
import sqlite3
import stat
import struct
import threading
import time
from contextlib import closing
from pathlib import Path

from action_auth import canonical, signature_for
from enrolled_process_receiver import append_receipt, dispatch, enrollment, private_file, signed_receipt
from policy_authority_client import confirm_current_policy

SOCKET = Path("/run/athenasec-enrolled-local/receiver.sock")
STATE = Path("/var/lib/athenasec/endpoint/manager-local")
CONFIG = Path("/etc/athenasec/secrets/endpoint/manager-local.json")
KEY = CONFIG.with_suffix(".key")


def read_request(stream):
    raw = stream.readline(16385)
    if not raw.endswith(b"\n") or len(raw) > 16384:
        raise PermissionError("Invalid manager-local request length")
    return json.loads(raw)


def check_envelope(grant, config, key):
    if (not isinstance(grant, dict) or grant.get("agent_id") != "000"
            or grant.get("asset_id") != config["asset_id"] or grant.get("operation") not in config["operations"]):
        raise PermissionError("Manager-local scope mismatch")
    auth = grant["authorization"]
    nonce = auth["nonce"]
    if not isinstance(nonce, str) or not re.fullmatch("[a-f0-9]{32}", nonce):
        raise PermissionError("Invalid manager-local nonce")
    issued, expires = auth["issued_at"], auth["expires_at"]
    if (type(issued) is not int or type(expires) is not int
            or not issued <= int(time.time()) < expires <= issued + 60):
        raise PermissionError("Manager-local authorization is stale")
    metadata = {"nonce": nonce, "issued_at": issued, "expires_at": expires}
    body = {name: value for name, value in grant.items() if name != "authorization"}
    if not isinstance(auth["signature"], str) or not hmac.compare_digest(signature_for(body, metadata, key), auth["signature"]):
        raise PermissionError("Manager-local request signature is invalid")
    return nonce


class Queue:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path, timeout=5)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS requests (nonce TEXT PRIMARY KEY, grant TEXT NOT NULL, phase TEXT NOT NULL)")

    def put(self, nonce, grant):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("INSERT INTO requests VALUES (?,?,'queued')", (nonce, canonical(grant).decode("ascii")))

    def claim(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT nonce,grant FROM requests WHERE phase='queued' ORDER BY rowid LIMIT 1").fetchone()
            if row:
                db.execute("UPDATE requests SET phase='started' WHERE nonce=?", (row[0],))
            return (row[0], json.loads(row[1])) if row else None

    def complete(self, nonce, phase):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("UPDATE requests SET phase=? WHERE nonce=? AND phase='started'", (phase, nonce))


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        try:
            peer = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", peer)
            if uid != self.server.backend_uid:
                raise PermissionError("Manager relay peer differs from the installed backend user")
            grant = read_request(self.rfile)
            nonce = check_envelope(grant, self.server.config, self.server.key)
            self.server.queue.put(nonce, grant)
            self.server.wakeup.set()
            self.wfile.write(b'{"accepted":true}\n')
        except Exception:
            self.wfile.write(b'{"accepted":false}\n')


def work(server):
    while True:
        server.wakeup.wait(1)
        server.wakeup.clear()
        while row := server.queue.claim():
            nonce, grant = row
            try:
                # An interrupted mutation in phase started is never run again.
                check_envelope(grant, server.config, server.key)
                result = dispatch(grant, config=server.config, key=server.key, state=STATE,
                                  confirm_policy=confirm_current_policy)
                append_receipt(STATE, signed_receipt(result, key=server.key, operation=grant["operation"], nonce=nonce))
                server.queue.complete(nonce, "receipt")
            except Exception as error:
                logging.warning("Enrolled action %s (%s) unconfirmed: %s", grant["action_id"],
                                grant["operation"], type(error).__name__)
                server.queue.complete(nonce, "unconfirmed")


def main():
    os.umask(0o077)
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError("Unsafe manager-local receiver state")
    config = enrollment(json.loads(private_file(CONFIG, 8192)), manager_local=True)
    key = private_file(KEY, 4096).strip()
    if len(key) < 32:
        raise PermissionError("Invalid manager-local signing key")
    if SOCKET.exists():
        if not stat.S_ISSOCK(SOCKET.lstat().st_mode):
            raise PermissionError("Manager receiver socket path is occupied")
        SOCKET.unlink()
    with socketserver.UnixStreamServer(str(SOCKET), Handler) as server:
        group = pwd.getpwnam("athenasec")
        os.chown(SOCKET, 0, group.pw_gid)
        os.chmod(SOCKET, 0o660)
        server.config, server.key, server.backend_uid = config, key, group.pw_uid
        server.queue, server.wakeup = Queue(STATE / "manager-operations.sqlite"), threading.Event()
        threading.Thread(target=work, args=(server,), daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
