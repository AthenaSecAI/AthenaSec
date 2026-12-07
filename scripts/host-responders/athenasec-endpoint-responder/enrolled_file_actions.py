"""Exact enrolled spool operations using the existing signed endpoint receiver."""

import json
import os
import sqlite3
from contextlib import ExitStack, closing
from dataclasses import asdict
from pathlib import Path

from enrolled_quarantine import FileIdentity, QuarantineJournal, observe_file, open_private_directory

FILE_OPS = {
    "observe_file": {"name"},
    "quarantine_file": {"name", "identity"},
    "verify_quarantine_file": {"name", "identity"},
    "restore_file": {"name", "identity"},
    "verify_restored_file": {"name", "identity"},
}


def validate_spool(config):
    if not isinstance(config, dict) or set(config) != {"source", "vault", "names"}:
        raise PermissionError("Missing exact endpoint spool enrollment")
    source = Path(config["source"])
    vault = Path(config["vault"])
    if not source.is_absolute() or not vault.is_absolute() or source == vault:
        raise ValueError("Separate enrolled spool directories are required")
    names = config["names"]
    if not isinstance(names, list) or not 1 <= len(names) <= 256 or not all(isinstance(name, str) for name in names):
        raise ValueError("A bounded spool inventory is required")
    if len(set(names)) != len(names):
        raise ValueError("Duplicate enrolled spool file")
    return source, vault, frozenset(names)


def dispatch_file(action, *, spool, state, authorize):
    """Consume an already authenticated exact operation on the enrolled machine."""
    operation = action["operation"]
    target = action["target"]
    if operation not in FILE_OPS or set(target) != FILE_OPS[operation]:
        raise PermissionError("Unsupported file operation or target")
    name = target["name"]
    action_id = action["action_id"]
    custody = {field: action[field] for field in ("action_id", "asset_id", "investigation_id")}
    with ExitStack() as resources:
        db = resources.enter_context(closing(sqlite3.connect(state / "file-custody.sqlite", timeout=5)))
        db.execute("CREATE TABLE IF NOT EXISTS file_observations ("
                   "action_id TEXT PRIMARY KEY, binding TEXT NOT NULL, directories TEXT NOT NULL)")
        if operation not in {"observe_file", "quarantine_file"}:
            saved = db.execute("SELECT binding, directories FROM file_observations WHERE action_id=?",
                               (action_id,)).fetchone()
            if saved is None or any(json.loads(saved[0]).get(field) != value for field, value in custody.items()):
                raise PermissionError("No matching persistent file restoration obligation")
            spool = json.loads(saved[1])
        source, vault, names = validate_spool(spool)
        if name not in names:
            raise PermissionError("File is outside the exact approved spool scope")
        directory_binding = json.dumps({"source": str(source), "vault": str(vault), "names": [name]}, sort_keys=True)
        source_fd = open_private_directory(source)
        resources.callback(os.close, source_fd)
        vault_fd = open_private_directory(vault)
        resources.callback(os.close, vault_fd)
        journal = QuarantineJournal(db, source_fd, vault_fd)
        identity = observe_file(source_fd, name) if operation == "observe_file" else FileIdentity(**target["identity"])
        binding = json.dumps({**custody, "name": name, "identity": asdict(identity)}, sort_keys=True)
        if operation == "observe_file":
            with db:
                db.execute("INSERT INTO file_observations VALUES (?, ?, ?) ON CONFLICT(action_id) DO NOTHING",
                           (action_id, binding, directory_binding))
                if db.execute("SELECT binding, directories FROM file_observations WHERE action_id=?", (action_id,)).fetchone() != (binding, directory_binding):
                    raise PermissionError("File observation differs from the prior enrolled action target")
            return {**custody, "agent_id": action["agent_id"], "status": "OBSERVED", "name": name, "identity": asdict(identity)}
        values = {**custody, "name": name, "identity": identity}
        if operation == "quarantine_file":
            if db.execute("SELECT binding, directories FROM file_observations WHERE action_id=?", (action_id,)).fetchone() != (binding, directory_binding):
                raise PermissionError("No matching durable file observation")
            authorize()
            status = journal.quarantine(**values)
        elif operation == "restore_file":
            status = journal.restore(**values)
        else:
            status = journal.verify(**values, restored=operation == "verify_restored_file")
    return {**custody, "agent_id": action["agent_id"], "status": status, "reversible": True}
