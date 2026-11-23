"""Policy-bound endpoint dispatch; never reports endpoint execution success.

This service does not belong on a public endpoint or in the AI agent. The
trusted backend supplies persisted store, audit journal and target protection.
A dispatch receipt is not an action-verification record.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import stat
from pathlib import Path

from app.services.cortex.endpoint_authorization import issue_endpoint_authorization


@dataclass(frozen=True)
class PendingEndpointVerification:
    action_id: str
    agent_id: str
    cortex_job_id: str
    status: str = "DISPATCHED_UNVERIFIED"


def read_endpoint_signing_key(path: str) -> bytes:
    """Read a private root/backend-owned key, rejecting unsafe paths and modes.

    A backend-specific key may be owned by the backend service account with
    mode 0400. Root-owned private keys also remain supported. The service
    must itself have filesystem permission to read the file.
    """
    file = Path(path)
    if not file.is_absolute():
        raise PermissionError("Signing key path must be absolute")
    info = file.lstat()
    if info.st_uid != 0:
        permitted = Path("/etc/athenasec/secrets/endpoint")
        if permitted not in file.parents:
            raise PermissionError("Backend-owned key outside protected secrets directory")
        for directory in (file.parent, *file.parents):
            metadata = directory.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_mode & 0o022:
                raise PermissionError("Unsafe signing-key parent directory")
            if directory == Path("/etc"):
                break
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o077
        or info.st_mode & 0o111
        or not info.st_mode & 0o400
    ):
        raise PermissionError("Untrusted endpoint signing key")
    # Open without following symlinks, and re-check the actual opened inode.
    fd = os.open(file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        actual = os.fstat(fd)
        if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
            raise PermissionError("Signing key changed during read")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            key = stream.read(4097).strip()
    finally:
        os.close(fd)
    if len(key) < 32 or len(key) > 4096:
        raise PermissionError("Invalid endpoint signing key length")
    return key


class AuthorizedEndpointDispatch:
    """One-shot backend service requiring durable reservation and audit.

    `journal.reserve` must be an atomic, durable single-use reservation of the
    proposed action identifier. `journal.record` persists state transitions.
    The service never returns `completed` or `verified`.
    """

    def __init__(self, *, transport, journal, key_file: str):
        if not key_file:
            raise ValueError("Signing key file is required")
        for method in ("reserve", "record"):
            if not callable(getattr(journal, method, None)):
                raise ValueError("Durable dispatch journal is required")
        self.transport = transport
        self.journal = journal
        self.key_file = key_file

    def submit(self, *, store, proposed_action_id: str,
               policy_decision_id: str, agent_id: str,
               approval_id: str | None, response_mode: str,
               execution_enabled: bool, target_protection_check):
        if os.environ.get("AUTONOMOUS_RESPONSE_ENABLED", "").lower() != "true":
            raise PermissionError("Endpoint execution kill switch is disabled")
        if not execution_enabled or response_mode not in ("SUPERVISED", "AUTONOMOUS"):
            raise PermissionError("Response mode does not permit endpoint execution")
        if target_protection_check is None:
            raise PermissionError("Trusted target protection service missing")

        # Persisted decision, exact approval and target restrictions are checked
        # by the trusted issuer immediately before dispatch.
        document = issue_endpoint_authorization(
            store=store,
            proposed_action_id=proposed_action_id,
            policy_decision_id=policy_decision_id,
            agent_id=agent_id,
            signing_key=read_endpoint_signing_key(self.key_file),
            approval_id=approval_id,
            response_mode=response_mode,
            execution_enabled=execution_enabled,
            target_protection_check=target_protection_check,
        )
        if document["action_id"] != proposed_action_id or document["agent_id"] != agent_id:
            raise PermissionError("Issued authorization identity mismatch")
        # Never send before a durable, one-time attempt has been recorded.
        if self.journal.reserve(
            action_id=proposed_action_id, agent_id=agent_id,
            policy_decision_id=policy_decision_id, approval_id=approval_id,
        ) is not True:
            raise PermissionError("Duplicate or unrecorded endpoint attempt")
        try:
            result = self.transport.dispatch_pre_authorized(document=document)
            if (result.get("status") != "DISPATCHED_UNVERIFIED"
                    or result.get("action_id") != proposed_action_id
                    or result.get("agent_id") != agent_id
                    or not isinstance(result.get("cortex_job_id"), str)
                    or not result["cortex_job_id"]):
                raise RuntimeError("Untrusted Cortex dispatch receipt")
        except Exception:
            self.journal.record(action_id=proposed_action_id,
                                status="DISPATCH_UNKNOWN_REQUIRES_RECONCILIATION")
            raise
        self.journal.record(action_id=proposed_action_id,
                            status="DISPATCHED_UNVERIFIED",
                            cortex_job_id=result["cortex_job_id"])
        return PendingEndpointVerification(
            action_id=proposed_action_id, agent_id=agent_id,
            cortex_job_id=result["cortex_job_id"],
        )
