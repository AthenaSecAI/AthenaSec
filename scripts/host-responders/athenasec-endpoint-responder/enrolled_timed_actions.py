"""Signed receiver adapters for bounded, recoverable host and session actions."""

import stat
import subprocess
from dataclasses import asdict
from pathlib import Path

import enrolled_isolation as isolation
import enrolled_session as session
from enrolled_local_account import AccountIdentity
from enrolled_recovery_worker import STATE
from enrolled_timed_recovery import TimedRecoveryJournal, recovery_lock

TIMED_OPS = {
    "isolate_host": {"duration_minutes"},
    "verify_isolated_host": set(),
    "restore_host": set(),
    "verify_restored_host": set(),
    "observe_session": {"session_id", "account_id"},
    "suspend_user_session": {"identity", "account_id", "duration_minutes"},
    "verify_suspended_session": {"identity", "account_id"},
    "resume_user_session": {"identity", "account_id"},
    "verify_resumed_session": {"identity", "account_id"},
}


def recovery_ready():
    return subprocess.run(
        ["/usr/bin/systemctl", "is-active", "--quiet", "athenasec-enrolled-recovery.timer"],
        check=False, timeout=5,
    ).returncode == 0


def recovery_journal():
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError("Trusted independent recovery state is required")
    return TimedRecoveryJournal(STATE / "journal.sqlite")


def _operation_status(action, status):
    return {**{key: action[key] for key in ("action_id", "agent_id", "asset_id", "investigation_id")},
            "status": status, "reversible": True}


def _scope(action):
    return {key: action[key] for key in ("agent_id", "asset_id", "investigation_id")}


def _host(action, config, authorize):
    action_id = action["action_id"]
    operation = action["operation"]
    journal = recovery_journal()
    if operation == "isolate_host":
        profile = config.get("host_isolation")
        if not isinstance(profile, dict) or set(profile) != {"peers", "ca_file"}:
            raise PermissionError("Host isolation is outside this endpoint enrollment")
        ca = Path(profile["ca_file"])
        info = ca.lstat() if ca.is_absolute() else None
        if info is None or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("Trusted isolation CA configuration is required")
        peers = isolation.parse_peers(profile["peers"])
        duration = action["target"]["duration_minutes"]
        binding = {**_scope(action), "peers": [asdict(peer) for peer in peers]}
        def reserve(_):
            authorize()
            return journal.reserve(action_id=action_id, operation="isolate_host",
                                   binding=binding, duration_minutes=duration)

        status = isolation.isolate(action_id, peers, ca_file=str(ca), recover_armed=recovery_ready, reserve=reserve)
    else:
        binding = journal.binding(action_id, operation="isolate_host", active_only=operation == "restore_host")
        if any(binding.get(key) != value for key, value in _scope(action).items()):
            raise PermissionError("Isolation recovery belongs to another asset or investigation")
        peers = isolation.parse_peers(binding["peers"])
        if operation == "verify_restored_host" and journal.was_restored(action_id, operation="isolate_host", binding=binding):
            return _operation_status(action, "RESTORED_VERIFIED")
        if operation == "restore_host":
            status = isolation.restore(action_id, peers)
        else:
            active = isolation.verify(action_id, peers)
            if operation == "verify_restored_host" and active == "ABSENT":
                journal.mark_restored(action_id, operation="isolate_host", binding=binding)
                status = "RESTORED_VERIFIED"
            else:
                status = "ISOLATED_VERIFIED" if active == "ISOLATED" and operation == "verify_isolated_host" else "UNCONFIRMED"
    return _operation_status(action, status)


def _session(action, config, authorize):
    target = action["target"]
    operation = action["operation"]
    action_id = action["action_id"]
    if operation in {"observe_session", "suspend_user_session"}:
        accounts = {item["enrollment_id"]: AccountIdentity(**item) for item in config.get("session_accounts", [])}
        account = accounts.get(target["account_id"])
        if (account is None or account.uid not in config["allowed_uids"]
                or account.uid in config["protected_uids"]):
            raise PermissionError("Session account outside this endpoint enrollment")
        session_id = target["session_id"] if operation == "observe_session" else target["identity"]["session_id"]
        identity = session.observe_enrolled_session(session_id, expected_account=account, enrolled_accounts=accounts,
                                                    protected_uids=config["protected_uids"])
        if operation == "observe_session":
            return {**_operation_status(action, "OBSERVED"), "identity": asdict(identity),
                    "account_id": account.enrollment_id, "account_name": account.name}
        if target["identity"] != asdict(identity) or not recovery_ready() or session.verify_frozen(identity):
            raise PermissionError("Exact scheduled session suspension is unavailable")
        journal = recovery_journal()
        binding = {**_scope(action), "session": asdict(identity), "account_id": account.enrollment_id}
        authorize()
        journal.reserve(action_id=action_id, operation="suspend_user_session", binding=binding,
                        duration_minutes=target["duration_minutes"])
        status = session.set_suspension(identity, suspend=True, allowed_uids=config["allowed_uids"],
                                        protected_uids=config["protected_uids"])
    else:
        journal = recovery_journal()
        binding = journal.binding(action_id, operation="suspend_user_session", active_only=operation == "resume_user_session")
        if binding != {**_scope(action), "session": target["identity"], "account_id": target["account_id"]}:
            raise PermissionError("Session recovery does not match its original action")
        identity = session.SessionIdentity(**binding["session"])
        if operation == "verify_resumed_session" and session.prior_session_ended(identity):
            journal.mark_restored(action_id, operation="suspend_user_session", binding=binding)
            return _operation_status(action, "SESSION_ENDED")
        if operation == "verify_resumed_session" and journal.was_restored(
            action_id, operation="suspend_user_session", binding=binding,
        ):
            return _operation_status(action, "RESUMED_VERIFIED")
        if operation == "resume_user_session" and session.prior_session_ended(identity):
            return _operation_status(action, "RESUME_UNVERIFIED")
        if operation == "resume_user_session":
            status = session.set_suspension(identity, suspend=False, allowed_uids={identity.uid}, protected_uids=set())
        elif session.verify_frozen(identity) == (operation == "verify_suspended_session"):
            if operation == "verify_resumed_session":
                journal.mark_restored(action_id, operation="suspend_user_session", binding=binding)
                status = "RESUMED_VERIFIED"
            else:
                status = "SUSPENDED_VERIFIED"
        else:
            status = "UNCONFIRMED"
    return _operation_status(action, status)


def dispatch_timed(action, *, config, authorize):
    with recovery_lock(STATE / "operation.lock"):
        if action["operation"] in {"isolate_host", "verify_isolated_host", "restore_host", "verify_restored_host"}:
            return _host(action, config, authorize)
        return _session(action, config, authorize)
