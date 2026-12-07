#!/usr/bin/env python3
"""Local watchdog for already-authorized recovery obligations."""

import os
import stat
import sys
from pathlib import Path

import enrolled_isolation
import enrolled_local_account
import enrolled_session
from enrolled_timed_recovery import TimedRecoveryJournal, recovery_lock

STATE = Path("/var/lib/athenasec/endpoint/enrolled-recovery")


def _restore_isolation(action_id, binding):
    peers = enrolled_isolation.parse_peers(binding["peers"])
    enrolled_isolation.restore(action_id, peers)
    return enrolled_isolation.verify(action_id, peers) == "ABSENT"


def _restore_session(action_id, binding):
    expected = enrolled_session.SessionIdentity(**binding["session"])
    if enrolled_session.prior_session_ended(expected):
        # A previous-boot cgroup cannot survive.
        return True
    if enrolled_session.verify_frozen(expected):
        enrolled_session.set_suspension(expected, suspend=False, allowed_uids={expected.uid}, protected_uids=set())
    return not enrolled_session.verify_frozen(expected)


def _restore_account(action_id, binding):
    identity = enrolled_local_account.AccountIdentity(**binding["account"])
    scope = {"enrolled": {identity.enrollment_id: identity}, "protected_uids": set()}
    initial = enrolled_local_account.observe_account_status(identity, **scope)["expiry_day"]
    previous = binding["prior_expiry_day"]
    if initial != previous:
        enrolled_local_account.set_account_expiry(identity, **scope, from_day=1, to_day=previous)
    return enrolled_local_account.verify_account_expiry(identity, **scope, expected_day=previous)


def recover_due(journal, *, restorers=None, now=None):
    if restorers is None:
        restorers = {"isolate_host": _restore_isolation, "suspend_user_session": _restore_session,
                     "lock_account": _restore_account}
    outcomes = []
    for action_id, operation, binding in journal.due(now=now):
        try:
            # The timer may only apply the exact inverse of a persisted action.
            if restorers[operation](action_id, binding) is not True:
                raise RuntimeError("Independent restoration observation failed")
            journal.mark_restored(action_id, operation=operation, binding=binding)
        except Exception:
            outcomes.append((action_id, "UNRESOLVED"))
        else:
            outcomes.append((action_id, "RESTORED_VERIFIED"))
    return outcomes


def main():
    os.umask(0o077)
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError("Untrusted endpoint recovery state")
    with recovery_lock(STATE / "operation.lock"):
        journal = TimedRecoveryJournal(STATE / "journal.sqlite")
        outcomes = recover_due(journal)
    for action_id, outcome in outcomes:
        print(action_id, outcome)
    return int(any(outcome != "RESTORED_VERIFIED" for _, outcome in outcomes))


if __name__ == "__main__":
    sys.exit(main())
