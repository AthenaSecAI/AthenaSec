"""Pin each enrolled endpoint operation to a specific class of Cortex responder."""

ROLE_OPERATIONS = {
    "AthenaSecObserveEnrolledProcess": ("observe_process",),
    "AthenaSecTerminateEnrolledProcess": ("kill_process",),
    "AthenaSecVerifyEnrolledProcessTermination": ("verify_kill_process",),
    "AthenaSecEnrolledHostIsolation": ("isolate_host", "restore_host"),
    "AthenaSecVerifyEnrolledHostIsolation": ("verify_isolated_host", "verify_restored_host"),
    "AthenaSecEnrolledAccount": ("lock_account", "unlock_account"),
    "AthenaSecVerifyEnrolledAccount": ("observe_account", "verify_account_locked", "verify_account_unlocked"),
    "AthenaSecEnrolledPasswordReset": ("reset_password", "finish_password_reset"),
    "AthenaSecVerifyEnrolledPasswordReset": ("verify_password_reset",),
    "AthenaSecEnrolledSession": ("suspend_user_session", "resume_user_session"),
    "AthenaSecVerifyEnrolledSession": ("observe_session", "verify_suspended_session", "verify_resumed_session"),
    "AthenaSecEnrolledFileQuarantine": ("quarantine_file", "restore_file"),
    "AthenaSecVerifyEnrolledFileQuarantine": ("observe_file", "verify_quarantine_file", "verify_restored_file"),
    "AthenaSecCollectEnrolledEndpointEvidence": ("get_asset_context", "get_logs", "capture_telemetry"),
}
ROLE_BY_OPERATION = {operation: role for role, operations in ROLE_OPERATIONS.items() for operation in operations}
