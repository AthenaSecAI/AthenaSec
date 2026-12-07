"""Persist receipt retry progress and response reconciliation outcomes."""

from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE wazuh_delivery_receipts
            ADD COLUMN recovery_attempts INTEGER NOT NULL DEFAULT 0,
            ADD COLUMN next_recovery_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            ADD CONSTRAINT wazuh_recovery_attempts_nonnegative CHECK (recovery_attempts >= 0)
    """)
    op.execute("""
        CREATE INDEX wazuh_delivery_receipts_due
        ON wazuh_delivery_receipts (next_recovery_at, alert_id)
        WHERE completed_at IS NULL AND recovery_attempts < 6
    """)
    op.execute("""
        CREATE TABLE cortex_reconciliations (
            response_action_id TEXT PRIMARY KEY,
            outcome TEXT NOT NULL,
            recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    op.execute("""
        CREATE TABLE cortex_dispatches (
            response_action_id TEXT PRIMARY KEY,
            responder_id TEXT NOT NULL,
            job_id TEXT NOT NULL
        )
    """)


def downgrade():
    raise RuntimeError("Retain recovery and reconciliation records during rollback.")
