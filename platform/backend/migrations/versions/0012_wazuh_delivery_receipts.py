"""Persist Wazuh deliveries before investigating them."""

from alembic import op


revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE wazuh_delivery_receipts (
            alert_id TEXT PRIMARY KEY,
            original_event JSONB NOT NULL,
            received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            attempted_at TIMESTAMPTZ,
            completed_at TIMESTAMPTZ
        )
    """)
    op.execute("""
        CREATE INDEX wazuh_delivery_receipts_pending
        ON wazuh_delivery_receipts (attempted_at NULLS FIRST, received_at, alert_id)
        WHERE completed_at IS NULL
    """)


def downgrade():
    raise RuntimeError("The Wazuh receipt migration cannot be downgraded without discarding evidence.")
