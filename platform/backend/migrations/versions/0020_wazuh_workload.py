"""Index pending Wazuh work by urgency while retaining delivery evidence."""

from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE wazuh_delivery_receipts
            ADD COLUMN event_at TIMESTAMPTZ,
            ADD COLUMN priority SMALLINT NOT NULL DEFAULT 0,
            ADD COLUMN historical_disposition JSONB,
            ADD CONSTRAINT wazuh_disposition_completed CHECK (
                historical_disposition IS NULL OR
                (completed_at IS NOT NULL AND archived_response IS NOT NULL
                 AND jsonb_typeof(historical_disposition) = 'object')
            )
    """)
    op.execute("""
        UPDATE wazuh_delivery_receipts
        SET historical_disposition = archived_response->'alert_metadata'->'historical_disposition'
        WHERE archived_response->>'status' = 'archived_test'
          AND jsonb_typeof(archived_response->'alert_metadata'->'historical_disposition') = 'object'
    """)
    op.execute("""
        CREATE INDEX wazuh_delivery_receipts_recent_critical
        ON wazuh_delivery_receipts (event_at DESC, next_recovery_at, alert_id)
        WHERE completed_at IS NULL AND recovery_attempts < 6 AND priority >= 12
    """)


def downgrade():
    raise RuntimeError("Retain Wazuh dispositions during application rollback.")
