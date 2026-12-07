"""Retain Wazuh delivery acknowledgements through an operational reset."""

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE wazuh_delivery_receipts
        ADD COLUMN archived_response JSONB,
        ADD CONSTRAINT wazuh_archive_requires_completion CHECK (
            archived_response IS NULL OR (
                completed_at IS NOT NULL AND jsonb_typeof(archived_response) = 'object'
            )
        )
    """)


def downgrade():
    raise RuntimeError("Retain archived Wazuh acknowledgements during application rollback.")
