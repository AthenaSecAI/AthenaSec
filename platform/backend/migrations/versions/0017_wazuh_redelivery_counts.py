"""Count authenticated Wazuh redeliveries from this revision onward."""

from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE wazuh_delivery_receipts
        ADD COLUMN duplicate_deliveries BIGINT NOT NULL DEFAULT 0
    """)


def downgrade():
    raise RuntimeError("Preserve recorded redelivery counts during application rollback.")
