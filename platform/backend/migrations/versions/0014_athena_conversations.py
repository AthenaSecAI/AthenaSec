"""Store private Athena conversations in PostgreSQL."""

from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE athena_conversations (
            id UUID PRIMARY KEY,
            owner_id TEXT NOT NULL REFERENCES athenasec_web_users(user_id) ON DELETE CASCADE,
            access_scope TEXT NOT NULL,
            title TEXT NOT NULL,
            messages JSONB NOT NULL DEFAULT '[]'::jsonb,
            version INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    op.execute("""
        CREATE INDEX athena_conversations_owner_recent
        ON athena_conversations(owner_id, access_scope, updated_at DESC, id)
    """)


def downgrade():
    raise RuntimeError("Retain Athena conversation data during application rollback.")
