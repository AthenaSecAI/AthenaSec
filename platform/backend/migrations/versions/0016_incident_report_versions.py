"""Retain immutable revisions of consolidated incident reports."""

from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE IF NOT EXISTS incident_report_versions (
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
            version INTEGER NOT NULL CHECK (version > 0),
            payload TEXT NOT NULL,
            PRIMARY KEY (incident_id, version)
        )
    """)


def downgrade():
    raise RuntimeError("Preserve incident report history during application rollback.")
