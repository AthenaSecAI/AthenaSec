"""Control legacy PostgreSQL table creation for operator-managed schemas."""

import os


def postgres_schema_bootstrap_enabled() -> bool:
    return os.getenv("ATHENASEC_POSTGRES_SCHEMA_BOOTSTRAP", "true").lower() != "false"
