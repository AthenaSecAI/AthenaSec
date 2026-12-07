"""Read-only preflight under the candidate service account and effective systemd environment."""

import os
from pathlib import Path

import psycopg

from app.services.cortex.cortex_config import probe_ip_responder_inventory


def main():
    if os.environ.get("ATHENASEC_CONSOLE_ONLY", "").strip().lower() != "true":
        raise RuntimeError("The installed console safety profile is required for this migration.")
    if os.environ.get("PYTHON_DOTENV_DISABLED") != "1":
        raise RuntimeError("Environment must be loaded by systemd.")
    if os.access(".env", os.R_OK):
        raise RuntimeError("The service account must not have direct dotenv access.")
    if os.environ.get("ATHENASEC_PERSISTENCE_BACKEND", "postgres").strip().lower() != "postgres":
        raise RuntimeError("This verification requires the installed PostgreSQL store.")

    # Import the application's startup dependencies, without invoking the application factory.
    import app.main

    if not callable(app.main.create_app):
        raise RuntimeError("The backend application factory is unavailable.")
    dsn = os.environ["ATHENASEC_DATABASE_URL"]
    with psycopg.connect(
        dsn, connect_timeout=5,
        options="-c default_transaction_read_only=on -c statement_timeout=5000",
    ) as database:
        if database.execute("SELECT version_num FROM alembic_version").fetchall() != [("0014",)]:
            raise RuntimeError("The operational schema must be at revision 0014.")

    for name in ("CORTEX_CA_BUNDLE", "MISP_CA_BUNDLE", "WAZUH_INDEXER_CA_BUNDLE", "ATHENASEC_ML_MODEL_PATH"):
        value = os.environ.get(name)
        if value:
            with Path(value).open("rb") as resource:
                resource.read(1)
    if probe_ip_responder_inventory()["status"] != "listed":
        raise RuntimeError("The dedicated account cannot verify the installed Cortex inventory.")

    print("Dedicated account passed read-only PostgreSQL, runtime import, file and Cortex checks.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"Service-account preflight failed ({type(error).__name__}).") from None
