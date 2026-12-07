import hashlib
import os
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

from activate import PG, manifest_bytes, postgres_client_environment, run
from maintenance import build_reset_manifest, delete_operational_rows, table_counts, validate_reset_schema
from app.services.investigations.investigation_store import PostgresInvestigationStore
from tests.test_wazuh_incident_runtime import make_raw_alert, make_runtime, submit


def test_reset_refuses_nonlocal_effective_service_database(monkeypatch):
    from types import SimpleNamespace
    import activate

    monkeypatch.setattr(activate, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout="42\n"))
    monkeypatch.setattr(
        activate.Path, "read_bytes",
        lambda _path: b"ATHENASEC_DATABASE_URL=postgresql://fixture@localhost/athenasec?hostaddr=192.0.2.10\0",
    )
    with pytest.raises(ValueError, match="does not match the reviewed local target"):
        activate.installed_database_url()


def test_report_revision_reset_archive_and_restore(tmp_path):
    dsn = os.environ["TEST_CORTEX_CLEAN_DSN"]
    config = conninfo_to_dict(dsn)
    assert config["dbname"] == "athenasec_reset_fixture"
    assert Path(config["host"]).is_relative_to("/home/seif/.local/state/athenasec-work/tmp")
    store = PostgresInvestigationStore(dsn)
    client, _, _, original_store, _ = make_runtime()
    original = make_raw_alert(alert_id="isolated-original")
    followup = make_raw_alert(alert_id="isolated-correlated", minute=1)
    first = submit(client, original).json()
    second = submit(client, followup).json()
    assert second["status"] == "correlated"
    incident_id = first["incident_id"]
    store.save_incident(original_store.get_incident(incident_id))
    for record in original_store.list_incident_alerts(incident_id):
        store.save_incident_alert(record)
    for revision in original_store.list_incident_investigations(incident_id):
        store.save_incident_investigation(revision)
    store.save(original_store.get(first["alert_id"]))
    for alert, event in ((first, original), (second, followup)):
        store.record_wazuh_receipt(alert["alert_id"], event)
        store.update_wazuh_receipt(alert["alert_id"], completed=True)
    snapshot = store.report_history.capture(incident_id, "test-analyst", lambda: {"incident_id": incident_id})

    env = postgres_client_environment(dsn)
    archive = tmp_path / "verified.dump"
    with psycopg.connect(dsn, options="-c default_transaction_read_only=on") as connection:
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        planned = build_reset_manifest(connection)
        assert planned["remove"]["incident_report_versions"] == 1
        assert planned["blockers"] == []
        assert hashlib.sha256(manifest_bytes(connection)).hexdigest() == hashlib.sha256(
            manifest_bytes(connection)
        ).hexdigest()
        before = table_counts(connection)
        backup_id, = connection.execute("SELECT pg_export_snapshot()").fetchone()
        with archive.open("xb") as stream:
            run([PG / "pg_dump", "--format=custom", "--snapshot", backup_id], env=env, stdout=stream)
    assert archive.stat().st_size > 0
    restore_database = "athenasec_reset_fixture_restore"
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(restore_database)))
    try:
        run([PG / "pg_restore", "--exit-on-error", "--no-owner", "-d", restore_database, archive], env=env)
        with psycopg.connect(dsn, dbname=restore_database) as restored:
            assert table_counts(restored) == before
            assert restored.execute("SELECT version FROM incident_report_versions").fetchall() == [(snapshot.version,)]
        with psycopg.connect(dsn) as connection:
            tables = validate_reset_schema(connection)
            delete_operational_rows(connection, before)
            after = table_counts(connection)
            assert all(after[name] == 0 for name in tables)
            assert after["operator_audit_events"] == before["operator_audit_events"]
            assert after["action_policy_versions"] == before["action_policy_versions"]
        archived = store.get_archived_wazuh_response(second["alert_id"])
        assert archived is not None
        assert archived.model_dump(mode="json") == second
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(restore_database)))
