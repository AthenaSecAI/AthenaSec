import os
from pathlib import Path

import psycopg
import pytest

import activate
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from app.main import create_app
from app.schemas import ActionPolicyContent
from app.services.cortex.endpoint_postgres_journal import PostgresEndpointDispatchJournal
from app.services.investigations.investigation_store import PostgresInvestigationStore
from app.services.investigations.operational_event_investigation import build_operational_event_investigation
from app.tools.wazuh_alert_parser import parse_wazuh_alert
from app.services.policy.action_catalogue import target_is_protected
from app.services.policy.action_policy_store import PostgresActionPolicyStore, default_document

from maintenance import delete_operational_rows, protection_addresses, reset_blockers, seed_protections, table_counts


def test_protected_entries_and_guarded_operational_reset(monkeypatch):
    dsn = os.environ["TEST_CORTEX_CLEAN_DSN"]
    store = PostgresActionPolicyStore(dsn)
    original = default_document()
    initial = store.append_version(
        base_version=0, content=ActionPolicyContent.model_validate(
            original.model_dump(include=set(ActionPolicyContent.model_fields))
        ), reason="temporary fixture", created_by="fixture",
    )
    addresses = protection_addresses(Path(__file__).parents[1] / "protected-addresses.txt.example")
    with psycopg.connect(dsn) as conn:
        assert seed_protections(conn, dsn, addresses, "fixture admin") == (initial.version + 1, 10)

    published = store.get_current()
    seeded = [entry for entry in published.never_block if entry.value in addresses]
    assert len(seeded) == 10 and all(entry.enabled and not entry.required for entry in seeded)
    assert all(target_is_protected(address, published.never_block) for address in addresses)
    assert target_is_protected("127.0.0.1", published.never_block)

    edited = ActionPolicyContent.model_validate(published.model_dump(include=set(ActionPolicyContent.model_fields)))
    edited.never_block = [entry for entry in edited.never_block if entry.value != addresses[0]]
    edited = store.append_version(
        base_version=published.version, content=edited, reason="administrator deleted an editable entry",
        created_by="fixture admin",
    )
    with psycopg.connect(dsn) as conn:
        assert seed_protections(conn, dsn, addresses, "fixture admin") == (edited.version, 0)
        assert conn.execute("SELECT count(*) FROM operator_audit_events WHERE event_type='clean_test_protections_initialized'").fetchone() == (1,)

    # This is a disposable migrated cluster, with the same two legacy journal tables as production.
    PostgresEndpointDispatchJournal(dsn)
    with psycopg.connect(dsn) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS endpoint_verified_results (
                action_id text primary key, agent_id text not null, cortex_job_id text not null,
                status text not null, evidence_sha256 text not null, verified_at timestamptz not null
            )
        """)
        conn.execute("INSERT INTO investigations VALUES ('fixture-alert', '{}')")
        conn.execute("INSERT INTO audit_records (audit_id,alert_id,timestamp,payload) VALUES ('fixture-audit','fixture-alert','0','{}')")
        conn.execute("""INSERT INTO endpoint_dispatch_attempts
          (action_id,agent_id,policy_decision_id,status,updated_at)
          VALUES ('fixture-action','001','fixture-policy','DISPATCH_UNKNOWN_REQUIRES_RECONCILIATION',CURRENT_TIMESTAMP)""")
        assert reset_blockers(conn) == ["1 unresolved endpoint dispatches"]
        conn.commit()
        monkeypatch.setattr(activate, "require_console_hold", lambda: None)
        monkeypatch.setattr(activate, "run", lambda *a, **kw: pytest.fail("Unsafe reset operation"))
        with pytest.raises(ValueError, match="1 unresolved endpoint dispatches"):
            activate.reset(dsn)
        conn.execute("DELETE FROM endpoint_dispatch_attempts WHERE action_id='fixture-action'")
        saved = table_counts(conn)
        delete_operational_rows(conn, saved)
        assert conn.execute("SELECT count(*) FROM investigations").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM audit_records WHERE audit_id='fixture-audit'").fetchone() == (1,)
        assert conn.execute("SELECT count(*) FROM action_policy_versions").fetchone() == (3,)


def test_completed_deliveries_survive_reset_and_replay_without_new_investigations(monkeypatch):
    dsn = os.environ["TEST_CORTEX_CLEAN_DSN"]
    monkeypatch.setenv("ATHENASEC_RECOVERY_WORKER_ENABLED", "false")
    monkeypatch.setenv("ATHENASEC_DATABASE_URL", dsn)
    store = PostgresInvestigationStore(dsn)
    PostgresEndpointDispatchJournal(dsn)
    events = [
        {
            "id": f"170000000{index}.123",
            "timestamp": "2023-11-14T22:13:20+00:00",
            "agent": {"id": agent_id, "name": name},
            "rule": {"id": "502", "level": 3, "description": "Wazuh server started."},
            "full_log": "Wazuh internal: Manager started.",
        }
        for index, (agent_id, name) in enumerate((("000", "manager"), ("001", "endpoint")))
    ]
    expected = []
    for original in events:
        alert = parse_wazuh_alert(original)
        assert store.get_archived_wazuh_response(alert.alert_id) is None
        response = build_operational_event_investigation(alert=alert, reason="wazuh_manager_startup")
        response = response.model_copy(update={"original_wazuh_event": original})
        expected.append(response.model_dump(mode="json"))
        store.save(response)
        assert store.record_wazuh_receipt(alert.alert_id, original) == original
        store.update_wazuh_receipt(alert.alert_id, completed=True)

    with psycopg.connect(dsn) as conn:
        conn.execute("INSERT INTO wazuh_delivery_receipts (alert_id, original_event) VALUES (%s,%s)",
                     ("pending", Jsonb(events[0])))
        assert reset_blockers(conn) == ["1 incomplete durable Wazuh receipts"]
        conn.execute("DELETE FROM wazuh_delivery_receipts WHERE alert_id='pending'")
        conn.execute("SAVEPOINT changed_investigation")
        conn.execute("UPDATE investigations SET payload='{}'")
        with pytest.raises(ValueError, match="reconstructible acknowledgement"):
            delete_operational_rows(conn, table_counts(conn))
        conn.execute("ROLLBACK TO SAVEPOINT changed_investigation")
        delete_operational_rows(conn, table_counts(conn))
        assert conn.execute("SELECT count(*) FROM investigations").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM wazuh_delivery_receipts WHERE archived_response IS NOT NULL").fetchone() == (2,)
        delete_operational_rows(conn, table_counts(conn))

    class UnexpectedGraph:
        def invoke(self, _input):
            pytest.fail("An archived delivery must not start the investigation graph")

    for mode in ("SUPERVISED", "AUTONOMOUS"):
        app = create_app(investigation_graph=UnexpectedGraph(), investigation_store=store,
                         wazuh_ingest_key="isolated-replay-key", response_mode=mode,
                         autonomous_response_enabled=(mode == "AUTONOMOUS"))
        with TestClient(app) as client:
            route = "/api/v1/integrations/wazuh/alerts"
            assert client.get("/health").headers["X-AthenaSec-Wazuh-Archive"] == "1"
            assert client.post(route, json=events[0]).status_code == 401
            for event, acknowledgement in zip(events, expected, strict=True):
                replay = client.post(route, json={**event, "full_log": "mutated retry"}, headers={
                    "X-AthenaSec-Integration-Key": "isolated-replay-key",
                })
                assert replay.status_code == 200, replay.text
                assert replay.json() == acknowledgement
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM investigations").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM wazuh_delivery_receipts").fetchone() == (2,)
