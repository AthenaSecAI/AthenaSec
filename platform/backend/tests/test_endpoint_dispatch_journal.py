import sqlite3
from concurrent.futures import ThreadPoolExecutor
import pytest
from app.services.cortex.endpoint_dispatch_journal import SqliteEndpointDispatchJournal


def test_reservation_durable_and_single_use(tmp_path):
    path=str(tmp_path / 'journal.sqlite')
    a=SqliteEndpointDispatchJournal(path)
    request=dict(action_id='PACT-0001',agent_id='001',policy_decision_id='PDEC-001',approval_id=None)
    assert a.reserve(**request) is True
    assert SqliteEndpointDispatchJournal(path).reserve(**request) is False
    a.record(action_id='PACT-0001',status='DISPATCHED_UNVERIFIED',cortex_job_id='job-1')
    with sqlite3.connect(path) as db:
        assert db.execute('SELECT status FROM endpoint_dispatch_attempts').fetchone()[0]=='DISPATCHED_UNVERIFIED'
    with pytest.raises(PermissionError):
        a.record(action_id='PACT-0001',status='DISPATCHED_UNVERIFIED',cortex_job_id='job-1')


def test_concurrent_reservation_only_once(tmp_path):
    journal=SqliteEndpointDispatchJournal(str(tmp_path / 'journal.sqlite'))
    kwargs=dict(action_id='PACT-0002',agent_id='001',policy_decision_id='PDEC-001',approval_id=None)
    with ThreadPoolExecutor(max_workers=12) as pool:
        results=list(pool.map(lambda _: journal.reserve(**kwargs),range(24)))
    assert results.count(True)==1


def test_no_false_completion(tmp_path):
    journal=SqliteEndpointDispatchJournal(str(tmp_path / 'journal.sqlite'))
    kwargs=dict(action_id='PACT-0003',agent_id='001',policy_decision_id='PDEC-001',approval_id=None)
    journal.reserve(**kwargs)
    with pytest.raises(ValueError):
        journal.record(action_id='PACT-0003',status='completed')
    journal.record(action_id='PACT-0003',status='DISPATCH_UNKNOWN_REQUIRES_RECONCILIATION')
    assert journal.reserve(**kwargs) is False


def test_bad_identity_is_rejected(tmp_path):
    journal=SqliteEndpointDispatchJournal(str(tmp_path / 'journal.sqlite'))
    with pytest.raises(ValueError):
        journal.reserve(action_id='PACT-4', agent_id='000',policy_decision_id='PDEC-001',approval_id=None)
