"""Receiver quarantine reports success only after independent state check."""
from pathlib import Path
from unittest.mock import patch
import io
import json
import sys
import pytest
import agent_receiver

ACTION = {'action':'quarantine_file','action_id':'PACT-PROOF-77','agent_id':'001','target_type':'file','target':'a'*64,'parameters':{}}


def _invoke(monkeypatch, verified=True, verify_raises=False):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    monkeypatch.setattr(sys,'stdin',io.StringIO('{}\n'))
    captured=io.StringIO()
    monkeypatch.setattr(sys,'stdout',captured)
    with patch('secure_receiver.parse_authorized_message',return_value=ACTION), \
         patch('lab_quarantine_file.execute_quarantine_file',return_value={'status':'EXECUTED_UNVERIFIED'}), \
         patch('lab_quarantine_file.verify_quarantine_file',side_effect=RuntimeError('verify failure') if verify_raises else None,return_value=verified) as verifier, \
         patch('lab_quarantine_file.rollback_quarantine_file',return_value={'status':'ROLLBACK_VERIFIED'}) as rollback:
        exitcode=agent_receiver.main()
        return exitcode,json.loads(captured.getvalue()),verifier.call_count,rollback.call_count


def test_verified_quarantine_reports_endpoint_verified(monkeypatch):
    code,body,verifies,rollbacks=_invoke(monkeypatch,verified=True)
    assert code==0 and body['status']=='ENDPOINT_VERIFIED' and body['success'] is True
    assert verifies==1 and rollbacks==0


def test_unverified_quarantine_rejected_and_rollback_attempted(monkeypatch):
    code,body,verifies,rollbacks=_invoke(monkeypatch,verified=False)
    assert code!=0 and body['status']=='REJECTED' and body['success'] is False
    assert verifies==1 and rollbacks==1


def test_verifier_exception_rejected_and_rollback_attempted(monkeypatch):
    code,body,verifies,rollbacks=_invoke(monkeypatch,verify_raises=True)
    assert code!=0 and body['status']=='REJECTED' and body['success'] is False
    assert verifies==1 and rollbacks==1
