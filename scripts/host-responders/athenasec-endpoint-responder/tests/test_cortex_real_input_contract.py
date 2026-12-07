import sys
from pathlib import Path

import pytest

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

from cortex_endpoint_worker import validate_cortex_job


def test_actual_cortex_metadata_does_not_bypass_authorization():
    document = {
        "dataType": "other",
        "data": {
            "probe": "INVALID_NO_SIGNED_AUTHORIZATION",
        },
        "config": {
            "jobTimeout": 30,
            "check_tlp": True,
            "max_tlp": 2,
            "check_pap": True,
            "max_pap": 2,
        },
        "tlp": 0,
        "pap": 0,
        "parameters": {},
    }

    with pytest.raises((ValueError, PermissionError)):
        validate_cortex_job(document)


def test_unrecognized_cortex_fields_rejected():
    with pytest.raises(ValueError):
        validate_cortex_job({
            "dataType": "other",
            "data": {},
            "config": {},
            "unexpected": "value",
        })
