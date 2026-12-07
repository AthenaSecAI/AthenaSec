#!/usr/bin/env python3
"""Separate Cortex endpoint responder.

Accepts an exact, signed action document.
Uses injected dispatch services.
Never enables live execution itself.
"""
import json
import sys
from pathlib import Path

from worker import validate

MAX_JOB_SIZE = 65536


def validate_cortex_job(document):
    if not isinstance(document, dict):
        raise ValueError("Invalid Cortex job")

    required = {"dataType", "data", "config"}
    optional = {
        "tlp", "pap", "parameters",
        "message", "description", "id",
    }

    if not required <= set(document):
        raise ValueError("Missing Cortex job fields")

    if not set(document) <= required | optional:
        raise ValueError("Unexpected Cortex fields")

    if document["dataType"] != "other":
        raise ValueError("Structured Cortex data required")

    data = document["data"]
    if not isinstance(data, dict):
        raise ValueError("Structured action required")

    expected = {"job", "action_id", "signed_document"}
    if set(data) not in (expected, expected | {"relay_credentials"}):
        raise ValueError("Invalid action envelope")

    job = data["job"]
    if not isinstance(job, dict):
        raise ValueError("Invalid action job")

    validated = validate(job)

    if not isinstance(data["signed_document"], dict):
        raise PermissionError("Signed action required")
    if "relay_credentials" in data:
        if validated["agent_id"] != "001":
            raise PermissionError("Lab credential relay is pinned to agent 001")
        from wazuh_job_credentials import validate_relay_credentials
        validate_relay_credentials(data["relay_credentials"])

    if not isinstance(data["action_id"], str):
        raise ValueError("Invalid action identifier")

    config = document["config"]
    if not isinstance(config, dict):
        raise ValueError("Invalid Cortex configuration")

    allowed_config = {
        "jobTimeout", "check_tlp", "max_tlp",
        "check_pap", "max_pap", "auto_extract_artifacts",
        "jobCache", "service", "proxy_http", "proxy_https",
        "cacerts", "proxy",
    }

    if not set(config) <= allowed_config:
        raise ValueError("Unexpected Cortex configuration")

    return validated, data


def process(document, dispatcher=None):
    validated, envelope = validate_cortex_job(document)

    if dispatcher is None:
        raise RuntimeError("Trusted Cortex endpoint dispatcher unavailable")

    result = dispatcher.dispatch(
        envelope["job"],
        action_id=envelope["action_id"],
        signed_document=envelope["signed_document"],
    )

    if (
        result.status != "DISPATCHED_UNVERIFIED"
        or result.agent_id != validated["agent_id"]
        or result.action_id != envelope["action_id"]
    ):
        raise RuntimeError("Dispatch result identity mismatch")

    return {
        "success": True,
        "full": {
            "status": "DISPATCHED_UNVERIFIED",
            "agent_id": result.agent_id,
            "action_id": result.action_id,
        },
        "operations": [],
    }


def main(argv=None):
    argv = sys.argv if argv is None else argv

    if len(argv) != 2:
        return 1

    root = Path(argv[1])

    if not root.is_dir():
        return 1

    input_file = root / "input" / "input.json"
    output_file = root / "output" / "output.json"

    try:
        if input_file.stat().st_size > MAX_JOB_SIZE:
            raise ValueError("Oversized Cortex job")

        document = json.loads(input_file.read_text(encoding="utf-8"))

        # Production dispatcher is intentionally not configured.
        from cortex_relay import build_dispatcher
        report = process(
            document,
            dispatcher=build_dispatcher(
                relay_credentials=document["data"].get("relay_credentials")
            ),
        )
        exit_code = 0

    except Exception as exc:
        safe_reasons = {
            "Invalid Cortex job",
            "Missing Cortex job fields",
            "Unexpected Cortex fields",
            "Structured Cortex data required",
            "Structured action required",
            "Invalid action envelope",
            "Invalid action job",
            "Invalid action identifier",
            "Invalid Cortex configuration",
            "Unexpected Cortex configuration",
            "Unsafe Cortex configuration override",
            "Missing responder configuration",
            "Unsupported action",
            "Invalid Cortex job",
            "Endpoint actions require structured data",
            "Structured data required",
            "Unexpected or missing action fields",
            "Target type mismatch",
            "Invalid Wazuh agent ID",
            "Invalid target",
            "Invalid PID",
            "Invalid SHA256",
            "Invalid action parameters",
            "Duration required",
            "Invalid containment duration",
            "Unexpected parameters",
            "Invalid action ID",
        }
        report = {
            "success": False,
            "errorMessage": type(exc).__name__,
            "failureReason": (
                str(exc)
                if isinstance(exc, ValueError)
                and str(exc) in safe_reasons
                else "unclassified"
            ),
        }
        exit_code = 1

    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(
        json.dumps(report, separators=(",", ":")),
        encoding="utf-8",
    )

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
