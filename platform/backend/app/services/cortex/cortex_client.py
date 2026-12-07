from app.services.cortex.enforcement_binding import canonical_containment
from app.services.cortex.remote_firewall_grant import make_remote_grant
import re
import time
import httpx


def check_cortex_job_identity(job, job_id, responder_id, *, terminal):
    if any(job[field] != job_id for field in ("id", "_id") if field in job):
        raise RuntimeError("Cortex job identity mismatch.")
    if terminal and not any(field in job for field in ("id", "_id")):
        raise RuntimeError("Cortex report is missing its job identifier.")

    # Cortex 4 exposes workerId and may also return the legacy analyzerId.
    responders = [job[field] for field in ("workerId", "analyzerId") if field in job]
    if (terminal and not responders) or any(value != responder_id for value in responders):
        raise RuntimeError("Cortex report does not match the configured responder.")


class HttpCortexClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        responder_id: str,
        http_client: httpx.Client | None = None,
        verify=True,
        require_job_identity=False,
        enforcement_id=None,
        enforcement_kind=None,
        monitored_asset=None,
        current_firewall_policy=None,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.responder_id = responder_id
        self.require_job_identity = require_job_identity or enforcement_id is not None
        self.enforcement_id = enforcement_id
        self.enforcement_kind = enforcement_kind
        self.monitored_asset = monitored_asset
        self.current_firewall_policy = current_firewall_policy

        self.http_client = (
            http_client
            if http_client is not None
            else httpx.Client(
                timeout=30.0,
                # True, False or an SSL context (app/services/http_tls.py)
                verify=verify,
            )
        )

    def run_responder(
        self,
        action: str,
        target: str,
        *,
        on_job=None,
        action_id=None,
        duration_minutes=None,
    ) -> dict:
        if action not in {
            "block_ip",
            "unblock_ip",
            "verify_block_ip",
        }:
            raise ValueError(
                "Unsupported Cortex action: "
                f"{action}"
            )

        is_range = "/" in target
        if is_range:
            canonical_containment(target, "network")
            if self.enforcement_id is None:
                raise ValueError("Range dispatch requires an enrolled enforcement identity")
        dispatch = {
            "data": target,
            "dataType": "athenasec:cidr" if is_range else "ip",
        }
        if self.enforcement_kind in {"endpoint_firewall", "network_firewall"} and action != "verify_block_ip":
            if not callable(on_job):
                raise PermissionError("Remote mutation requires the durable Cortex dispatch journal")
            dispatch["parameters"] = {
                "athenasec_firewall_grant": make_remote_grant(
                    self.enforcement_id, action, target, action_id, duration_minutes,
                    current_policy=self.current_firewall_policy,
                ),
            }
        response = self.http_client.post(
            (
                f"{self.base_url}/api/responder/"
                f"{self.responder_id}/run"
            ),
            headers={
                "Authorization": (
                    f"Bearer {self.api_key}"
                ),
                "Content-Type": (
                    "application/json"
                ),
            },
            json=dispatch,
        )

        if response.status_code >= 400:
            raise RuntimeError(
                "Cortex responder request failed "
                f"with HTTP {response.status_code}."
            )

        try:
            payload = response.json()

        except ValueError as exc:
            raise RuntimeError(
                "Cortex returned an invalid "
                "JSON response."
            ) from exc

        if not isinstance(payload, dict):
            raise RuntimeError("Invalid Cortex response")

        if payload.get("success") is False:
            raise RuntimeError(
                "Cortex responder reported failure: "
                f"{payload.get('errorMessage', 'unknown error')}"
            )

        return self._await_report(payload, target, action=action, on_job=on_job)

    def _await_report(self, payload, target, *, action, on_job=None):
        if not isinstance(payload, dict):
            raise RuntimeError("Invalid Cortex response")

        job_id = payload.get("id") or payload.get("_id")

        # Preserve compatibility with synchronous responders.
        if job_id is None:
            if self.require_job_identity:
                raise RuntimeError("Structured Cortex requires a job identifier.")
            if payload.get("status") in {"Waiting", "InProgress"}:
                raise RuntimeError("Cortex returned an unidentified pending job")
            if payload.get("success") is not True:
                raise RuntimeError("Cortex synchronous responder did not confirm success")
            return payload

        if not isinstance(job_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{5,128}", job_id
        ):
            raise RuntimeError("Invalid Cortex job identifier")

        if payload.get("data") != target:
            raise RuntimeError("Cortex job target mismatch")

        if self.require_job_identity:
            check_cortex_job_identity(payload, job_id, self.responder_id, terminal=False)

        if on_job is not None:
            on_job(self.responder_id, job_id)

        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            report = self.read_job_report(job_id, target, action=action)
            if report is not None:
                return report
            time.sleep(1)

        raise RuntimeError("Cortex job completion timeout; execution is unverified")

    def _read_job(self, job_id):
        if not isinstance(job_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{5,128}", job_id):
            raise RuntimeError("Invalid Cortex job identifier")
        response = self.http_client.get(
            f"{self.base_url}/api/job/{job_id}/report",
            headers={"Authorization": f"Bearer {self.api_key}"},
            timeout=15.0,
        )

        if response.status_code != 200:
            raise RuntimeError(
                f"Cortex job report HTTP {response.status_code}"
            )

        try:
            job = response.json()
        except ValueError as exc:
            raise RuntimeError("Invalid Cortex job report JSON") from exc

        if not isinstance(job, dict):
            raise RuntimeError("Invalid Cortex job report")

        return job

    def confirm_native_worker_open_denied(self, job_id, target):
        """Check a terminal native interpreter failure which precedes worker execution."""
        if self.enforcement_id is not None or not self.require_job_identity:
            raise PermissionError("A pinned native Cortex responder is required.")
        job = self._read_job(job_id)
        check_cortex_job_identity(job, job_id, self.responder_id, terminal=True)
        report = job.get("report")
        expected = "python: can't open file '/worker.py': [Errno 13] Permission denied"
        return (
            job.get("data") == target and job.get("status") == "Failure"
            and isinstance(report, dict) and report.get("success") is False
            and all(isinstance(message, str) and message.rstrip("\r\n") == expected
                    for message in (job.get("errorMessage"), report.get("errorMessage")))
        )

    def read_job_report(self, job_id, target, *, action=None):
        """Read a single job report for a previously recorded dispatch."""
        job = self._read_job(job_id)
        if self.require_job_identity:
            check_cortex_job_identity(job, job_id, self.responder_id, terminal=True)
        if job.get("id", job_id) != job_id:
            raise RuntimeError("Cortex job identity mismatch")

        if job.get("data") != target:
            raise RuntimeError("Cortex completed job target mismatch")

        status = job.get("status")

        if status == "Failure":
            raise RuntimeError(
                f"Cortex responder job failed: {job_id}"
            )

        if status in {"Deleted", "Error"}:
            raise RuntimeError(
                f"Cortex responder job terminated: {status}"
            )

        if status == "Success":
            report = job.get("report")

            if not isinstance(report, dict):
                raise RuntimeError(
                    "Completed Cortex job has no structured report"
                )

            if report.get("success") is not True:
                raise RuntimeError(
                    "Cortex responder report did not confirm success"
                )

            if not isinstance(report.get("full"), dict):
                raise RuntimeError(
                    "Cortex report missing structured full data"
                )

            if self.require_job_identity:
                full = report["full"]
                blocked = full.get("blocked")
                reported_target = full.get("target")
                try:
                    kind = "network" if "/" in target else "ip"
                    same_target = canonical_containment(reported_target, kind) == canonical_containment(target, kind)
                except ValueError:
                    same_target = False
                if self.enforcement_id is not None and (
                    full.get("enforcement_id") != self.enforcement_id or full.get("operation") != action
                ):
                    raise RuntimeError("Cortex report enforcement identity or operation mismatch.")
                if not same_target or not isinstance(blocked, bool):
                    raise RuntimeError("Cortex report lacks an exact target and observed block state.")
                if action in {"block_ip", "unblock_ip"} and blocked != (action == "block_ip"):
                    raise RuntimeError("Cortex report does not confirm the requested enforcement state.")

            return {
                **report,
                "cortex_job_id": job_id,
                "cortex_job_status": status,
            }

        if status not in {"Waiting", "InProgress"}:
            raise RuntimeError(
                "Unexpected Cortex job state"
            )

        return None
