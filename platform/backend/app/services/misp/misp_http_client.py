from ipaddress import ip_address

import httpx

from app.schemas import (
    MISPEnrichment,
    MISPMatch,
)
from app.services.misp.misp_client import (
    MISPIndicator,
)


THREAT_LEVEL_MAP = {
    "1": "high",
    "2": "medium",
    "3": "low",
    "4": "unknown",
}


class HttpMISPClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        http_client: httpx.Client | None = None,
        verify=True,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.http_client = (
            http_client
            if http_client is not None
            else httpx.Client(
                timeout=30.0,
                # True, False or an SSL context (app/services/http_tls.py)
                verify=verify,
            )
        )

    def enrich(
        self,
        indicators: list[MISPIndicator],
    ) -> MISPEnrichment:
        queried_indicators: list[str] = []
        matches: list[MISPMatch] = []

        for (
            indicator_type,
            indicator_value,
        ) in indicators:
            queried_indicators.append(
                indicator_value
            )

            response = self.http_client.post(
                (
                    f"{self.base_url}/"
                    "attributes/restSearch"
                ),
                headers={
                    "Authorization": self.api_key,
                    "Accept": "application/json",
                    "Content-Type": (
                        "application/json"
                    ),
                },
                json={
                    "returnFormat": "json",
                    "type": indicator_type,
                    "value": indicator_value,
                },
            )

            if not response.is_success:
                raise RuntimeError(
                    "MISP request failed with "
                    f"status {response.status_code}."
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise RuntimeError(
                    "MISP returned invalid JSON."
                ) from exc

            result = payload.get("response") if isinstance(payload, dict) else None
            attributes = result.get("Attribute") if isinstance(result, dict) else None

            if not isinstance(
                attributes,
                list,
            ):
                raise RuntimeError(
                    "MISP response contains an "
                    "invalid Attribute payload."
                )

            for attribute in attributes:
                if not isinstance(attribute, dict) or any(
                    not isinstance(attribute.get(field), str) or not attribute[field].strip()
                    for field in ("type", "value")
                ):
                    raise RuntimeError("MISP response contains an invalid attribute.")
                if attribute["type"] != indicator_type:
                    continue
                normalized_value = attribute["value"]
                if indicator_type in {"ip-src", "ip-dst"}:
                    try:
                        requested_ip = ip_address(indicator_value)
                        observed_ip = ip_address(attribute["value"])
                    except ValueError:
                        continue
                    if requested_ip != observed_ip:
                        continue
                    normalized_value = str(observed_ip)
                elif attribute["value"] != indicator_value:
                    continue
                event = attribute.get("Event", {})
                if not isinstance(event, dict):
                    raise RuntimeError("MISP response contains an invalid Event payload.")
                event_id = attribute.get("event_id", event.get("id"))
                event_reference = str(event_id) if type(event_id) in (int, str) else ""
                if (not event_reference.isascii() or not event_reference.isdecimal()
                        or len(event_reference) > 20 or not event_reference.strip("0")):
                    raise RuntimeError("MISP match has no valid event reference.")
                if event.get("id") is not None and str(event["id"]) != event_reference:
                    raise RuntimeError("MISP match has inconsistent event references.")

                threat_level_id = str(
                    event.get(
                        "threat_level_id",
                        "4",
                    )
                )

                matches.append(
                    MISPMatch(
                        indicator_type=str(
                            attribute.get(
                                "type",
                                indicator_type,
                            )
                        ),
                        indicator_value=normalized_value,
                        event_id=event_reference,
                        event_info=str(
                            event.get(
                                "info",
                                "",
                            )
                        ),
                        threat_level=(
                            THREAT_LEVEL_MAP.get(
                                threat_level_id,
                                "unknown",
                            )
                        ),
                    )
                )

        return MISPEnrichment(
            queried_indicators=queried_indicators,
            matches=matches,
        )