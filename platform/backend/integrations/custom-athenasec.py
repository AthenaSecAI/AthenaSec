#!/var/ossec/framework/python/bin/python3

from __future__ import annotations

import json
import sys
from typing import Any
from urllib.error import (
    HTTPError,
    URLError,
)
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


TIMEOUT_SECONDS = 180

INTEGRATION_HEADER = (
    "X-AthenaSec-Integration-Key"
)


def load_alert(
    alert_file_path: str,
) -> dict[str, Any]:
    with open(
        alert_file_path,
        "r",
        encoding="utf-8",
    ) as alert_file:
        alert = json.load(
            alert_file
        )

    if not isinstance(
        alert,
        dict,
    ):
        raise ValueError(
            "Wazuh alert must be a JSON object."
        )

    return alert


def build_request(
    alert: dict[str, Any],
    api_key: str,
    hook_url: str,
) -> Request:
    body = json.dumps(
        alert
    ).encode(
        "utf-8"
    )

    return Request(
        url=hook_url,
        data=body,
        headers={
            "Content-Type": (
                "application/json"
            ),
            INTEGRATION_HEADER: (
                api_key
            ),
        },
        method="POST",
    )


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_alert(
    alert: dict[str, Any],
    api_key: str,
    hook_url: str,
    *,
    durable: bool = False,
) -> dict[str, Any]:
    request = build_request(alert, api_key, hook_url)
    host = urlsplit(hook_url).hostname
    loopback = host in {"localhost", "127.0.0.1", "::1"}
    if durable and loopback:
        request.add_header("X-AthenaSec-Wazuh-Delivery", "durable")
    proxy = ProxyHandler({}) if loopback else ProxyHandler()
    opener = build_opener(proxy, RejectRedirects())
    with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
        status = response.status
        if status != 200 and not (durable and loopback and status == 202):
            raise RuntimeError(f"AthenaSec returned HTTP {response.status}.")
        result = json.load(response)

    expected_id = f"wazuh:{alert['id']}"
    if not isinstance(result, dict) or result.get("alert_id") != expected_id:
        raise ValueError("AthenaSec did not acknowledge this Wazuh alert ID.")
    if status == 202 and result.get("receipt") != "durable":
        raise ValueError("AthenaSec did not confirm durable receipt.")
    return result


def main(
    argv: list[str] | None = None,
) -> int:
    arguments = (
        sys.argv
        if argv is None
        else argv
    )

    if len(arguments) < 4:
        print(
            (
                "Usage: custom-athenasec.py "
                "<alert_file> "
                "<api_key> "
                "<hook_url>"
            ),
            file=sys.stderr,
        )

        return 2

    alert_file_path = (
        arguments[1]
    )

    api_key = (
        arguments[2]
    )

    hook_url = (
        arguments[3]
    )

    if not alert_file_path:
        print(
            "Alert file path is missing.",
            file=sys.stderr,
        )

        return 2

    if not api_key:
        print(
            "AthenaSec integration key "
            "is missing.",
            file=sys.stderr,
        )

        return 2

    if not hook_url:
        print(
            "AthenaSec hook URL is missing.",
            file=sys.stderr,
        )

        return 2

    try:
        alert = load_alert(
            alert_file_path
        )

        send_alert(
            alert,
            api_key,
            hook_url,
            durable=True,
        )

    except FileNotFoundError as exc:
        print(
            (
                "AthenaSec integration "
                f"alert file error: {exc}"
            ),
            file=sys.stderr,
        )

        return 1

    except json.JSONDecodeError as exc:
        print(
            (
                "AthenaSec integration "
                f"JSON error: {exc}"
            ),
            file=sys.stderr,
        )

        return 1

    except HTTPError as exc:
        print(
            (
                "AthenaSec integration "
                f"HTTP error: {exc.code}"
            ),
            file=sys.stderr,
        )

        return 1

    except URLError as exc:
        print(
            (
                "AthenaSec integration "
                f"connection error: "
                f"{exc.reason}"
            ),
            file=sys.stderr,
        )

        return 1

    except (
        ValueError,
        RuntimeError,
    ) as exc:
        print(
            (
                "AthenaSec integration "
                f"error: {exc}"
            ),
            file=sys.stderr,
        )

        return 1

    except Exception as exc:
        print(
            (
                "AthenaSec integration "
                f"unexpected error: {exc}"
            ),
            file=sys.stderr,
        )

        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(
        main()
    )