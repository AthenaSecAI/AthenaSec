#!/usr/bin/env python3
"""AthenaSec Cortex 3+/4 responder using file-based jobs."""

import ipaddress
import json
import struct
import sys
import urllib.error
import urllib.request
from pathlib import Path

ALLOWED_ACTIONS = {
    "block_ip",
    "unblock_ip",
    "verify_block_ip",
}

def host_url():
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    gateways = set()
    for line in routes:
        interface, destination, gateway, flags, *_ = line.split()
        if destination == "00000000" and int(flags, 16) & 3 == 3:
            gateways.add(ipaddress.IPv4Address(struct.pack("<I", int(gateway, 16))))
    address, = gateways
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise PermissionError("Missing valid Cortex bridge route")
    return f"http://{address}:18765"


def job_paths(argument):
    path = Path(argument)

    if path.is_dir():
        return (
            path / "input" / "input.json",
            path / "output" / "output.json",
        )

    if path.name == "input.json" and path.parent.name == "input":
        return (
            path,
            path.parent.parent / "output" / "output.json",
        )

    raise ValueError("invalid Cortex job path")


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = path.with_name("output.json.tmp")
    temporary.write_text(
        json.dumps(report, separators=(",", ":")),
        encoding="utf-8",
    )
    temporary.replace(path)


def execute(job):
    if not isinstance(job, dict):
        raise ValueError("invalid job document")

    if job.get("dataType") != "ip":
        raise ValueError("dataType must be ip")

    target = job.get("data")
    if not isinstance(target, str):
        raise ValueError("target must be string")

    ip = ipaddress.ip_address(target)
    if isinstance(ip, ipaddress.IPv6Address) and (ip.scope_id is not None or ip.ipv4_mapped is not None):
        raise ValueError("Only native unscoped IP addresses are supported")

    config = job.get("config")
    if not isinstance(config, dict):
        raise ValueError("missing responder configuration")

    action = config.get("action")
    token = config.get("auth_token")

    if action not in ALLOWED_ACTIONS:
        raise ValueError("unsupported responder action")

    if not isinstance(token, str) or not token:
        raise ValueError("missing host authorization token")

    request = urllib.request.Request(
        f"{host_url()}/{action}",
        data=json.dumps({"target": str(ip)}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    # Do not route host-firewall calls through HTTP proxies.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )

    try:
        with opener.open(request, timeout=15) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"host firewall returned HTTP {exc.code}"
        ) from None
    except urllib.error.URLError:
        raise RuntimeError(
            "host firewall is unreachable"
        ) from None

    if not isinstance(result, dict):
        raise ValueError("invalid host response")

    if result.get("success") is not True:
        raise RuntimeError("host firewall rejected operation")

    full = result.get("full")

    if not isinstance(full, dict):
        raise ValueError("host response missing full result")

    if full.get("target") != str(ip):
        raise ValueError("host response target mismatch")

    if not isinstance(full.get("blocked"), bool):
        raise ValueError("host response missing block state")

    if action == "block_ip" and not full["blocked"]:
        raise ValueError("block enforcement not verified")

    if action == "unblock_ip" and full["blocked"]:
        raise ValueError("unblock enforcement not verified")

    return {
        "success": True,
        "full": {
            "target": str(ip),
            "blocked": full["blocked"],
            "message": action,
        },
        "operations": [],
    }


def main():
    if len(sys.argv) != 2:
        print(
            "Expected Cortex job-directory argument",
            file=sys.stderr,
        )
        return 1

    try:
        input_path, output_path = job_paths(sys.argv[1])
    except ValueError:
        print("Invalid Cortex job path", file=sys.stderr)
        return 1

    try:
        with input_path.open(encoding="utf-8") as stream:
            job = json.load(stream)

        report = execute(job)
        exit_code = 0

    except Exception as exc:
        # Never expose tokens or raw configuration in the report.
        report = {
            "success": False,
            "errorMessage": type(exc).__name__,
        }
        exit_code = 1

    try:
        write_report(output_path, report)
    except OSError:
        print("Cannot write Cortex output", file=sys.stderr)
        return 1

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
