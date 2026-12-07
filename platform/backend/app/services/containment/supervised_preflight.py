"""Check prerequisites for supervised Cortex and expiry without requesting enforcement or editing services."""

import argparse
from contextlib import nullcontext
import ipaddress
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import psycopg
from dotenv import dotenv_values

from app.services.cortex.host_input_binding import native_unicast
from app.services.cortex.cortex_config import (
    StructuredCortexConfigurationError,
    build_structured_cortex_runtime_from_env,
    probe_ip_responder_inventory,
)
from app.services.http_tls import tls_verify
from app.services.policy.action_catalogue import target_is_protected, validate_action_policy
from app.services.policy.action_policy_store import PostgresActionPolicyStore, current_or_default
from app.services.runtime.runtime_control_store import PostgresRuntimeControlStore


_MULTICAST = ipaddress.IPv4Network("224.0.0.0/4")
_CORTEX_SETTINGS = (
    "CORTEX_URL", "CORTEX_API_KEY", "CORTEX_CA_BUNDLE", "CORTEX_VERIFY_SSL",
    "CORTEX_BLOCK_IP_RESPONDER_ID", "CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID",
    "CORTEX_UNBLOCK_IP_RESPONDER_ID",
)
_TRUE = {"1", "true", "yes", "on"}


def load_environment(paths):
    settings = {}
    for path in paths:
        with path.open() as stream:
            settings.update({key: value for key, value in dotenv_values(stream=stream, interpolate=False).items()
                             if value is not None})
    return settings


def environment_blockers(backend, worker, *, include_console_hold=True):
    blockers = []
    for label, settings in (("Backend", backend), ("Expiry worker", worker)):
        if settings.get("ATHENASEC_PERSISTENCE_BACKEND", "postgres").strip().lower() != "postgres":
            blockers.append(f"{label} requires PostgreSQL target coordination.")
        if settings.get("AUTONOMOUS_RESPONSE_ENABLED", "").strip().lower() not in _TRUE:
            blockers.append(f"{label} is missing the structured execution environment gate.")
        if include_console_hold and settings.get("ATHENASEC_CONSOLE_ONLY", "").strip().lower() in _TRUE:
            blockers.append(f"{label} environment contains the console-only hold.")
    for key in ("ATHENASEC_DATABASE_URL", *_CORTEX_SETTINGS):
        if backend.get(key, "").strip() != worker.get(key, "").strip():
            blockers.append(f"Backend and expiry worker disagree on {key}.")
    try:
        url = urlparse(backend.get("CORTEX_URL", "").strip())
        if url.scheme != "https" or not url.hostname:
            raise ValueError
    except ValueError:
        blockers.append("Supervised release requires verified HTTPS for Cortex.")
    return blockers


def active_host_ipv6_scopes():
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "athenasec-host-firewall.service"],
        check=True, capture_output=True, text=True, timeout=5,
    )
    pid = int(result.stdout)
    if pid <= 1:
        raise ValueError("Host verifier is inactive")
    proc = Path("/proc") / str(pid)
    installed = b"/usr/local/libexec/athenasec/firewall_server.py"
    if proc.stat().st_uid != 0 or installed not in (proc / "cmdline").read_bytes().split(b"\0"):
        raise ValueError("Host verifier process identity is untrusted")
    key = b"ATHENASEC_HOST_IPV6_SCOPES="
    values = [entry[len(key):] for entry in (proc / "environ").read_bytes().split(b"\0") if entry.startswith(key)]
    if len(values) != 1 or not values[0]:
        raise ValueError("Active host verifier has no explicit IPv6 scopes")
    return tuple(ipaddress.IPv6Network(scope.strip()) for scope in values[0].decode("ascii").split(","))


def verify_ipv6_release(policy, host_scopes, probe_targets, observe):
    """Cover every published IPv6 scope with an authenticated, read-only observation."""
    if policy is None or validate_action_policy(policy):
        return False
    scopes = [ipaddress.ip_network(scope, strict=False) for scope in policy.authorized_block_targets or ()]
    scopes = [scope for scope in scopes if scope.version == 6]
    probes = [ipaddress.IPv6Address(target) for target in probe_targets]
    if not scopes or not probes:
        return False
    if any(not native_unicast(scope.network_address) or not any(scope.subnet_of(host) for host in host_scopes) for scope in scopes):
        return False
    if any(not native_unicast(ip) or ip.ipv4_mapped or ip.scope_id or ip.is_multicast
           or target_is_protected(str(ip), policy.never_block)
           or not any(ip in scope for scope in scopes) for ip in probes):
        return False
    if any(not any(ip in scope for ip in probes) for scope in scopes):
        return False
    for ip in dict.fromkeys(probes):
        report = observe(str(ip))
        full = report.get("full")
        if (report.get("success") is not True or report.get("operations") != []
                or not isinstance(full, dict) or full.get("target") != str(ip)
                or full.get("blocked") is not False):
            return False
    return True


def release_blockers(
    policy, control, expiry_counts, *, console_hold, ipv6_verified=False, benchmark_verified=False,
):
    blockers = []
    if console_hold:
        blockers.append("The installed console release still holds Cortex execution and the expiry service.")
    if control is None or control.response_mode != "SUPERVISED" or not control.operator_execution_enabled:
        blockers.append("Persisted runtime controls must authorize supervised operation.")
    if policy is None or not policy.authorized_block_targets:
        blockers.append("An administrator must publish explicit authorized IPv4 enforcement scopes.")
    else:
        try:
            networks = [ipaddress.ip_network(scope, strict=False) for scope in policy.authorized_block_targets]
        except ValueError:
            blockers.append("The published enforcement scopes are invalid.")
        else:
            if any(network.version == 6 for network in networks) and not ipv6_verified:
                blockers.append("The installed host responder requires IPv4 enforcement scopes until the scoped IPv6 path is verified.")
            if any(
                network.version == 4 and (not native_unicast(network.network_address) or not native_unicast(network.broadcast_address) or network.overlaps(_MULTICAST))
                and not (benchmark_verified and network == ipaddress.IPv4Network("198.18.0.10/32"))
                for network in networks
            ):
                blockers.append("The installed host responder rejects non-global special-use IPv4 targets outside its isolated benchmark exception.")
    if policy is not None:
        if validate_action_policy(policy):
            blockers.append("The saved action policy must pass mandatory protection validation.")
        if not any(entry.enabled and entry.action == "block_ip" and entry.mode == "approval" for entry in policy.whitelist):
            blockers.append("The saved policy must require operator approval for temporary IP blocks.")
    if any(expiry_counts.get(status) for status in ("FAILED", "CLAIMED", "PENDING")):
        blockers.append("Outstanding containment obligations require review before expiry activation.")
    return blockers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotenv", action="append", type=Path,
                        help="Backend environment file, repeat in systemd precedence order.")
    parser.add_argument("--worker-dotenv", action="append", type=Path,
                        help="Expiry worker environment file, repeat in systemd precedence order.")
    parser.add_argument("--ipv6-probe-target", action="append", default=[],
                        help="Read-only Cortex verification of an approved address in each published IPv6 scope.")
    parser.add_argument("--candidate-benchmark-release", action="store_true",
                        help="Validate the shared candidate service environment for the isolated benchmark binding.")
    args = parser.parse_args()
    if args.candidate_benchmark_release:
        if args.dotenv or args.worker_dotenv or args.ipv6_probe_target:
            parser.error("The benchmark candidate uses one shared service environment and IPv4 only.")
        settings = worker = dict(os.environ)
    else:
        if not args.dotenv or not args.worker_dotenv:
            parser.error("Backend and expiry environment files are required.")
        settings = load_environment(args.dotenv)
        worker = load_environment(args.worker_dotenv)
    os.environ["ATHENASEC_POSTGRES_SCHEMA_BOOTSTRAP"] = "false"
    for name in _CORTEX_SETTINGS:
        if name in settings:
            os.environ[name] = settings[name]
        else:
            os.environ.pop(name, None)
    dsn = settings["ATHENASEC_DATABASE_URL"]
    with psycopg.connect(
        dsn, connect_timeout=5, options="-c default_transaction_read_only=on -c statement_timeout=5000",
    ) as connection:
        def shared_connection(*_args, **_kwargs):
            return nullcontext(connection)

        policy = current_or_default(PostgresActionPolicyStore(dsn, connect=shared_connection))
        control = PostgresRuntimeControlStore(dsn, connect=shared_connection).get_state()
        counts = dict(connection.execute("SELECT status, count(*) FROM containment_expiries GROUP BY status").fetchall())

    try:
        runtime = build_structured_cortex_runtime_from_env()
        trusted_tls = tls_verify("CORTEX") is not False
        adapters = runtime is not None and trusted_tls
    except StructuredCortexConfigurationError:
        adapters = False
    blockers = environment_blockers(settings, worker)
    ipv6_verified = False
    benchmark_verified = False
    if args.candidate_benchmark_release:
        target = "198.18.0.10"
        scope = tuple(ipaddress.ip_network(value, strict=False) for value in policy.authorized_block_targets or ())
        if settings.get("ATHENASEC_CORTEX_BOUND_TEST_TARGET") != target:
            blockers.append("The shared environment does not bind execution to the disposable benchmark source.")
        elif scope != (ipaddress.IPv4Network(f"{target}/32"),):
            blockers.append(f"Publish exactly {target}/32 as the authorized scope before releasing the benchmark profile.")
        elif target_is_protected(target, policy.never_block):
            blockers.append("The benchmark target is protected by the published policy.")
        elif adapters and not blockers:
            try:
                inventory = probe_ip_responder_inventory()
                if not all(item["listed"] is True for item in inventory["responders"].values()):
                    raise ValueError("Missing authenticated Cortex responders")
                report = runtime.verifier.client.run_responder("verify_block_ip", target)
                full = report.get("full") or {}
                benchmark_verified = (
                    report.get("success") is True and report.get("operations") == []
                    and full.get("target") == target and full.get("blocked") is False
                )
            except Exception:
                benchmark_verified = False
            if not benchmark_verified:
                blockers.append("The benchmark binding did not pass authenticated read-only Cortex verification.")
    # The console and policy gates still apply. An observation may run while the console
    # hold is active, but requires TLS and matching trusted responder configuration.
    if (args.ipv6_probe_target and adapters
            and not environment_blockers(settings, worker, include_console_hold=False)):
        try:
            ipv6_verified = verify_ipv6_release(
                policy, active_host_ipv6_scopes(), args.ipv6_probe_target,
                lambda target: runtime.verifier.client.run_responder("verify_block_ip", target),
            )
        except Exception:
            ipv6_verified = False
        if not ipv6_verified:
            blockers.append("Read-only IPv6 release verification failed.")
    blockers += release_blockers(
        policy, control, counts, console_hold=not args.candidate_benchmark_release and Path("/etc/athenasec/console-release.env").is_file(),
        ipv6_verified=ipv6_verified, benchmark_verified=benchmark_verified,
    )
    if not adapters:
        blockers.append("The three structured Cortex adapters must use verified TLS.")
    print(json.dumps({"local_adapters_initialized": adapters, "ipv6_path_verified": ipv6_verified,
                      "expiry_counts": counts, "blockers": blockers}))
    return 1 if blockers else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit(f"Read-only supervised preflight unavailable ({type(error).__name__}).") from None
