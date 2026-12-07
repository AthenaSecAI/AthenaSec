"""Prepare Cortex clean testing while preserving the live console hold."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import build_opener, ProxyHandler

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

ROOT = Path("/opt/athenasec")
BACKEND = ROOT / "platform/backend"
PACKAGE = Path(__file__).resolve().parent
PG = Path("/usr/lib/postgresql/16/bin")
WORK_ROOT = Path("/home/seif/.local/state/athenasec-work")
if __name__ == "__main__":
    sys.path.insert(0, str(BACKEND))
    sys.path.insert(0, str(PACKAGE))
from maintenance import (  # noqa: E402
    build_reset_manifest, delete_operational_rows, protection_addresses, reset_blockers,
    seed_protections, table_counts, validate_reset_schema, wazuh_responses_to_archive,
)


def run(arguments, **kwargs):
    return subprocess.run([str(argument) for argument in arguments], check=True, **kwargs)


def operation(label, function, failures):
    try:
        function()
    except Exception as error:
        failures.append(label)
        detail = str(error) if type(error) is ValueError else type(error).__name__
        print(f"{label} blocked. {detail}", file=sys.stderr, flush=True)


def require_console_hold():
    if not Path("/etc/athenasec/console-release.env").is_file():
        raise ValueError("The approved console environment file must be in place.")
    opener = build_opener(ProxyHandler({}))
    with opener.open("http://127.0.0.1:8010/api/v1/runtime/status", timeout=5) as response:
        status = json.load(response)
    if (status["response_mode"] != "SUPERVISED" or status["effective_execution_enabled"]
            or "console_profile" not in status["cortex_execution_restrictions"]):
        raise ValueError("The running runtime must be supervised with the console hold in force.")
    for service in ("athenasec-containment-expiry", "athenasec-wazuh-forwarder"):
        state = run(["/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", service],
                    capture_output=True, text=True).stdout.strip()
        if state != "inactive":
            raise ValueError(f"{service} must be inactive.")


def postgres_client_environment(dsn):
    mappings = {
        "host": "PGHOST", "hostaddr": "PGHOSTADDR", "port": "PGPORT", "user": "PGUSER",
        "password": "PGPASSWORD", "dbname": "PGDATABASE", "sslmode": "PGSSLMODE",
        "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY",
        "connect_timeout": "PGCONNECT_TIMEOUT",
    }
    values = conninfo_to_dict(dsn)
    if values.keys() - mappings.keys() or "dbname" not in values:
        raise ValueError("Unreviewed PostgreSQL connection options prevent safe backup.")
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **{mappings[key]: value for key, value in values.items()}}


def installed_database_url():
    pid = int(run([
        "/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "athenasec-backend.service",
    ], text=True, capture_output=True, timeout=5).stdout.strip())
    if pid <= 1:
        raise ValueError("The installed backend must be running for target verification.")
    environment = dict(
        item.decode().split("=", 1)
        for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
        if b"=" in item
    )
    target = environment.get("ATHENASEC_DATABASE_URL", "")
    settings = conninfo_to_dict(target)
    if (
        settings.get("dbname") != "athenasec"
        or settings.get("host") not in {"127.0.0.1", "localhost", "/var/run/postgresql"}
        or settings.get("port", "5432") != "5432"
        or settings.get("hostaddr", "127.0.0.1") != "127.0.0.1"
    ):
        raise ValueError("The effective backend database does not match the reviewed local target.")
    return target


@contextmanager
def restore_cluster():
    owner = WORK_ROOT.stat().st_uid
    if owner == 0:
        raise ValueError("A non-root owner is required for the isolated restore cluster.")
    actor = pwd.getpwuid(owner).pw_name
    temporary = Path(tempfile.mkdtemp(prefix="restore-", dir=WORK_ROOT / "tmp"))
    started = False
    try:
        shutil.chown(temporary, actor)
        prefix = ["/usr/sbin/runuser", "-u", actor, "--"]
        run([*prefix, PG / "initdb", "-U", "postgres", "-A", "trust", "--no-locale", "-E", "UTF8", "-D", temporary / "data"],
            stdout=subprocess.DEVNULL)
        run([*prefix, PG / "pg_ctl", "-D", temporary / "data", "-l", temporary / "postgres.log",
             "-o", f"-c listen_addresses='' -c unix_socket_directories={temporary} -p 55483", "-w", "start"],
            stdout=subprocess.DEVNULL)
        started = True
        yield temporary, prefix
    finally:
        if started:
            run([*prefix, PG / "pg_ctl", "-D", temporary / "data", "-w", "-m", "fast", "stop"],
                stdout=subprocess.DEVNULL)
        shutil.rmtree(temporary)


def verify_backup(archive, expected_counts):
    with restore_cluster() as (socket, prefix):
        run([*prefix, PG / "createdb", "-U", "postgres", "-h", socket, "-p", "55483", "athenasec_restore"])
        with archive.open("rb") as stream:
            run([*prefix, PG / "pg_restore", "--exit-on-error", "--no-owner", "--no-privileges",
                 "-U", "postgres", "-h", socket, "-p", "55483", "-d", "athenasec_restore"], stdin=stream)
        with psycopg.connect(host=str(socket), port=55483, dbname="athenasec_restore", user="postgres",
                             options="-c default_transaction_read_only=on", connect_timeout=5) as restored:
            if table_counts(restored) != expected_counts:
                raise ValueError("The restored backup does not match the production table counts.")


def empty_host_set():
    result = run(["/usr/sbin/nft", "-j", "list", "set", "ip", "athenasec", "blocked_ips"],
                 capture_output=True, text=True)
    sets = [entry["set"] for entry in json.loads(result.stdout)["nftables"] if "set" in entry]
    if (len(sets) != 1 or sets[0].get("name") != "blocked_ips"
            or sets[0].get("type") != "ipv4_addr" or sets[0].get("elem")):
        raise ValueError("The dedicated host enforcement set must be known and empty.")


def replay_support_running():
    opener = build_opener(ProxyHandler({}))
    with opener.open("http://127.0.0.1:8010/health", timeout=5) as response:
        return response.headers.get("X-AthenaSec-Wazuh-Archive") == "1"


def wait_for_replay_backend():
    for _ in range(30):
        try:
            require_console_hold()
            if replay_support_running():
                return
        except OSError:
            pass
        time.sleep(1)
    raise ValueError("The restarted backend did not report Wazuh archive support.")


@contextmanager
def quiesce_backend():
    service = "athenasec-backend.service"
    run(["/usr/bin/systemctl", "stop", service])
    try:
        yield
    finally:
        run(["/usr/bin/systemctl", "start", service])
        wait_for_replay_backend()


def require_reset_ready(connection, *, before_upgrade=False):
    if blockers := reset_blockers(connection):
        raise ValueError("; ".join(blockers))
    if before_upgrade:
        revisions = connection.execute("SELECT version_num FROM alembic_version").fetchall()
        if revisions not in ([("0014",)], [("0015",)], [("0016",)]):
            raise ValueError("The replay upgrade requires a reviewed schema revision.")
    else:
        validate_reset_schema(connection)
    wazuh_responses_to_archive(connection)
    empty_host_set()


def reset(dsn, *, approved_sha256=None):
    require_console_hold()
    with psycopg.connect(dsn, connect_timeout=5, options="-c default_transaction_read_only=on") as connection:
        require_reset_ready(connection, before_upgrade=True)
        revision = connection.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        if not approved_sha256:
            raise ValueError("The reset requires an explicitly approved manifest checksum.")
        if revision == "0014" or hashlib.sha256(manifest_bytes(connection)).hexdigest() != approved_sha256:
            raise ValueError("The current database scope differs from the reviewed reset manifest.")
    run(["/usr/bin/python3", "-I", BACKEND / "integrations/verify-wazuh-manager.py"])
    protected = Path(tempfile.mkdtemp(prefix="clean-test-reset.", dir=WORK_ROOT / "backups"))
    print(f"Protected reset archive and delivery window: {protected}", flush=True)
    with record_delivery_window(protected):
        if not replay_support_running():
            run(["/usr/bin/systemctl", "restart", "athenasec-backend.service"])
            wait_for_replay_backend()
        reset_with_verified_backup(dsn, protected, approved_sha256=approved_sha256)


def manifest_bytes(connection):
    return json.dumps(build_reset_manifest(connection), sort_keys=True, indent=2).encode() + b"\n"


@contextmanager
def record_delivery_window(protected):
    # The direct Manager sender has no local retry queue. Record the UTC interval
    # so delivery can be checked against the Manager's original alert history.
    with (protected / "manager-delivery-window.txt").open("x") as stream:
        stream.write(f"Started UTC: {datetime.now(timezone.utc).isoformat()}\n")
        stream.flush()
        os.fsync(stream.fileno())
        try:
            yield
        finally:
            stream.write(f"Ended UTC: {datetime.now(timezone.utc).isoformat()}\n")


def reset_with_verified_backup(dsn, protected, *, approved_sha256):
    with quiesce_backend():
        with psycopg.connect(dsn, connect_timeout=5, options="-c lock_timeout=5000") as connection:
            connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            tables = validate_reset_schema(connection)
            connection.execute(sql.SQL("LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE").format(
                sql.SQL(", ").join(sql.Identifier("public", name) for name in (*tables, "wazuh_delivery_receipts")),
            ))
            require_reset_ready(connection)
            manifest = manifest_bytes(connection)
            if hashlib.sha256(manifest).hexdigest() != approved_sha256:
                raise ValueError("The locked database scope differs from the reviewed reset manifest.")
            (protected / "approved-reset-manifest.json").write_bytes(manifest)
            counts = table_counts(connection)
            snapshot = connection.execute("SELECT pg_export_snapshot()").fetchone()[0]
            archive = protected / "operational-before.dump"
            with archive.open("xb") as stream:
                run([PG / "pg_dump", "--format=custom", "--snapshot", snapshot],
                    env=postgres_client_environment(dsn), stdout=stream)
            verify_backup(archive, counts)
            with archive.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            (protected / "SHA256SUMS").write_text(digest + "  " + archive.name + "\n")
            print(f"Protected backup restored and verified: {protected}", flush=True)
            empty_host_set()
            delete_operational_rows(connection, counts)
        with psycopg.connect(dsn, connect_timeout=5, options="-c default_transaction_read_only=on") as connection:
            if any(table_counts(connection)[name] for name in tables):
                raise ValueError("The reset committed, but operational rows appeared before the backend restarted.")
    print("Operational rows cleared. Wazuh acknowledgements, original audits, users and policies preserved.")


def main():
    if os.geteuid() != 0:
        raise SystemExit("Perform the consolidated procedure from a private terminal using sudo.")
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run", action="store_true", help="Print the reviewed PostgreSQL scope without making changes.")
    modes.add_argument("--reset-only", action="store_true", help="Run only the guarded operational reset.")
    modes.add_argument("--prepare-verifier", action="store_true", help="Run the existing controlled verifier setup.")
    parser.add_argument("--approved-manifest-sha256", help="SHA-256 of the explicitly approved dry-run output.")
    args = parser.parse_args()
    os.umask(0o077)
    dsn = installed_database_url()
    failures = []
    if args.dry_run:
        with psycopg.connect(dsn, connect_timeout=5, options="-c default_transaction_read_only=on") as connection:
            connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            sys.stdout.buffer.write(manifest_bytes(connection))
        return 0
    if args.reset_only and not args.approved_manifest_sha256:
        parser.error("--reset-only requires --approved-manifest-sha256")
    require_console_hold()
    if args.reset_only:
        operation("Operational database reset", lambda: reset(dsn, approved_sha256=args.approved_manifest_sha256), failures)
        return 1 if failures else 0

    def seed():
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            version, count = seed_protections(connection, dsn, protection_addresses(PACKAGE / "protected-addresses.txt"),
                                               os.getenv("SUDO_USER") or "maintenance administrator")
        print(f"Policy version {version}. Editable protections changed: {count}.")

    operation("Administrator-managed protections", seed, failures)
    operation("Isolated kernel acceptance", lambda: run([
        "/usr/bin/unshare", "--net", "/usr/bin/bash", PACKAGE / "isolated-network.sh",
        os.readlink("/proc/self/ns/net"),
    ]), failures)
    operation("Host verifier activation", lambda: run([
        "/usr/bin/bash", ROOT / "platform/infrastructure/cortex-host-verifier/activate.sh",
    ]), failures)
    require_console_hold()
    if failures:
        print("Incomplete steps: " + ", ".join(failures), file=sys.stderr)
        return 1
    print("Clean-test preparation complete. The supervised console hold remains active.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        raise SystemExit(f"Consolidated maintenance stopped ({type(error).__name__}).") from None
