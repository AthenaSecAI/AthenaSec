"""Finish the reviewed production deployment while retaining the console hold."""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

PROJECT = Path("/opt/athenasec")
BACKEND = PROJECT / "platform/backend"
BACKUPS = Path("/var/backups/athenasec")
BACKEND_UNIT = "athenasec-backend.service"
PYTHON = Path("/usr/bin/python3")
SYSTEMCTL = Path("/usr/bin/systemctl")
OPENER = build_opener(ProxyHandler({}))
BASE = "http://127.0.0.1:8010"
MAIN = BACKEND / "app/main.py"
OLD_MAIN_PATH = "platform/backend/app/main.py"
PRODUCTION_CACHES = (
    ".pytest_cache",
    "platform/backend/.pytest_cache",
    "scripts/host-responders/athenasec-endpoint-responder/.pytest_cache",
)


def execute(argv, **kwargs):
    return subprocess.run([str(argument) for argument in argv], check=True, **kwargs)


def systemctl_value(unit, name):
    return execute([SYSTEMCTL, "show", "-p", name, "--value", unit],
                   text=True, capture_output=True, timeout=5).stdout.strip()


def digest(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Expected a regular file: {path}")
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def checked(path, expected):
    if digest(path) != expected:
        raise ValueError(f"Checksum changed: {path}")
    return path


def status():
    with OPENER.open(BASE + "/api/v1/runtime/status", timeout=5) as response:
        return json.load(response)


def check_hold():
    if not Path("/etc/athenasec/console-release.env").is_file():
        raise ValueError("The console hold must be installed.")
    state = status()
    if (state["response_mode"] != "SUPERVISED"
            or state["effective_execution_enabled"]
            or "console_profile" not in state["cortex_execution_restrictions"]):
        raise ValueError("The backend must report its supervised console hold.")
    if systemctl_value("athenasec-containment-expiry.service", "ActiveState") != "inactive":
        raise ValueError("The containment expiry service must be inactive.")
    if systemctl_value(BACKEND_UNIT, "User") != "athenasec":
        raise ValueError("The backend must use its dedicated non-root service account.")
    return state


def check_web_and_stop():
    state = check_hold()
    if state.get("browser_stop_available") is not True:
        raise ValueError("The backend does not expose the Administrator stop capability.")
    with OPENER.open(BASE + "/health", timeout=5) as response:
        if response.headers.get("X-AthenaSec-Wazuh-Archive") != "1":
            raise ValueError("The backend must understand archived Wazuh acknowledgements.")
    try:
        with OPENER.open(Request(BASE + "/api/v1/runtime/control/stop", method="POST"), timeout=5):
            pass
    except HTTPError as error:
        if error.code not in (401, 403):
            raise
    else:
        raise ValueError("The stop endpoint accepted unauthenticated access.")
    with OPENER.open("http://127.0.0.1:5180/", timeout=7) as response:
        if response.status != 200:
            raise ValueError("The production web service did not respond.")


def wait_for(check):
    for _ in range(30):
        try:
            check()
            return
        except (OSError, ValueError):
            time.sleep(1)
    check()


def replace_main(data, ownership):
    fd, name = tempfile.mkstemp(prefix=".final-rollback.", dir=MAIN.parent)
    pending = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.chown(pending, ownership.st_uid, ownership.st_gid)
        os.chmod(pending, stat.S_IMODE(ownership.st_mode))
        os.replace(pending, MAIN)
    finally:
        pending.unlink(missing_ok=True)


def restart_backend(manifest, backup):
    checked(MAIN, manifest["reviewed_main"])
    if check_hold().get("browser_stop_available") is True:
        check_web_and_stop()
        return
    archive = checked(Path(manifest["rollback_tar"]), manifest["rollback_tar_sha256"])
    with tarfile.open(archive, "r:gz") as opened:
        member = opened.getmember(OLD_MAIN_PATH)
        if not member.isfile():
            raise ValueError("Unexpected backend fallback archive entry.")
        with opened.extractfile(member) as stream:
            previous = stream.read()
    if sha256(previous).hexdigest() != manifest["rollback_main"]:
        raise ValueError("Unreviewed backend fallback source.")
    (backup / "previous-live-main.py").write_bytes(previous)
    shutil.copy2(MAIN, backup / "reviewed-main.py")
    metadata = MAIN.lstat()
    try:
        execute([SYSTEMCTL, "restart", BACKEND_UNIT], timeout=45)
        wait_for(check_web_and_stop)
    except Exception:
        print("Backend activation failed. Restoring the previous main module.", flush=True)
        replace_main(previous, metadata)
        execute([SYSTEMCTL, "restart", BACKEND_UNIT], timeout=45)
        wait_for(check_hold)
        raise


def report_database_guard():
    pid = int(systemctl_value(BACKEND_UNIT, "MainPID"))
    if pid <= 1:
        raise ValueError("The installed backend has no usable service process.")
    key = b"ATHENASEC_DATABASE_URL="
    env = (Path("/proc") / str(pid) / "environ").read_bytes().split(b"\0")
    values = [entry[len(key):] for entry in env if entry.startswith(key)]
    if len(values) != 1 or not values[0]:
        raise ValueError("The active backend database setting could not be resolved.")
    code = r'''
from pathlib import Path
import os, psycopg, sys
backend = Path("/opt/athenasec/platform/backend")
sys.path.insert(0, str(backend))
sys.path.insert(0, str(backend.parent / "infrastructure/cortex-clean-test"))
from maintenance import reset_blockers, wazuh_responses_to_archive
with psycopg.connect(os.environ["ATHENASEC_DATABASE_URL"], connect_timeout=5,
                     options="-c default_transaction_read_only=on -c statement_timeout=5000") as db:
    blockers = reset_blockers(db)
    print("Database revision:", db.execute("SELECT version_num FROM alembic_version").fetchone()[0])
    print("Preserved accounts:", db.execute("SELECT count(*) FROM athenasec_web_users").fetchone()[0])
    print("Reconstructible Wazuh acknowledgements:", len(wazuh_responses_to_archive(db)))
    print("Operational reset deferred:", ", ".join(blockers) if blockers else "reviewed recovery hold")
'''
    execute(
        ["/usr/sbin/runuser", "-u", "athenasec", "--", BACKEND / ".venv/bin/python", "-I", "-B", "-c", code],
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "ATHENASEC_DATABASE_URL": os.fsdecode(values[0])},
        timeout=20,
    )


def archive_caches(backup):
    for name in PRODUCTION_CACHES:
        path = PROJECT / name
        if not path.exists():
            continue
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"Unreviewed cache path: {path}")
        destination = backup / "relocated-caches" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        path.rename(destination)
        print(f"Relocated test cache: {name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Local sudo authentication is required.")
    os.umask(0o077)
    if not stat.S_ISREG(args.manifest.lstat().st_mode):
        raise ValueError("Activation manifest must be a regular file.")
    manifest_bytes = args.manifest.read_bytes()
    if sha256(manifest_bytes).hexdigest() != args.manifest_sha256:
        raise ValueError("The activation manifest differs from its reviewed checksum.")
    manifest = json.loads(manifest_bytes)
    for name, expected in manifest["dependencies"].items():
        checked(PROJECT / name, expected)
    check_hold()
    report_database_guard()
    if BACKUPS.is_symlink() or BACKUPS.stat().st_uid != 0:
        raise ValueError("The production backup directory must be root-owned.")
    backup = Path(tempfile.mkdtemp(prefix="final-activation.", dir=BACKUPS))
    snapshot = checked(Path(manifest["database_snapshot"]), manifest["database_snapshot_sha256"])
    shutil.copyfile(snapshot, backup / snapshot.name)
    checked(backup / snapshot.name, manifest["database_snapshot_sha256"])
    print(f"Protected final activation archive: {backup}", flush=True)
    failures = []
    try:
        execute([PYTHON, "-I", "-B", PROJECT / "platform/infrastructure/cortex-host-verifier/deploy-catalogue.py"])
    except (OSError, subprocess.SubprocessError):
        failures.append("protected responder deployment")
    try:
        restart_backend(manifest, backup)
        execute([PYTHON, "-I", "-B", BACKEND / "integrations/verify-wazuh-manager.py"], timeout=30)
    except (OSError, ValueError, subprocess.SubprocessError):
        failures.append("backend activation or Wazuh verification")
    else:
        archive_caches(backup)
        report_database_guard()
    if failures:
        raise SystemExit("Incomplete activation steps: " + ", ".join(failures))
    print("Verified backend stop route, unauthenticated rejection, website, Wazuh route and production hold.")
    print("Use the existing Administrator session for the authenticated browser stop acceptance.")


if __name__ == "__main__":
    main()
