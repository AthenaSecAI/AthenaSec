"""Check the production Manager hook without replaying alerts or printing keys."""

import argparse
import difflib
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from xml.etree import ElementTree

WAZUH = Path("/var/ossec")
SOURCE = Path(__file__).with_name("custom-athenasec.py")
SENDER = WAZUH / "integrations/custom-athenasec"
KNOWN_SENDER_SHA256 = "bc69e53efd20d52b7ec0d9853f682bcedb2202648aa98d585ee29b272fc23bf2"
PREVIOUS_TESTED_SENDER_SHA256 = "b5bc91511e7e5a1f2a7c522f0dc0d0ce97ea9e9812befb0853ce796c40de2c71"
INGEST_PATH = "/api/v1/integrations/wazuh/alerts"


def production_hook(text):
    # ossec.conf can contain more than one ossec_config element.
    text = re.sub(r"^\s*<\?xml[^?]*\?>", "", text.lstrip("\ufeff"))
    root = ElementTree.fromstring(f"<configuration>{text}</configuration>")
    hooks = []
    for integration in root.findall("./ossec_config/integration"):
        address = urlsplit(integration.findtext("hook_url", "").strip())
        if address.path == INGEST_PATH and address.port == 8010:
            hooks.append((integration, address))
    if len(hooks) != 1:
        raise ValueError(f"Expected one configured AthenaSec hook on port 8010, found {len(hooks)}.")
    integration, address = hooks[0]
    if (
        integration.findtext("name", "").strip() != "custom-athenasec"
        or address.scheme != "http"
        or address.hostname not in {"localhost", "127.0.0.1"}
        or address.username is not None
        or address.password is not None
        or address.query
        or address.fragment
    ):
        raise ValueError("The port 8010 hook must use custom-athenasec and the local loopback API.")
    if integration.findtext("alert_format", "").strip() != "json":
        raise ValueError("The Manager hook must send JSON alert files.")
    return integration, address.geturl()


def status_for_empty_payload(address, key):
    class RejectRedirects(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    request = Request(address, data=b"{}", method="POST", headers={
        "Content-Type": "application/json",
        "X-AthenaSec-Integration-Key": key,
    })
    try:
        with build_opener(ProxyHandler({}), RejectRedirects()).open(request, timeout=5) as reply:
            return reply.status
    except HTTPError as error:
        return error.code


def count_recent_origins(path, minimum_level):
    counts = Counter()
    try:
        with path.open("rb") as stream:
            end = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, end - 1024 * 1024))
            if stream.tell():
                stream.readline()
            for line in stream:
                try:
                    event = json.loads(line)
                    agent = event["agent"]["id"]
                    if agent in {"000", "001"} and int(event["rule"]["level"]) >= minimum_level:
                        counts[agent] += 1
                except (KeyError, TypeError, ValueError):
                    continue
    except FileNotFoundError:
        return None
    return counts


def known_sender_revision(current):
    digest = hashlib.sha256(current).hexdigest()
    if digest == KNOWN_SENDER_SHA256:
        return "historical_30_seconds"
    if digest == PREVIOUS_TESTED_SENDER_SHA256:
        return "previous_tested_sender"

    # Normalize this exact assignment only. Comparing the resulting whole-file
    # digest rejects every other edit, including changes to the interpreter or URL.
    normalized, matches = re.subn(
        rb"(?m)^TIMEOUT_SECONDS = 180(?=\r?$)", b"TIMEOUT_SECONDS = 30", current,
    )
    if matches == 1 and hashlib.sha256(normalized).hexdigest() == KNOWN_SENDER_SHA256:
        return "historical_with_180_second_timeout"
    return None


def save_unknown_sender_diff(current):
    try:
        historical = subprocess.check_output(
            ["/usr/sbin/runuser", "-u", "seif", "--", "/usr/bin/git", "-C", "/opt/athenasec", "show",
             "df837f5:platform/backend/integrations/custom-athenasec.py"],
            stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return
    if hashlib.sha256(historical).hexdigest() != KNOWN_SENDER_SHA256:
        return

    backup = Path(tempfile.mkdtemp(prefix="wazuh-manager-sender-review.", dir="/var/backups/athenasec"))
    report = backup / "installed-vs-historical.diff"
    with report.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.writelines(difflib.diff_bytes(
            difflib.unified_diff, historical.splitlines(keepends=True), current.splitlines(keepends=True),
            fromfile=b"historical custom-athenasec", tofile=b"installed custom-athenasec",
        ))
    print(f"Protected full-file comparison: {report}")


def activate_known_sender():
    if SENDER.is_symlink() or not SENDER.is_file():
        raise ValueError("The installed Manager sender is missing or is a symlink.")
    current = SENDER.read_bytes()
    candidate = SOURCE.read_bytes()
    if current == candidate:
        print("Manager sender already matches the verified application source.")
        return
    revision = known_sender_revision(current)
    if revision is None:
        print("Installed Manager sender SHA-256:", hashlib.sha256(current).hexdigest())
        save_unknown_sender_diff(current)
        raise ValueError("The installed Manager sender differs beyond the reviewed timeout change. Review before replacing it.")
    print("Verified the entire installed Manager sender revision:", revision)

    backup = Path(tempfile.mkdtemp(prefix="wazuh-manager-sender.", dir="/var/backups/athenasec"))
    saved = backup / SENDER.name
    shutil.copy2(SENDER, saved)
    saved.chmod(0o600)
    if saved.read_bytes() != current:
        raise ValueError("Failed to verify the sender backup.")
    metadata = SENDER.stat()
    fd, temporary = tempfile.mkstemp(prefix=".custom-athenasec.", dir=SENDER.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(candidate)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, metadata.st_uid, metadata.st_gid)
        shutil.copystat(SENDER, temporary)
        if SENDER.read_bytes() != current:
            raise ValueError("The installed Manager sender changed during preflight.")
        os.replace(temporary, SENDER)
    finally:
        Path(temporary).unlink(missing_ok=True)
    print(f"Updated the known Manager sender. Protected backup: {backup}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-known-sender", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run the Manager audit with local sudo authentication.")

    integration, address = production_hook((WAZUH / "etc/ossec.conf").read_text())
    print("One direct custom-athenasec JSON Manager hook targets the loopback API on port 8010.")
    minimum_level = int(integration.findtext("level", "0").strip())
    print(f"Manager hook minimum level: {minimum_level}")
    print("Additional Manager filters:", ", ".join(
        name for name in ("rule_id", "group", "event_location") if integration.findtext(name, "").strip()
    ) or "none")
    counts = count_recent_origins(WAZUH / "logs/alerts/alerts.json", minimum_level)
    if counts is not None:
        print("Agent alerts meeting the minimum level in the bounded JSON log sample:",
              f"000={counts['000']} 001={counts['001']}")

    status = subprocess.check_output(
        ["/usr/bin/systemctl", "show", "--value", "-p", "ActiveState", "athenasec-wazuh-forwarder.service"],
        text=True,
    ).strip()
    if status != "inactive":
        raise ValueError("The file forwarder must be inactive to verify this sole delivery route.")

    key = integration.findtext("api_key", "").strip()
    if not key:
        raise ValueError("The Manager hook integration key is missing.")
    pid = int(subprocess.check_output(
        ["/usr/bin/systemctl", "show", "--value", "-p", "MainPID", "athenasec-backend.service"], text=True,
    ))
    if pid <= 1:
        raise ValueError("The production backend is inactive.")
    environment = dict(entry.split(b"=", 1) for entry in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in entry)
    if not hmac.compare_digest(environment.get(b"ATHENASEC_WAZUH_INGEST_KEY", b""), key.encode()):
        raise ValueError("The Manager hook key differs from the running backend integration key.")
    print("The Manager hook key matches the running backend.")

    transport = status_for_empty_payload(address, key)
    print(f"Authenticated empty-payload probe returned HTTP {transport}.")
    if transport != 400:
        raise ValueError("The production route did not authenticate and reject the empty alert.")

    if not SENDER.is_file():
        raise ValueError("The Manager sender executable is missing.")
    if subprocess.run(
        ["/usr/sbin/runuser", "-u", "wazuh", "--", "/usr/bin/test", "-x", str(SENDER)], check=False,
    ).returncode:
        raise ValueError("The Wazuh service account cannot execute the Manager sender.")
    if args.install_known_sender:
        interpreter = "/var/ossec/framework/python/bin/python3"
        verify = "import pathlib, sys; compile(pathlib.Path(sys.argv[1]).read_bytes(), sys.argv[1], 'exec')"
        if subprocess.run(
            ["/usr/sbin/runuser", "-u", "wazuh", "--", interpreter, "-I", "-c", verify, str(SOURCE)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        ).returncode:
            raise ValueError("The bundled Wazuh Python could not read or compile the candidate.")
        activate_known_sender()


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(str(error)) from None
    except Exception as error:
        raise SystemExit(f"Manager hook check failed ({type(error).__name__}).") from None
