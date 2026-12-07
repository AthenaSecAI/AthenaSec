"""Deploy the reviewed Cortex source subset and refresh only the host helper."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from urllib.request import ProxyHandler, build_opener

DEVELOPMENT = Path("/home/seif/Projects/athenasec")
PRODUCTION = Path("/opt/athenasec")
ROOT = Path("/var/backups/athenasec")
HOST_ACTIVATION = PRODUCTION / "platform/infrastructure/cortex-host-verifier/activate.sh"
HOST_ACTIVATION_HASH = "0e2e0b7cd57c23387291c1aa96dfd1cd007f300eb9f12afcff8346e029ac4e3b"
PATHS = {
    "scripts/host-responders/athenasec-hostresponders/host/firewall_server.py": (
        "d4c6f01341c7682d18b366025632da86b4cebaecb2dc389d583d0f45d67706c0",
        "5304d241408b5be4f995cb809d359b8182a3a8dbcb1ba6665d2397745a5a2bcf"
    ),
    "scripts/host-responders/athenasec-hostresponders/README.md": (
        "30d8a56565b6066c0c7f8d4e9a270a5f8088a6b83f0462b0e04db561f559987a",
        "b8d7a4cb6c70892205a7d272bf3315f623d8cc87048b379a6686094de47ffe99"
    ),
    "scripts/host-responders/athenasec-hostresponders/responder/worker.py": (
        "eb21a4c93a50c8e29b5854a6df3407922d7fb9713afc0b51453560dd5abc101e",
        "f4562d2d6f31a7dce5c4172255c6e4544ac6ce2ebbab9ad6b0709bb255fb11d5"
    ),
    "scripts/host-responders/athenasec-hostresponders/responder/Dockerfile": (
        "a2f421678d6a7840e273f2310db55fc8fab88c8a66b52cea378a851643c0b01e",
        "b1e2d42fc101dda7290bd8711371cba95134d97a89c162dfd21d2fd3ff129daa"
    ),
    "scripts/host-responders/athenasec-hostresponders/responder/responders-dual-stack.json": (
        None,
        "5d1ca4147ccef727bef908b96854f216063d5533f7f85000267ad5145de2ab06"
    ),
    "scripts/host-responders/athenasec-endpoint-responder/worker.py": (
        "82d873136eaf7fd93d28544aa3b36fe005c5d778f976decf39ae0c999d99b308",
        "fa1772cc3a19fed215d498b2dc550ab4734792eb2daa47be4a2095426da49886"
    ),
    "scripts/host-responders/athenasec-endpoint-responder/agent_receiver.py": (
        "c7a35b16df185b3334589e49d25a88c0fa40d53250cf47c66f4609da9bb6ff13",
        "9d92db7a1e39a948eff2d42f83392b413187681a408aa3b3409d8a73b60ee0bc"
    ),
    "scripts/host-responders/athenasec-endpoint-responder/lab_kill_process.py": (
        "a034e680567ffbf69e23c533c12c3c540c27a5122ed3a985992e6f9049dadd8a",
        "4a68e697685480339d740f7620453c1f6478910364a6313b76e6359da235481e"
    ),
    "scripts/host-responders/athenasec-endpoint-responder/lab_suspend_user_session.py": (
        "2a9fc711c098cd07287ae8c3e693be9f6a144738bef6e4faa6f9dcd20b2892e3",
        "6e7704b28b2d0525747af361e98b6190521954bf131a29978a4471d1056d2704"
    ),
    "scripts/host-responders/athenasec-endpoint-responder/lab_reset_password.py": (
        "e794063377cf8401a9710410e754879fd84d3c1f13ee84dc234a0dda8807caaa",
        "a8871374cba44f0f46583fc3b3ec3f2193ac8dcdb9f3a2dab4a67eedfccfb2fc"
    ),
    "scripts/host-responders/athenasec-endpoint-responder/lab_lock_account.py": (
        None,
        "d16b419b12d1b938a1a62be921504b051df24893943699562b3ccc60f97f81cf"
    )
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def load_preflight():
    if os.geteuid() != 0:
        raise SystemExit("Local sudo authentication is required.")
    if not Path("/etc/athenasec/console-release.env").is_file():
        raise RuntimeError("The production console hold must be active.")
    with build_opener(ProxyHandler({})).open(
        "http://127.0.0.1:8010/api/v1/runtime/status", timeout=5,
    ) as response:
        gate = json.load(response)
    if (gate["response_mode"] != "SUPERVISED" or gate["effective_execution_enabled"]
            or "console_profile" not in gate["cortex_execution_restrictions"]):
        raise RuntimeError("Production runtime does not report the required supervised hold.")
    status = subprocess.run(
        ["/usr/bin/systemctl", "show", "--property", "ActiveState", "--value",
         "athenasec-containment-expiry.service"], check=True, capture_output=True, text=True, timeout=5,
    )
    if status.stdout.strip() != "inactive":
        raise RuntimeError("The production expiry service must be inactive.")
    if ROOT.is_symlink() or not ROOT.is_dir() or ROOT.stat().st_uid != 0:
        raise RuntimeError("The production backup directory is untrusted.")
    if HOST_ACTIVATION.is_symlink() or digest(HOST_ACTIVATION) != HOST_ACTIVATION_HASH:
        raise RuntimeError("The installed host refresh script differs from the reviewed source.")


def install(source, destination, metadata):
    descriptor, name = tempfile.mkstemp(prefix=".catalogue-release.", dir=destination.parent)
    temp = Path(name)
    os.close(descriptor)
    try:
        shutil.copyfile(source, temp)
        uid, gid, mode = metadata
        os.chown(temp, uid, gid)
        os.chmod(temp, mode)
        os.replace(temp, destination)
    finally:
        temp.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    load_preflight()
    backup = Path(tempfile.mkdtemp(prefix="cortex-catalogue-protected.", dir=ROOT))
    plan = {}
    changed = []
    for name, (original, expected) in PATHS.items():
        source = DEVELOPMENT / name
        destination = PRODUCTION / name
        if source.is_symlink() or destination.is_symlink() or digest(source) != expected:
            raise RuntimeError(f"Unreviewed file path or development source: {name}")
        if not destination.parent.is_dir() or destination.parent.is_symlink():
            raise RuntimeError(f"Untrusted production directory: {name}")
        staged = backup / "reviewed" / name
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, staged)
        if digest(staged) != expected:
            raise RuntimeError(f"Source changed during staging: {name}")
        if destination.exists():
            info = destination.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(f"Unexpected production file type: {name}")
            current = digest(destination)
            if current == expected:
                continue
            if current != original:
                raise RuntimeError(f"Production has a newer or unreviewed file: {name}")
            saved = backup / "original" / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(destination, saved)
            if digest(saved) != original:
                raise RuntimeError(f"Protected backup verification failed: {name}")
            metadata = (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        else:
            if original is not None:
                raise RuntimeError(f"An expected production file is absent: {name}")
            info = destination.parent.stat()
            metadata = (info.st_uid, info.st_gid, 0o644)
        plan[name] = (staged, original, metadata)
    print(f"Protected responder source backup: {backup}", flush=True)
    try:
        for name, (staged, original, metadata) in plan.items():
            destination = PRODUCTION / name
            if (digest(destination) if destination.exists() else None) != original:
                raise RuntimeError(f"Production changed during staging: {name}")
            install(staged, destination, metadata)
            changed.append(name)
        for name, (_, expected) in PATHS.items():
            if digest(PRODUCTION / name) != expected:
                raise RuntimeError(f"Post-copy validation failed: {name}")
        load_preflight()
        subprocess.run(["/usr/bin/bash", str(HOST_ACTIVATION)], check=True)
    except BaseException:
        for name in reversed(changed):
            _, original, metadata = plan[name]
            destination = PRODUCTION / name
            if original is None:
                destination.unlink()
            else:
                install(backup / "original" / name, destination, metadata)
        raise
    print(f"Verified {len(PATHS)} protected files and the live IPv4 host verifier. The supervised release remains held.")


if __name__ == "__main__":
    main()
