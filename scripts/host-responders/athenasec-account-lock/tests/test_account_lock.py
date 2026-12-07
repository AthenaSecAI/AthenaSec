import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "athenasec-account-lock.py"
spec = importlib.util.spec_from_file_location("account_lock", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

KEY = b"k" * 40
NOW = 1764770000


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def make_line(overrides=None, key=KEY, sig=None, drop=()):
    doc = {"version": 1, "action_id": "PACT-T-1", "op": "lock", "agent_id": "001",
           "account": "alice", "duration_minutes": 30, "privileged": False,
           "issued_at": NOW, "expires_at": NOW + 120, "nonce": "a" * 32}
    doc.update(overrides or {})
    for d in drop:
        doc.pop(d)
    signature = sig or hmac.new(key, canon(doc), hashlib.sha256).hexdigest()
    enc = base64.urlsafe_b64encode(canon({"document": doc, "signature": signature})).decode()
    return json.dumps({"version": 1, "command": "add", "parameters": {"extra_args": [enc]}})


class World:
    """Fake host: users, passwd/chage/usermod emulation, command log."""

    def __init__(self):
        self.users = {
            "alice": dict(uid=1001, gid=1001, shell="/bin/bash", locked=False, expiry=None),
            "bob": dict(uid=1002, gid=1002, shell="/bin/bash", locked=False, expiry=None),
            "svc": dict(uid=500, gid=500, shell="/bin/false", locked=False, expiry=None),
            "root": dict(uid=0, gid=0, shell="/bin/bash", locked=False, expiry=None),
        }
        self.groups = {}
        self.cmds = []
        self.fail = set()

    def runner(self, argv, timeout=20):
        self.cmds.append(argv)
        n = argv[0]
        if n in self.fail:
            return 1, ""
        if n == "passwd":
            u = self.users[argv[2]]
            return 0, "%s %s 2026-01-01 0 99999 7 -1\n" % (argv[2], "L" if u["locked"] else "P")
        if n == "chage":
            e = self.users[argv[2]]["expiry"]
            txt = "never" if e is None else datetime.strptime(e, "%Y-%m-%d").strftime("%b %d, %Y")
            return 0, "Last password change\t: x\nAccount expires\t\t\t\t\t\t: %s\n" % txt
        if n == "usermod":
            if argv[1] == "-L":
                self.users[argv[2]]["locked"] = True
            elif argv[1] == "-U":
                self.users[argv[2]]["locked"] = False
            elif argv[1] == "-e":
                v = argv[2]
                self.users[argv[3]]["expiry"] = "1970-01-02" if v == "1" else (v or None)
            return 0, ""
        return 0, ""

    def names(self, name=None):
        return [c[0] for c in self.cmds]


@pytest.fixture
def host(tmp_path):
    w = World()
    key = tmp_path / "key"
    key.write_bytes(KEY + b"\n")
    key.chmod(0o600)
    ck = tmp_path / "client.keys"
    ck.write_text("001 host any secret\n")
    env = mod.Env(
        key_file=str(key), client_keys=str(ck), never_file=str(tmp_path / "never.txt"),
        state_dir=str(tmp_path / "state"), log_file=str(tmp_path / "log" / "r.json"),
        owner_uid=os.getuid(), runner=w.runner, now=lambda: NOW + 5,
        getpwnam=lambda n: NS(pw_uid=w.users[n]["uid"], pw_gid=w.users[n]["gid"],
                              pw_shell=w.users[n]["shell"], pw_name=n) if n in w.users else (_ for _ in ()).throw(KeyError(n)),
        getpwall=lambda: [NS(pw_name=n, pw_gid=u["gid"]) for n, u in w.users.items()],
        getgrnam=lambda g: NS(gr_mem=w.groups[g], gr_gid=27) if g in w.groups else (_ for _ in ()).throw(KeyError(g)),
        is_root=lambda: True, script="/x/athenasec-account-lock.py")
    return w, env, tmp_path


def result(env):
    lines = Path(env.log_file).read_text().splitlines()
    assert len(lines) >= 1
    return json.loads(lines[-1])["athenasec_account_lock"], len(lines)


def mutating(w):
    return [c for c in w.cmds if c[0] in ("usermod", "pkill", "loginctl", "systemd-run")]


def test_lock_happy_path(host):
    w, env, _ = host
    mod.handle(make_line(), env)
    r, n = result(env)
    assert n == 1 and r["status"] == "LOCKED" and r["locked"] is True
    assert (r["action_id"], r["op"], r["account"], r["agent_id"]) == ("PACT-T-1", "lock", "alice", "001")
    assert w.users["alice"]["locked"] and w.users["alice"]["expiry"] == "1970-01-02"
    run = [c for c in w.cmds if c[0] == "systemd-run"][0]
    assert "--on-active=35m" in run and run[-2:] == ["fallback-unlock", "PACT-T-1"]
    assert ["pkill", "-KILL", "-u", "alice"] in w.cmds
    assert r["at"].endswith("Z")


@pytest.mark.parametrize("kw", [
    dict(sig="0" * 64),
    dict(key=b"z" * 40),
    dict(overrides={"issued_at": NOW - 1000, "expires_at": NOW - 880}),
    dict(overrides={"issued_at": NOW + 1000, "expires_at": NOW + 1120}),
    dict(overrides={"agent_id": "002"}),
    dict(overrides={"op": "delete"}),
    dict(overrides={"duration_minutes": 61}),
    dict(overrides={"account": "Al ice"}),
    dict(overrides={"extra": 1}),
    dict(drop=("nonce",)),
])
def test_bad_documents_refused_without_commands(host, kw):
    w, env, _ = host
    mod.handle(make_line(**kw), env)
    r, _ = result(env)
    assert r["status"] == "REFUSED"
    assert w.cmds == []


def test_garbage_input_refused(host):
    w, env, _ = host
    mod.handle("not json", env)
    assert result(env)[0]["status"] == "REFUSED" and w.cmds == []


def test_untrusted_key_mode_refused(host):
    w, env, tmp = host
    Path(env.key_file).chmod(0o640)
    mod.handle(make_line(), env)
    assert result(env)[0]["status"] == "REFUSED" and w.cmds == []


def test_replay_refused(host):
    w, env, _ = host
    mod.handle(make_line(), env)
    before = len(w.cmds)
    mod.handle(make_line(), env)
    r, n = result(env)
    assert n == 2 and r["status"] == "REFUSED" and "replay" in r["reason"]
    assert len(w.cmds) == before


@pytest.mark.parametrize("account", ["root", "svc", "ghost"])
def test_protected_or_missing_accounts_refused(host, account):
    w, env, _ = host
    mod.handle(make_line({"account": account}), env)
    assert result(env)[0]["status"] == "REFUSED"
    assert mutating(w) == []


def test_never_list_refused(host):
    w, env, tmp = host
    p = tmp / "never.txt"
    p.write_text("# comment\nalice\n")
    p.chmod(0o600)
    mod.handle(make_line(), env)
    r, _ = result(env)
    assert r["status"] == "REFUSED" and "never" in r["reason"] and mutating(w) == []


def test_last_admin_refused_then_allowed(host):
    w, env, _ = host
    w.groups["sudo"] = ["alice", "bob"]
    w.users["bob"]["locked"] = True
    mod.handle(make_line(), env)
    r, _ = result(env)
    assert r["status"] == "REFUSED" and "administrator" in r["reason"] and mutating(w) == []
    w.users["bob"]["locked"] = False
    mod.handle(make_line({"nonce": "b" * 32, "action_id": "PACT-T-2"}), env)
    assert result(env)[0]["status"] == "LOCKED"


def test_sole_admin_refused(host):
    w, env, _ = host
    w.groups["wheel"] = ["alice"]
    mod.handle(make_line(), env)
    assert result(env)[0]["status"] == "REFUSED"


def test_unlock_restores_prior_state(host):
    w, env, _ = host
    w.users["alice"]["expiry"] = "2030-05-06"
    mod.handle(make_line(), env)
    assert w.users["alice"]["expiry"] == "1970-01-02"
    mod.handle(make_line({"op": "unlock", "duration_minutes": 0, "action_id": "PACT-T-9",
                          "nonce": "c" * 32}), env)
    r, _ = result(env)
    assert r["status"] == "UNLOCKED" and r["locked"] is False
    assert not w.users["alice"]["locked"] and w.users["alice"]["expiry"] == "2030-05-06"
    assert ["systemctl", "stop", "athenasec-account-lock-PACT-T-1.timer"] in w.cmds


def test_unlock_does_not_unlock_prelocked_account(host):
    w, env, _ = host
    w.users["alice"]["locked"] = True
    mod.handle(make_line(), env)
    mod.handle(make_line({"op": "unlock", "duration_minutes": 0, "action_id": "PACT-T-9",
                          "nonce": "c" * 32}), env)
    r, _ = result(env)
    assert r["status"] == "UNLOCKED" and r["locked"] is True
    assert w.users["alice"]["locked"] is True
    assert ["usermod", "-U", "alice"] not in w.cmds


def test_unlock_without_recorded_lock_refused(host):
    w, env, _ = host
    mod.handle(make_line({"op": "unlock", "duration_minutes": 0}), env)
    assert result(env)[0]["status"] == "REFUSED" and mutating(w) == []


def test_timer_failure_rolls_back(host):
    w, env, _ = host
    w.fail.add("systemd-run")
    mod.handle(make_line(), env)
    assert result(env)[0]["status"] == "FAILED"
    assert not w.users["alice"]["locked"] and w.users["alice"]["expiry"] is None


def test_fallback_unlock(host):
    w, env, _ = host
    mod.handle(make_line(), env)
    rec = mod.fallback_unlock("PACT-T-1", env)["athenasec_account_lock"]
    assert rec["status"] == "UNLOCKED" and not w.users["alice"]["locked"]
    # nothing left to undo
    assert mod.fallback_unlock("PACT-T-1", env)["athenasec_account_lock"]["status"] == "REFUSED"


def test_fallback_unlock_requires_root_and_known_lock(host):
    w, env, _ = host
    mod.handle(make_line(), env)
    env.is_root = lambda: False
    assert mod.fallback_unlock("PACT-T-1", env)["athenasec_account_lock"]["status"] == "REFUSED"
    assert w.users["alice"]["locked"]
    env.is_root = lambda: True
    assert mod.fallback_unlock("PACT-OTHER", env)["athenasec_account_lock"]["status"] == "REFUSED"
    assert w.users["alice"]["locked"]


def test_main_wires_stdin_and_fallback(host, capsys):
    w, env, _ = host
    assert mod.main([], io.StringIO(make_line()), env) == 0
    assert mod.main(["fallback-unlock", "PACT-T-1"], None, env) == 0
    assert mod.main([], io.StringIO("junk"), env) == 1
