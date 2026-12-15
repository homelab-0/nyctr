"""Encryption key files: protected reads, explicit creation, and first-start rules."""

import base64
import fcntl
import os
import stat
import subprocess
import sys
import time
import traceback
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import live_app, live_signin
from cryptography.fernet import Fernet, InvalidToken
from fastapi.testclient import TestClient
from test_collection_store import POSTGRES, postgres_database

from nyctr import secret_key as storage
from nyctr.config import Settings

CANARY = b"fabricated-model-key-NEVER-A-REAL-CREDENTIAL"


def ring(path, *keys):
    """Write test-only Fernet keys with the operator's documented file permissions."""
    path.write_bytes(b"\n".join(keys) + b"\n")
    path.chmod(0o600)
    return path


def refused(operation):
    """A refusal is always the same fixed message, including its displayed traceback."""
    with pytest.raises(storage.KeyUnavailable) as error:
        operation()
    shown = "".join(traceback.format_exception(error.type, error.value, error.tb))
    assert str(error.value) == str(storage.KeyUnavailable())
    assert CANARY.decode() not in shown
    return str(error.value)


def test_authenticated_roundtrip_is_randomized_and_keeps_canary_out_of_ciphertext(tmp_path):
    path = ring(tmp_path / "keyring", Fernet.generate_key())
    first, second = storage.seal(CANARY, path), storage.seal(CANARY, path)
    assert first != second and CANARY not in first + second
    assert storage.unseal(first, path) == storage.unseal(second, path) == CANARY
    damaged = bytearray(base64.urlsafe_b64decode(first))
    damaged[-1] ^= 1
    for token in (first[:-8], base64.urlsafe_b64encode(damaged), b"invalid-token"):
        refused(lambda token=token: storage.unseal(token, path))
    ring(path, Fernet.generate_key())
    refused(lambda: storage.unseal(first, path))


def test_rotation_and_restore_reread_the_file_on_each_operation(tmp_path):
    old, new = Fernet.generate_key(), Fernet.generate_key()
    path = ring(tmp_path / "keyring", old)
    original = storage.seal(CANARY, path)
    ring(path, new, old)
    assert storage.unseal(original, path) == CANARY
    rotated = storage.seal(storage.unseal(original, path), path)
    assert Fernet(new).decrypt(rotated) == CANARY
    with pytest.raises(InvalidToken):
        Fernet(old).decrypt(rotated)
    ring(path, new)
    assert storage.unseal(rotated, path) == CANARY
    refused(lambda: storage.unseal(original, path))
    ring(path, old)  # a matching old backup still opens its own ciphertext
    assert storage.unseal(original, path) == CANARY
    path.unlink()
    refused(lambda: storage.unseal(original, path))
    refused(lambda: storage.seal(CANARY, path))
    assert not path.exists()  # no repair or process-only key fallback


@pytest.mark.parametrize("contents", [b"", b"\n", b"not-a-key\n", b"A" * 4097])
def test_empty_malformed_and_oversized_files_are_not_repaired(tmp_path, contents):
    path = tmp_path / "keyring"
    path.write_bytes(contents)
    path.chmod(0o600)
    refused(lambda: storage.read_keyring(path))
    assert path.read_bytes() == contents


def test_the_keyring_is_bounded_distinct_and_canonical(tmp_path):
    key = Fernet.generate_key()
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    alias = key[:-2] + bytes([alphabet[alphabet.index(key[-2]) ^ 1]]) + b"="
    assert base64.urlsafe_b64decode(alias) == base64.urlsafe_b64decode(key)
    path = tmp_path / "keyring"
    for contents in (key + b"\n" + key, key + b"\n\n", key + b"\r\n", b" " + key,
                     alias, b"\n".join(Fernet.generate_key() for _ in range(4))):
        path.write_bytes(contents)
        path.chmod(0o600)
        refused(lambda: storage.read_keyring(path))
    ring(path, key, Fernet.generate_key(), Fernet.generate_key())
    assert storage.unseal(storage.seal(CANARY, path), path) == CANARY


@pytest.mark.parametrize("mode", [0o644, 0o620, 0o602, 0o604, 0o666])
def test_exposed_or_writable_key_files_are_refused(tmp_path, mode):
    path = ring(tmp_path / "keyring", Fernet.generate_key())
    path.chmod(mode)
    refused(lambda: storage.read_keyring(path))


def test_owner_and_group_checks_use_the_opened_descriptor(tmp_path, monkeypatch):
    path = ring(tmp_path / "keyring", Fernet.generate_key())
    path.chmod(0o440)
    real = os.fstat
    metadata = {"st_uid": 0, "st_gid": os.getegid()}

    def changed(descriptor):
        actual = real(descriptor)
        return SimpleNamespace(st_mode=actual.st_mode, st_size=actual.st_size, **metadata)

    monkeypatch.setattr(os, "fstat", changed)
    assert storage.unseal(storage.seal(CANARY, path), path) == CANARY  # root-owned projected file
    metadata["st_gid"] = max([os.getegid(), *os.getgroups()]) + 1
    refused(lambda: storage.read_keyring(path))
    metadata.update(st_gid=os.getegid(), st_uid=max(1, os.geteuid()) + 1)
    refused(lambda: storage.read_keyring(path))


def test_projected_symlink_target_is_checked_and_projection_can_change(tmp_path):
    first = ring(tmp_path / "first", Fernet.generate_key())
    second = ring(tmp_path / "second", Fernet.generate_key())
    projection = tmp_path / "..data"
    projection.symlink_to(first)
    path = tmp_path / "keyring"
    path.symlink_to(projection)
    token = storage.seal(CANARY, path)
    first.chmod(0o644)
    refused(lambda token=token: storage.unseal(token, path))
    first.chmod(0o600)
    projection.unlink()
    projection.symlink_to(second)
    refused(lambda token=token: storage.unseal(token, path))
    assert storage.unseal(storage.seal(CANARY, path), path) == CANARY


def test_fifo_is_refused_without_waiting_for_a_writer(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo, 0o600)
    code = ("from nyctr.secret_key import read_keyring, KeyUnavailable; import sys\n"
            "try: read_keyring(sys.argv[1])\n"
            "except KeyUnavailable: sys.exit(0)\n"
            "sys.exit(1)")
    result = subprocess.run([sys.executable, "-c", code, str(fifo)], capture_output=True, timeout=5)
    assert result.returncode == 0 and result.stdout == result.stderr == b""
    refused(lambda: storage.read_keyring(tmp_path))  # directory
    refused(lambda: storage.read_keyring(Path("/dev/null")))  # device


def test_growth_past_the_read_bound_is_refused_even_when_initial_size_is_small(tmp_path, monkeypatch):
    path = ring(tmp_path / "keyring", Fernet.generate_key())
    path.write_bytes(b"x" * 4097)
    actual = path.stat()
    monkeypatch.setattr(os, "fstat", lambda _fd: SimpleNamespace(
        st_uid=actual.st_uid, st_gid=actual.st_gid, st_mode=actual.st_mode, st_size=0))
    refused(lambda: storage.read_keyring(path))


def test_io_failures_are_fixed_and_never_print_the_os_message(tmp_path, monkeypatch, capsys):
    name = tmp_path / CANARY.decode()

    def fail(*_args, **_kwargs):
        raise PermissionError(str(name))

    monkeypatch.setattr(os, "open", fail)
    refused(lambda: storage.read_keyring(name))
    refused(lambda: storage.initialize(name))
    assert storage.main(["init", str(name)]) == 1
    output = capsys.readouterr()
    assert output.out == "" and output.err == str(storage.KeyUnavailable()) + "\n"
    assert str(name) not in output.err


def test_payload_and_token_boundaries_are_enforced(tmp_path):
    path = ring(tmp_path / "keyring", Fernet.generate_key())
    maximum = b"x" * storage.PAYLOAD_LIMIT
    assert storage.unseal(storage.seal(maximum, path), path) == maximum
    for payload in (b"", b"x" * (storage.PAYLOAD_LIMIT + 1), "not bytes", None):
        refused(lambda payload=payload: storage.seal(payload, path))
    for token in (b"", b"x" * (storage.TOKEN_LIMIT + 1), "not bytes", None):
        refused(lambda token=token: storage.unseal(token, path))
    for payload in (b"", maximum + b"x"):
        token = storage.read_keyring(path).encrypt(payload)
        refused(lambda token=token: storage.unseal(token, path))


def test_initialize_is_exclusive_private_durable_and_prints_no_key(tmp_path, monkeypatch, capsys):
    path = tmp_path / "keyring"
    synced, real = [], os.fsync

    def sync(descriptor):
        synced.append(os.fstat(descriptor).st_mode)
        real(descriptor)

    monkeypatch.setattr(os, "fsync", sync)
    previous = os.umask(0o777)
    try:
        assert storage.main(["init", str(path)]) == 0
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert len(synced) == 2 and stat.S_ISREG(synced[0]) and stat.S_ISDIR(synced[1])
    created = path.read_bytes()
    assert len(created) == 45 and storage.unseal(storage.seal(CANARY, path), path) == CANARY
    assert capsys.readouterr().out == "Key file created.\n"
    refused(lambda: storage.initialize(path))
    assert path.read_bytes() == created


def test_initializer_requires_an_existing_private_directory_and_refuses_symlinks(tmp_path):
    for mode in (0o755, 0o770, 0o707):
        tmp_path.chmod(mode)
        refused(lambda: storage.initialize(tmp_path / "keyring"))
        assert not (tmp_path / "keyring").exists()
    tmp_path.chmod(0o700)
    refused(lambda: storage.initialize(tmp_path / "missing" / "keyring"))
    target = ring(tmp_path / "target", Fernet.generate_key())
    before = target.read_bytes()
    path = tmp_path / "keyring"
    path.symlink_to(target)
    refused(lambda: storage.initialize(path))
    assert target.read_bytes() == before and path.is_symlink()
    path.unlink()
    path.symlink_to(tmp_path / "absent")
    refused(lambda: storage.initialize(path))
    assert not (tmp_path / "absent").exists()


def test_partial_initialization_is_never_overwritten_or_repaired(tmp_path, monkeypatch):
    path = tmp_path / "keyring"

    def interrupted():
        raise OSError(CANARY.decode())

    monkeypatch.setattr(Fernet, "generate_key", interrupted)
    refused(lambda: storage.initialize(path))
    assert path.read_bytes() == b""
    refused(lambda: storage.initialize(path))
    refused(lambda: storage.read_keyring(path))
    assert path.read_bytes() == b""


@pytest.mark.parametrize("failure_at", [1, 2])
def test_sync_failure_never_reports_success_or_overwrites_the_created_file(tmp_path, monkeypatch, failure_at):
    path = tmp_path / "keyring"
    calls = []

    def fail(descriptor):
        calls.append(descriptor)
        if len(calls) == failure_at:
            raise OSError(CANARY.decode())

    monkeypatch.setattr(os, "fsync", fail)
    refused(lambda: storage.initialize(path))
    created = path.read_bytes()
    assert len(created) == 45
    refused(lambda: storage.initialize(path))
    assert path.read_bytes() == created and len(calls) == failure_at


def test_two_initializer_processes_have_one_winner_without_key_output(tmp_path):
    path = tmp_path / "keyring"
    code = ("import sys; from nyctr.secret_key import main; sys.stdin.read(1); "
            "sys.exit(main(['init', sys.argv[1]]))")
    processes = [subprocess.Popen([sys.executable, "-c", code, str(path)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
    try:
        for process in processes:
            process.stdin.write(b"x")
            process.stdin.flush()
        output = [process.communicate(timeout=5) for process in processes]
        assert sorted(process.returncode for process in processes) == [0, 1]
        assert sorted(out for out, _err in output) == [b"", b"Key file created.\n"]
        assert sorted(err for _out, err in output) == [b"", (str(storage.KeyUnavailable()) + "\n").encode()]
        assert storage.unseal(storage.seal(CANARY, path), path) == CANARY
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.communicate()


@pytest.mark.parametrize("args", [[], [CANARY.decode()], ["init"], ["init", "/x", CANARY.decode()]])
def test_cli_usage_does_not_repeat_arguments(args, capsys):
    assert storage.main(args) == 2
    output = capsys.readouterr()
    assert output.out == "" and output.err == "Usage: python -m nyctr.secret_key init ABSOLUTE_PATH\n"


def test_only_absolute_paths_are_accepted_without_reading_them(tmp_path, monkeypatch):
    for path in ("relative", "~/keyring", "/bad\x00name", "/bad\nname"):
        with pytest.raises(ValueError) as error:
            Settings(secret_key_file=path)
        assert path not in str(error.value)
    monkeypatch.setenv("NYCTR_SECRET_KEY_FILE", str(tmp_path / "absent"))
    assert Settings().secret_key_file == str(tmp_path / "absent")
    monkeypatch.delenv("NYCTR_SECRET_KEY_FILE", raising=False)
    monkeypatch.delenv("NYCTR_MODEL_KEY_FILE", raising=False)
    assert Settings().secret_key_file == ""
    monkeypatch.setenv("NYCTR_MODEL_KEY_FILE", str(tmp_path / "old-name"))
    assert Settings().secret_key_file == ""
    monkeypatch.delenv("NYCTR_MODEL_KEY_FILE")
    for path in ("relative", "~/keyring", "/bad\x00name"):
        refused(lambda path=path: storage.initialize(path))
        refused(lambda path=path: storage.read_keyring(path))


@pytest.mark.parametrize("database", ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)])
def test_missing_key_file_neither_blocks_startup_nor_changes_existing_model_references(
        tmp_path, request, database, monkeypatch):
    place = postgres_database(request) if database == "postgresql" else {}
    if database == "postgresql" and not place:
        pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
    path = tmp_path / "absent"
    app = live_app(tmp_path, **place, secret_key_file=str(path), ai_base_url="https://llm.example/v1",
                   ai_model="fabricated-model", ai_api_key=CANARY.decode())
    monkeypatch.setenv("NYCTR_MODEL_SECRET_TEST", CANARY.decode())
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/model").json()["key"] == "server"
        response = client.put("/api/model", headers=headers, json={
            "endpoint": "https://llm.example/v1", "model": "fabricated-model",
            "secret_ref": "NYCTR_MODEL_SECRET_TEST"})
        assert response.status_code == 200 and response.json()["key"] == "reference"
        assert CANARY.decode() not in response.text and not path.exists()

SERVER_LOCKED = storage.SERVER_UNREADABLE
DIFFERENT = storage.DIFFERENT_KEY
MISSING = storage.MISSING_KEY
DAMAGED = storage.DAMAGED
UNREADABLE = storage.UNREADABLE
UNSYNCED = storage.UNSYNCED
NOWHERE = storage.NOWHERE
MADE = storage.MADE
GENERATED = "/var/lib/nyctr/keys/secrets.key"

def boot(data="", **overrides):
    values = {"demo": False, "operator_file": "", "data_dir": "" if data == "" else str(data),
              "require_mount": False, "secret_count": 0, "check": "none", "secrets_open": True}
    values.update(overrides)
    return storage.startup(**values)

def classified(**overrides):
    values = {"demo": False, "operator_file": "", "operator_usable": None, "generated_file": GENERATED,
              "generated_present": False, "generated_usable": False, "check": "none", "secrets_open": True,
              "secret_count": 0, "data_dir": "/var/lib/nyctr", "require_mount": True, "mounted": True,
              "writable": True}
    values.update(overrides)
    return storage.decide(**values)

def test_decide_covers_each_startup_condition_without_touching_files(monkeypatch):
    calls = []

    def record(*_args, **_kwargs):
        calls.append("os")

    monkeypatch.setattr(os, "open", record)
    monkeypatch.setattr(os, "stat", record)
    monkeypatch.setattr(os, "lstat", record)
    try:
        assert classified(demo=True, secret_count=4).message == "Saved keys are off in the demo."
        server = classified(operator_file="/run/secrets/key", operator_usable=True, check="matches",
                            generated_present=True, generated_usable=True)
        assert server.state == "ready" and server.source == "server" and server.location == "/run/secrets/key"
        assert classified(operator_file="/run/secrets/key", operator_usable=True, check="none").state == "ready"
        for overrides in (
                {"operator_usable": False},
                {"operator_usable": True, "check": "mismatch"},
                {"operator_usable": True, "secrets_open": False},
                {"operator_usable": False, "generated_present": True, "generated_usable": True}):
            locked = classified(operator_file="/run/secrets/key", **overrides)
            assert locked.message == SERVER_LOCKED and locked.location == "/run/secrets/key" and locked.action == ""
        for check, open_secrets in (("matches", True), ("none", True)):
            ready = classified(generated_present=True, generated_usable=True, check=check, secrets_open=open_secrets)
            assert ready.state == "ready" and ready.message == GENERATED and ready.action == ""
        empty = classified(generated_present=True, generated_usable=True, check="mismatch")
        assert empty.state == "locked" and empty.message == DIFFERENT and empty.action == "reseal"
        kept = classified(generated_present=True, generated_usable=True, check="mismatch", secret_count=1)
        assert kept.state == "locked" and kept.message == DIFFERENT and kept.action == ""
        closed = classified(generated_present=True, generated_usable=True, secrets_open=False)
        assert closed.message == DIFFERENT and closed.action == ""
        assert classified(generated_present=True, generated_usable=False).message == DAMAGED
        assert classified(generated_present=True, generated_usable=False, secret_count=4).message == UNREADABLE
        for count in (1, 3, -1):
            assert classified(secret_count=count, data_dir="", mounted=False, writable=False).message == MISSING
        for overrides in ({"data_dir": "", "generated_file": ""}, {"mounted": False}, {"writable": False}):
            assert classified(**overrides).state == "unavailable"
        assert classified().action == "create" and classified(require_mount=False, mounted=False).action == "create"
        with pytest.raises(ValueError):
            classified(check="maybe")
    finally:
        monkeypatch.undo()
    assert calls == []

def test_demo_reads_and_creates_nothing(tmp_path, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("demo touched a file")

    monkeypatch.setattr(os, "open", boom)
    monkeypatch.setattr(os, "stat", boom)
    monkeypatch.setattr(os, "lstat", boom)
    try:
        decision = storage.startup(demo=True, operator_file=str(tmp_path / "key"), data_dir=str(tmp_path),
                                   require_mount=True, secret_count=2, check="mismatch", secrets_open=True)
    finally:
        monkeypatch.undo()
    assert decision.state == "demo" and decision.message == "Saved keys are off in the demo."
    assert not (tmp_path / "keys").exists()

def test_startup_requires_the_check_and_whether_secrets_open():
    with pytest.raises(TypeError):
        storage.startup(demo=False, operator_file="", data_dir="/tmp", require_mount=False, secret_count=0)

def test_operator_file_wins_and_is_never_written(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    operator = tmp_path / "operator.key"
    real_open = os.open

    def guard(file, flags, *args, **kwargs):
        if os.fspath(file) == str(operator) and (flags & os.O_ACCMODE) != os.O_RDONLY:
            raise AssertionError("operator file opened for writing")
        return real_open(file, flags, *args, **kwargs)

    missing = boot(data, operator_file=str(operator))
    assert missing.state == "locked" and missing.message == SERVER_LOCKED
    assert not operator.exists() and not (data / "keys").exists()
    ring(operator, Fernet.generate_key())
    before = operator.read_bytes()
    operator.chmod(0o400)
    monkeypatch.setattr(os, "open", guard)
    ready = boot(data, operator_file=str(operator), secret_count=4, check="matches")
    assert ready.state == "ready" and ready.message == "Key from the server" and ready.source == "server"
    assert ready.location == str(operator)
    assert operator.read_bytes() == before and stat.S_IMODE(operator.stat().st_mode) == 0o400
    assert not (data / "keys").exists()
    wrong = boot(data, operator_file=str(operator), check="mismatch")
    assert wrong.state == "locked" and wrong.message == SERVER_LOCKED and operator.read_bytes() == before
    monkeypatch.undo()
    operator.chmod(0o600)
    operator.write_bytes(b"not-a-key\n")
    bad = boot(data, operator_file=str(operator), check="matches")
    assert bad.state == "locked" and bad.message == SERVER_LOCKED
    assert operator.read_bytes() == b"not-a-key\n" and not (data / "keys").exists()

def test_existing_generated_file_is_reread_and_never_replaced(tmp_path):
    data = tmp_path / "data"
    keys = data / "keys"
    keys.mkdir(mode=0o700, parents=True)
    path = ring(keys / "secrets.key", Fernet.generate_key())
    before = path.read_bytes()
    ready = boot(data, secret_count=3)
    assert ready.state == "ready" and ready.location == str(path) and ready.attention == ""
    assert ready.message == str(path) and path.read_bytes() == before
    matched = boot(data, secret_count=3, check="matches")
    assert matched.state == "ready" and path.read_bytes() == before
    for check, open_secrets in (("mismatch", True), ("matches", False)):
        locked = boot(data, secret_count=3, check=check, secrets_open=open_secrets)
        assert locked.state == "locked" and locked.message == DIFFERENT and path.read_bytes() == before
    reseal = boot(data, check="mismatch", secrets_open=False)
    assert reseal.state == "locked" and reseal.action == "reseal" and reseal.message == DIFFERENT
    assert path.read_bytes() == before
    held = boot(data, secret_count=1, check="mismatch", secrets_open=False)
    assert held.action == "" and held.state == "locked" and path.read_bytes() == before
    path.chmod(0o644)
    loose = boot(data, secret_count=3)
    assert loose.state == "locked" and loose.message == UNREADABLE and path.read_bytes() == before
    path.chmod(0o600)
    path.write_bytes(b"partial")
    damaged = boot(data)
    assert damaged.state == "locked" and damaged.message == DAMAGED and path.read_bytes() == b"partial"

def _race(data, preamble="", second=None, timeout=10):
    code = (
        "import sys\nfrom nyctr.secret_key import startup, seal, unseal\n"
        "sys.stdin.read(1)\n{intro}"
        "decision = startup(demo=False, operator_file='', data_dir=sys.argv[1], require_mount=False, "
        "secret_count=0, check='none', secrets_open=True)\n"
        "assert decision.state == 'ready', decision.message\n"
        "got = unseal(seal(b'fabricated-model-key-NEVER-A-REAL-CREDENTIAL', decision.location), decision.location)\n"
        "sys.stdout.buffer.write(decision.attention.encode() + b'\\n' + got)\n"
    )
    intros = (preamble, preamble if second is None else second)
    processes = [subprocess.Popen([sys.executable, "-c", code.format(intro=intro), str(data)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                 for intro in intros]
    try:
        for process in processes:
            process.stdin.write(b"x")
            process.stdin.flush()
        output = [process.communicate(timeout=timeout) for process in processes]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.communicate()
    assert [process.returncode for process in processes] == [0, 0], output
    attentions, bodies = [], []
    for stdout, stderr in output:
        attention, body = stdout.split(b"\n", 1)
        attentions.append(attention)
        bodies.append(body)
        assert stderr == b""
    assert bodies[0] == bodies[1] and bodies[0].endswith(CANARY)
    assert sorted(attentions) == [b"", MADE.encode()]
    files = list((data / "keys").iterdir())
    assert files == [data / "keys" / "secrets.key"] and stat.S_IMODE(files[0].stat().st_mode) == 0o600

def test_startup_creates_one_private_key_and_leaves_it_on_the_next_start(tmp_path, monkeypatch):
    data = tmp_path / "fresh"
    calls = []
    real_umask = os.umask

    def spy(mask):
        calls.append(mask)
        return real_umask(mask)

    previous = real_umask(0o077)
    monkeypatch.setattr(os, "umask", spy)
    try:
        assert boot(tmp_path / "quiet").state == "ready" and calls == [] and real_umask(0o077) == 0o077
        real_umask(0o777)
        first = boot(data)
        assert calls == [] and real_umask(0o777) == 0o777
    finally:
        monkeypatch.undo()
        os.umask(previous)
    path = data / "keys" / "secrets.key"
    assert first.state == "ready" and first.attention == MADE and first.location == str(path)
    assert first.message == str(path) and first.action == ""
    assert [stat.S_IMODE(item.stat().st_mode) for item in (data, path.parent, path)] == [0o700, 0o700, 0o600]
    raw = path.read_bytes()
    assert storage.unseal(storage.seal(CANARY, path), path) == CANARY
    second = boot(data)
    assert second.state == "ready" and second.attention == "" and path.read_bytes() == raw

def test_saved_secrets_or_a_bad_directory_never_create_a_file(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    missing = boot(data, secret_count=2)
    assert missing.state == "locked" and missing.message == MISSING and not (data / "keys").exists()
    absent = boot("")
    assert absent.state == "unavailable" and absent.message == NOWHERE
    data.chmod(0o500)
    real_access = os.access

    def denied(path, mode, *args, **kwargs):
        return False if os.fspath(path) == str(data) else real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "access", denied)
    try:
        blocked = boot(data)
        assert blocked.state == "unavailable" and blocked.message == NOWHERE and not (data / "keys").exists()
    finally:
        data.chmod(0o700)
        monkeypatch.undo()

def test_require_mount_blocks_creation_until_the_directory_is_separate(tmp_path, monkeypatch):
    assert storage._separate_mount("/") is False
    assert storage._separate_mount("/proc") is True
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    monkeypatch.setattr(storage, "_separate_mount", lambda _path: False)
    blocked = boot(data, require_mount=True)
    assert blocked.state == "unavailable" and blocked.message == NOWHERE and not (data / "keys").exists()
    monkeypatch.setattr(storage, "_separate_mount", lambda _path: True)
    assert boot(data, require_mount=True).state == "ready" and (data / "keys" / "secrets.key").is_file()

def test_tmpfs_overmount_and_a_symlinked_ancestor_do_not_create(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    real_lstat, real_read = os.lstat, Path.read_bytes

    def shifted(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if os.fspath(path) != str(data):
            return info
        values = list(info)
        values[2] = info.st_dev + 1
        return os.stat_result(values)

    def show(payload):
        def read(self, *args, **kwargs):
            if str(self) != "/proc/self/mountinfo":
                return real_read(self, *args, **kwargs)
            if isinstance(payload, OSError):
                raise payload
            return payload
        monkeypatch.setattr(Path, "read_bytes", read)

    monkeypatch.setattr(os, "lstat", shifted)
    token = f"{os.major(real_lstat(data).st_dev + 1)}:{os.minor(real_lstat(data).st_dev + 1)}"
    root = b"1 0 8:1 / / rw - ext4 /dev/root rw\n"
    mounted = f"2 1 {token} / {data} rw - ".encode()
    hidden = f"2 1 9:1 / {data} rw - ext4 /dev/disk rw\n".encode()
    samples = (
        mounted + b"tmpfs tmpfs rw\n",
        mounted + b"ramfs ramfs rw\n",
        root + hidden + mounted + b"tmpfs tmpfs rw\n",
        mounted + b"ext4 /dev/disk rw\n" + mounted + b"tmpfs tmpfs rw\n",
        root + f"2 1 {token} / /mnt/real/nyctr rw - tmpfs tmpfs rw\n".encode(),
        OSError("unreadable"),
        b"not a table\n",
    )
    for payload in samples:
        show(payload)
        assert boot(data, require_mount=True).state == "unavailable" and not (data / "keys").exists()
    show(f"1 0 8:1 / /caf\u00e9 rw - ext4 /dev/root rw\n2 1 {token} / /data rw - ext4 /dev/data rw\n".encode())
    assert boot(data, require_mount=True).state == "ready"


def test_an_unsearchable_ancestor_does_not_stop_startup(tmp_path, monkeypatch):
    target = tmp_path / "hidden" / "nyctr"
    real_exists = Path.exists

    def exists(self):
        if self == target:
            raise PermissionError(13, "Permission denied")
        return real_exists(self)

    monkeypatch.setattr(Path, "exists", exists)
    for require in (False, True):
        assert boot(target, require_mount=require).state == "unavailable"

def test_symlinked_directories_and_a_loose_keys_dir_are_not_used(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    assert boot(linked).state == "unavailable" and not (real / "keys").exists()
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    (data / "keys").symlink_to(real, target_is_directory=True)
    assert boot(data).state == "unavailable" and list(real.iterdir()) == []
    loose = tmp_path / "loose" / "keys"
    loose.mkdir(parents=True)
    loose.chmod(0o755)
    assert boot(tmp_path / "loose").state == "unavailable" and list(loose.iterdir()) == []

def test_a_data_dir_someone_else_can_write_is_refused(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    data.chmod(0o777)
    real = os.lstat

    def foreign(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if os.fspath(path) == str(data):
            values = list(info)
            values[0] = stat.S_IFDIR | 0o777
            values[4] = os.geteuid() + 1
            return os.stat_result(values)
        return info

    monkeypatch.setattr(os, "lstat", foreign)
    assert boot(data).state == "unavailable" and not (data / "keys").exists()
    (data / "keys").mkdir(mode=0o700)
    assert boot(data).state == "unavailable" and list((data / "keys").iterdir()) == []
    monkeypatch.undo()
    owned = boot(data)
    path = data / "keys" / "secrets.key"
    modes = [stat.S_IMODE(item.stat().st_mode) for item in (path, path.parent)]
    assert owned.state == "ready" and modes == [0o600, 0o700]

def test_a_symlink_at_the_generated_path_is_not_followed_or_replaced(tmp_path):
    data = tmp_path / "data"
    keys = data / "keys"
    keys.mkdir(mode=0o700, parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(b"keep-me")
    link = keys / "secrets.key"
    link.symlink_to(elsewhere)
    decision = boot(data)
    assert decision.state == "locked" and decision.message == DAMAGED
    assert link.is_symlink() and elsewhere.read_bytes() == b"keep-me"

def test_interrupted_startup_write_is_never_repaired(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)

    def interrupted():
        raise OSError("fabricated")

    monkeypatch.setattr(Fernet, "generate_key", interrupted)
    decision = boot(data)
    path = data / "keys" / "secrets.key"
    assert path.read_bytes() == b"" and decision.state == "locked" and decision.message == DAMAGED

    def retried():
        raise AssertionError("a partial key was generated again")

    monkeypatch.setattr(Fernet, "generate_key", retried)
    again = boot(data)
    assert again.state == "locked" and again.message == DAMAGED and path.read_bytes() == b""

def test_a_key_is_not_ready_until_its_file_is_synced(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    real = os.fsync

    def fail_file(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("fsync")
        return real(fd)

    monkeypatch.setattr(os, "fsync", fail_file)
    path = data / "keys" / "secrets.key"
    first = boot(data)
    assert first.state == "locked" and first.message == DAMAGED and first.attention == ""
    assert storage.unseal(storage.seal(CANARY, path), path) == CANARY
    reused = boot(data)
    assert reused.state == "locked" and reused.message == UNSYNCED
    assert boot(data, secret_count=3).message == UNSYNCED
    monkeypatch.setattr(os, "fsync", real)
    restored = boot(data)
    assert restored.state == "ready" and restored.attention == "" and path.read_bytes()

def test_an_existing_keys_directory_is_synced_with_its_parent(tmp_path, monkeypatch):
    data = tmp_path / "data"
    (data / "keys").mkdir(parents=True, mode=0o700)
    seen, real = set(), os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: seen.add(os.fstat(fd).st_ino) or real(fd))
    assert boot(data).state == "ready" and data.stat().st_ino in seen

def test_a_reused_key_stays_locked_when_its_sync_fails(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)

    def reuse(path):
        path.parent.mkdir(mode=0o700)
        ring(path, Fernet.generate_key())
        return False

    monkeypatch.setattr(storage, "_create_exclusive", reuse)

    def fail(_fd):
        raise OSError("fsync")

    monkeypatch.setattr(os, "fsync", fail)
    decision = boot(data)
    assert decision.state == "locked" and decision.message == UNSYNCED and decision.attention == ""

def test_two_startup_processes_create_one_file_and_both_read_it(tmp_path):
    _race(tmp_path / "data")

def test_two_processes_with_distinct_locks_still_read_one_file(tmp_path):
    slow = (
        "import time, fcntl\nfrom cryptography.fernet import Fernet\n"
        "fcntl.flock = lambda *_a, **_k: None\n_real = Fernet.generate_key\n"
        "def _slow():\n    time.sleep(0.5)\n    return _real()\nFernet.generate_key = _slow\n"
    )
    _race(tmp_path / "data", timeout=15, preamble=slow)

def test_a_reader_arriving_during_the_write_reads_the_finished_key(tmp_path):
    slow = (
        "import time\nfrom cryptography.fernet import Fernet\n_real = Fernet.generate_key\n"
        "def _slow():\n    time.sleep(1.2)\n    return _real()\nFernet.generate_key = _slow\n"
    )
    _race(tmp_path / "data", timeout=15, preamble=slow, second="import time\ntime.sleep(0.4)\n")

def test_data_dir_follows_the_sqlite_file_and_ignores_the_old_key_name(tmp_path, monkeypatch):
    for name in ("NYCTR_DATA_DIR", "NYCTR_DATA_DIR_MOUNTED", "NYCTR_SECRET_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    chosen = Settings(database_url=f"sqlite:///{tmp_path}/app.db")
    assert chosen.data_dir == str(tmp_path) and chosen.data_dir_mounted is False and chosen.secret_key_file == ""
    assert Settings(database_url="sqlite:///:memory:").data_dir == ""
    assert Settings(database_url="sqlite:///file:mem?mode=memory&uri=true").data_dir == ""
    assert Settings(database_url=f"sqlite+pysqlite:///{tmp_path}/app.db").data_dir == str(tmp_path)
    remote = "postgresql+psycopg://postgres:fabricated@127.0.0.1:9/nyctr"
    assert Settings(database_url=remote).data_dir == ""
    for path in ("relative", "/bad\nname"):
        with pytest.raises(ValueError) as error:
            Settings(data_dir=path)
        assert path not in str(error.value)
    monkeypatch.setenv("NYCTR_DATA_DIR", str(tmp_path / "kept"))
    monkeypatch.setenv("NYCTR_DATA_DIR_MOUNTED", "true")
    monkeypatch.setenv("NYCTR_MODEL_KEY_FILE", str(tmp_path / "old-name"))
    forced = Settings(database_url=f"sqlite:///{tmp_path}/app.db")
    assert forced.data_dir == str(tmp_path / "kept") and forced.data_dir_mounted is True
    assert forced.secret_key_file == ""
def test_a_bad_mountinfo_row_fails_closed_beside_a_matching_row(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    real_lstat, real_read = os.lstat, Path.read_bytes
    def shifted(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if os.fspath(path) != str(data):
            return info
        return os.stat_result([*info[:2], info.st_dev + 1, *info[3:]])
    monkeypatch.setattr(os, "lstat", shifted)
    shifted_dev = real_lstat(data).st_dev + 1
    token = f"{os.major(shifted_dev)}:{os.minor(shifted_dev)}"
    good = f"2 1 {token} / /data rw - ext4 /dev/data rw\n".encode()
    bad = b"not a table\n"
    def show(payload):
        def read(self, *args, **kwargs):
            if str(self) == "/proc/self/mountinfo":
                return payload
            return real_read(self, *args, **kwargs)
        monkeypatch.setattr(Path, "read_bytes", read)
    for payload in (bad + good, good + bad, good + b"\n" + bad):
        show(payload)
        assert boot(data, require_mount=True).state == "unavailable"
        assert not (data / "keys").exists()


def test_a_held_data_directory_lock_ends_without_creating_a_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(storage, "LOCK_WAIT", 0.2)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    held = os.open(data, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        started = time.monotonic()
        blocked = boot(data)
        assert time.monotonic() - started < 2
        assert blocked.state == "unavailable"
        assert blocked.message == storage.BUSY
        locked = boot(data, secret_count=2)
        assert locked.state == "locked" and locked.message == storage.BUSY
        with pytest.raises(storage.KeyBusy) as error:
            storage.initialize(data / "keys" / "secrets.key")
        assert str(error.value) == storage.BUSY and str(data) not in str(error.value)
        assert storage.main(["init", str(data / "keyring")]) == 1
        output = capsys.readouterr()
        assert output.out == "" and output.err == storage.BUSY + "\n" and str(data) not in output.err
        assert not (data / "keys").exists()
    finally:
        fcntl.flock(held, fcntl.LOCK_UN)
        os.close(held)
    ready = boot(data)
    assert ready.state == "ready"
    assert (data / "keys" / "secrets.key").is_file()


def test_a_key_written_by_another_process_is_ready_without_the_notice(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    def other(path):
        path.parent.mkdir(mode=0o700)
        ring(path, Fernet.generate_key())
        raise OSError("lost")
    monkeypatch.setattr(storage, "_create_exclusive", other)
    decision = boot(data)
    assert decision.state == "ready"
    assert decision.attention == ""
    assert (data / "keys" / "secrets.key").is_file()


def test_a_status_check_does_not_create_a_key(tmp_path):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    decision = boot(data, create=False)
    assert decision.state == "unavailable"
    assert decision.message == storage.PENDING
    assert not (data / "keys").exists()


def descriptors():
    return len(os.listdir("/proc/self/fd"))


def test_a_lock_the_system_cannot_grant_is_not_still_writing(tmp_path, monkeypatch, capsys):
    def refuse(_descriptor, _operation):
        raise OSError(37, "No locks available")
    monkeypatch.setattr(storage.fcntl, "flock", refuse)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    before = descriptors()
    blocked = boot(data)
    assert blocked.state == "unavailable"
    assert blocked.message == storage.LOCK_REFUSED
    assert storage.NOWHERE not in blocked.message
    assert not (data / "keys").exists()
    held = boot(data, secret_count=2)
    assert held.state == "locked"
    assert held.message == storage.LOCK_REFUSED
    with pytest.raises(storage.KeyRefused) as error:
        storage.initialize(data / "keyring")
    assert str(error.value) == storage.LOCK_REFUSED
    assert not isinstance(error.value, storage.KeyBusy)
    assert str(data) not in str(error.value)
    assert storage.main(["init", str(data / "keyring")]) == 1
    output = capsys.readouterr()
    assert output.out == "" and output.err == storage.LOCK_REFUSED + "\n" and str(data) not in output.err
    assert descriptors() == before


def test_an_exclusive_lock_the_system_cannot_grant_names_the_lock(tmp_path, monkeypatch):
    def refuse(_descriptor, operation):
        if operation & fcntl.LOCK_SH:
            return None
        raise OSError(37, "No locks available")
    monkeypatch.setattr(storage.fcntl, "flock", refuse)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    before = descriptors()
    blocked = boot(data)
    assert blocked.state == "unavailable"
    assert blocked.message == storage.LOCK_REFUSED
    assert storage.NOWHERE not in blocked.message and storage.BUSY not in blocked.message
    assert not (data / "keys").exists()
    assert descriptors() == before
