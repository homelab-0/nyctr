"""Saved keys stay bound to their owner."""
import fcntl
import logging
import os
import re
import threading
import time
from pathlib import Path

import pytest
from conftest import LIVE_MEMBER, live_app, live_signin, seed_live_member, signin
from cryptography.fernet import Fernet
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import event, select
from test_collection_store import POSTGRES, postgres_database
from test_secret_key import ring

from nyctr import assistant, secret_key, secret_store
from nyctr.config import Settings
from nyctr.database import make_engine, migrate, session_factory
from nyctr.models import Audit, Secret, Setting
from nyctr.security import audit

CANARY = "fabricated-canary-SECRET-STORE-9f3a"
BINDING = "ab" * 32
OTHER = "cd" * 32
ACTOR = "owner@example.net"
ROOT = Path(__file__).resolve().parents[1] / "nyctr"
WORD = re.compile(r"\bSecret\b")
SQL = re.compile(r"\b(?:from|into|update|join)\s+(?:\w+\.)?\"?secrets\"?(?!\w)", re.I)
QUOTED = re.compile(r"""["']secrets["']""")


def _ready(tmp_path, **extra):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    values = {"mode": "live", "database_url": f"sqlite:///{tmp_path}/store.db", "data_dir": str(data),
              "data_dir_mounted": False, "secret_key_file": "", "worker_enabled": False}
    values.update(extra)
    settings = Settings(**values)
    engine = make_engine(settings.database_url)
    if settings.database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def wal(connection, _record):
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=5000")
    migrate(engine)
    factory = session_factory(engine)
    with factory() as db:
        decision = secret_store.start(db, settings)
        db.commit()
    return settings, data, factory, decision


def _save(db, settings, **extra):
    values = {"owner_kind": "integration", "owner_id": "office", "field": "api_key", "binding": BINDING,
              "value": CANARY, "actor": ACTOR}
    values.update(extra)
    return secret_store.put(db, settings, **values)


def _open(db, settings, **extra):
    values = {"owner_kind": "integration", "owner_id": "office", "field": "api_key", "binding": BINDING}
    values.update(extra)
    return secret_store.open(db, settings, **values)


def test_a_token_moved_to_another_owner_field_or_binding_does_not_open(tmp_path):
    settings, _data, factory, decision = _ready(tmp_path)
    assert decision.state == "ready" and decision.attention == secret_key.MADE
    with factory() as db:
        _save(db, settings)
        _save(db, settings, owner_kind="model", owner_id="connection", value="model-key-fabricated")
        _save(db, settings, owner_kind="notices", owner_id="signing", field="signing_secret",
              value="notice-key-fabricated")
        db.commit()
        token = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert secret_key.unseal(token.encode(), decision.location) == secret_store.CHECK_PLAIN
    with factory() as db:
        assert _open(db, settings) == CANARY
        row = db.scalar(select(Secret).where(Secret.owner_id == "office"))
        copied = row.token
        row.binding = OTHER
        db.add(Secret(owner_kind="integration", owner_id="branch", field="api_key", binding=BINDING, token=copied,
                      revision="moved", created_by=ACTOR, updated_by=ACTOR))
        notice = db.scalar(select(Secret).where(Secret.owner_kind == "notices"))
        notice.token = copied
        notice.binding = BINDING
        db.commit()
    with factory() as db:
        refused = (
            {"owner_id": "office", "binding": BINDING},
            {"owner_id": "office", "binding": OTHER},
            {"owner_id": "branch", "binding": BINDING},
            {"owner_kind": "notices", "owner_id": "signing", "field": "signing_secret", "binding": BINDING},
        )
        for item in refused:
            with pytest.raises(secret_store.Unusable) as error:
                _open(db, settings, **item)
            assert str(error.value) == secret_store.UNUSABLE and CANARY not in str(error.value)
        with pytest.raises(secret_store.Unusable) as error:
            _save(db, settings, value="has a space")
        assert CANARY not in str(error.value) and "has a space" not in str(error.value)


def test_a_wrong_missing_or_tampered_key_stays_locked_and_is_not_replaced(tmp_path, monkeypatch):
    settings, data, factory, _decision = _ready(tmp_path)
    path = data / "keys" / "secrets.key"
    original = path.read_bytes()
    with factory() as db:
        _save(db, settings)
        db.commit()
        saved = db.scalar(select(Secret)).token
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
    damaged = bytearray(original)
    damaged[10] ^= 1
    path.write_bytes(bytes(damaged))
    with factory() as db:
        tampered = secret_store.start(db, settings)
        assert tampered.state == "locked" and tampered.attention == ""
        with pytest.raises(secret_store.Locked) as error:
            _save(db, settings, value="replacement-value-fabricated")
        assert str(error.value) == secret_store.LOCKED and "replacement" not in str(error.value)
        db.rollback()
    assert path.read_bytes() == bytes(damaged)
    with factory() as db:
        assert db.scalar(select(Secret)).token == saved
    path.unlink()
    with factory() as db:
        missing = secret_store.start(db, settings)
        assert missing.state == "locked" and missing.message == secret_key.MISSING_KEY
        assert db.get(Setting, secret_store.CHECK_KEY).value["token"] == stale
        secret_store.drop(db, settings, owner_kind="integration", owner_id="office", field="api_key")
        assert db.scalar(select(Secret)) is None
        db.rollback()
        assert db.scalar(select(Secret)).token == saved
    assert not path.exists()
    ring(path, Fernet.generate_key())
    written = path.read_bytes()
    with factory() as db:
        wrong = secret_store.start(db, settings)
        assert wrong.state == "locked" and wrong.message == secret_key.DIFFERENT_KEY
        with pytest.raises(secret_store.Locked):
            _open(db, settings)
    assert path.read_bytes() == written
    path.write_bytes(original)
    with factory() as db:
        restored = secret_store.start(db, settings)
        db.commit()
        assert restored.state == "ready" and restored.attention == ""
        assert _open(db, settings) == CANARY
        monkeypatch.setattr(secret_key, "_sync_published", lambda _path: False)
        assert secret_store.start(db, settings).message == secret_key.UNSYNCED
        assert _open(db, settings) == CANARY


def test_a_missing_key_with_nothing_saved_replaces_the_check_token(tmp_path):
    settings, data, factory, decision = _ready(tmp_path)
    path = data / "keys" / "secrets.key"
    original = path.read_bytes()
    with factory() as db:
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert secret_key.unseal(stale.encode(), decision.location) == secret_store.CHECK_PLAIN
        assert list(db.scalars(select(Secret))) == []
    path.unlink()
    with factory() as db:
        created = secret_store.start(db, settings)
        db.commit()
        assert created.state == "ready" and created.attention == secret_key.MADE
        assert path.is_file() and path.read_bytes() != original
        fresh = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert fresh != stale
        assert secret_key.unseal(fresh.encode(), created.location) == secret_store.CHECK_PLAIN
    with factory() as db:
        restarted = secret_store.start(db, settings)
        reported = secret_store.report(db, settings)
        assert restarted.state == reported["state"] == "ready"
        assert restarted.attention == "" and reported["attention"] == ""
        _save(db, settings)
        assert _open(db, settings) == CANARY


def _race(settings, factory):
    ready, problems = threading.Event(), []
    def run(first):
        try:
            if not first and not ready.wait(3):
                raise TimeoutError("the first save did not start")
            with factory() as db:
                _save(db, settings, value=CANARY if first else "second-fabricated-value")
                if first:
                    ready.set()
                    time.sleep(0.5)
                db.commit()
        except Exception as error:  # noqa: BLE001 - the assertion below reports whatever the thread hit
            problems.append(error)
    threads = [threading.Thread(target=run, args=(flag,)) for flag in (True, False)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(8)
    assert not any(thread.is_alive() for thread in threads)
    assert len(problems) == 1 and isinstance(problems[0], HTTPException)
    problem = problems[0]
    assert problem.status_code == 409 and problem.detail == secret_store.CONFLICT and CANARY not in problem.detail
    with factory() as db:
        assert _open(db, settings) == CANARY


@pytest.mark.parametrize("engine_kind", ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)])
def test_the_first_insert_that_loses_the_race_is_a_fixed_conflict(tmp_path, request, engine_kind):
    place = postgres_database(request) if engine_kind == "postgresql" else {}
    if engine_kind == "postgresql" and not place:
        pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
    settings, _data, factory, decision = _ready(tmp_path, **place)
    assert decision.state == "ready"
    _race(settings, factory)


@pytest.mark.parametrize("engine_kind", ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)])
def test_rolling_back_a_save_keeps_the_old_row_and_the_old_audit(tmp_path, request, engine_kind):
    place = postgres_database(request) if engine_kind == "postgresql" else {}
    if engine_kind == "postgresql" and not place:
        pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
    settings, _data, factory, _decision = _ready(tmp_path, **place)
    with factory() as db:
        audit(db, ACTOR, "integration.updated", "office", note="undone")
        _save(db, settings, value="rolled-back-fabricated")
        db.rollback()
    with factory() as db:
        assert list(db.scalars(select(Secret))) == []
        assert list(db.scalars(select(Audit).where(Audit.action == "integration.updated"))) == []
    with factory() as db:
        _save(db, settings, value="first-fabricated-value")
        audit(db, ACTOR, "integration.updated", "office")
        db.commit()
    with factory() as db:
        _save(db, settings, value="second-fabricated-value")
        audit(db, ACTOR, "integration.updated", "office", note="second")
        db.rollback()
    with factory() as db:
        assert _open(db, settings) == "first-fabricated-value"
        rows = list(db.scalars(select(Audit).where(Audit.action == "integration.updated")))
        assert len(rows) == 1 and rows[0].details == {}
        secret_store.drop(db, settings, owner_kind="integration", owner_id="office", field="api_key")
        db.rollback()
        assert _open(db, settings) == "first-fabricated-value"


def test_saved_key_status_is_for_administrators_and_the_demo_reads_nothing(client):
    assert client.get("/api/secrets/status").status_code == 401
    member = signin(client, member=True)
    assert client.get("/api/secrets/status", headers=member).status_code == 403
    body = client.get("/api/secrets/status", headers=signin(client)).json()
    assert body == {"state": "demo", "message": secret_key.DEMO, "source": "", "location": "", "count": 0,
                    "attention": "", "owners": {"integration": 0, "model": 0, "notices": 0}}


def test_the_made_notice_belongs_to_the_process_that_wrote_the_key(tmp_path, monkeypatch):
    monkeypatch.setattr("nyctr.main.release_abandoned", lambda db, **_kwargs: db.rollback() or [])
    app = live_app(tmp_path)
    with TestClient(app) as client:
        headers = live_signin(client)
        body = client.get("/api/secrets/status", headers=headers).json()
        assert body["state"] == "ready" and body["count"] == 0 and body["attention"] == secret_key.MADE
        assert body["source"] == "generated" and body["location"].endswith("/keys/secrets.key")
        with app.state.session_factory() as db:
            token = db.get(Setting, secret_store.CHECK_KEY).value["token"]
            assert secret_key.unseal(token.encode(), body["location"]) == secret_store.CHECK_PLAIN
    with TestClient(app) as again:
        headers = live_signin(again)
        second = again.get("/api/secrets/status", headers=headers).json()
        assert second["attention"] == "" and second["state"] == "ready" and second["count"] == 0


def test_a_saved_key_never_appears_in_an_answer_the_audit_or_the_log(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    app = live_app(tmp_path)
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            _save(db, app.state.settings)
            db.commit()
            row = db.scalar(select(Secret))
            assert CANARY not in row.token and CANARY not in row.binding
        headers = live_signin(client)
        pages = ["/api/secrets/status", "/api/audit", "/api/attention", "/api/overview", "/api/model",
                 "/api/integrations", "/api/health", "/api/assistant", "/api/findings"]
        for path in pages:
            response = client.get(path, headers=headers)
            assert response.status_code == 200, path
            assert CANARY not in response.text
        graph = client.post("/api/graph/query", headers=headers, json={"query": "{ sources { id } }"})
        assert CANARY not in graph.text
        with app.state.session_factory() as db:
            seen = str(assistant.evidence_pack(db, app.state.settings)) + str(assistant.attention(db, app.state.settings))
            seen += str([item.details for item in db.scalars(select(Audit))])
            assert CANARY not in seen and CANARY not in caplog.text


def test_only_the_store_reads_or_writes_the_secrets_table():
    word, quoted, sql, fernet = [], [], [], []
    for path in sorted(ROOT.rglob("*.py")):
        relative = path.relative_to(ROOT).as_posix()
        text = path.read_text()
        if WORD.search(text) and path.name not in {"models.py", "secret_store.py"}:
            word.append(relative)
        if SQL.search(text):
            sql.append(relative)
        if QUOTED.search(text) and path.name not in {"models.py", "secret_store.py", "database.py"}:
            quoted.append(relative)
        if "Fernet" in text and path.name != "secret_key.py":
            fernet.append(relative)
    assert word == [] and sql == [] and quoted == [] and fernet == []
    assert SQL.search("FROM public.secrets") and SQL.search('UPDATE "secrets"')
    assert SQL.search("join schema.secrets") and not SQL.search('"/api/secrets/status"')
    store = (ROOT / "secret_store.py").read_text()
    assert "Fernet" not in store and "secret_key.seal" in store and "secret_key.unseal" in store


def _damage(token):
    point = len(token) // 2
    return token[:point] + ("A" if token[point] != "A" else "B") + token[point + 1:]


def test_one_damaged_row_does_not_lock_the_others(tmp_path):
    settings, _data, factory, _decision = _ready(tmp_path)
    with factory() as db:
        _save(db, settings)
        _save(db, settings, owner_id="branch", value="branch-key-fabricated")
        db.commit()
        branch = db.scalar(select(Secret).where(Secret.owner_id == "branch"))
        branch.token = _damage(branch.token)
        db.commit()
        started, reported = secret_store.start(db, settings), secret_store.report(db, settings)
        assert started.state == reported["state"] == "ready"
        assert secret_key.DIFFERENT_KEY not in (started.message, reported["message"])
        assert _open(db, settings) == CANARY
        with pytest.raises(secret_store.Unusable) as error:
            _open(db, settings, owner_id="branch")
        assert str(error.value) == secret_store.UNUSABLE
        _save(db, settings, owner_id="branch", value="retyped-branch-fabricated")
        assert _open(db, settings, owner_id="branch") == "retyped-branch-fabricated"
        branch = db.scalar(select(Secret).where(Secret.owner_id == "branch"))
        branch.token = _damage(branch.token)
        db.commit()
        secret_store.drop(db, settings, owner_kind="integration", owner_id="branch", field="api_key")
        with pytest.raises(secret_store.Unusable):
            _open(db, settings, owner_id="branch")
        assert _open(db, settings) == CANARY
        db.delete(db.get(Setting, secret_store.CHECK_KEY))
        office = db.scalar(select(Secret).where(Secret.owner_id == "office"))
        office.token = _damage(office.token)
        db.commit()
        assert secret_store.start(db, settings).message == secret_key.DIFFERENT_KEY
        with pytest.raises(secret_store.Locked):
            _save(db, settings, value="should-stay-locked-fabricated")


def test_a_new_check_token_is_stored_before_the_caller_commits(tmp_path):
    settings, _data, factory, decision = _ready(tmp_path)
    with factory() as db:
        db.delete(db.get(Setting, secret_store.CHECK_KEY))
        db.commit()
        started = secret_store.start(db, settings)
        db.rollback()
        token = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert started.state == "ready"
        assert secret_key.unseal(token.encode(), decision.location) == secret_store.CHECK_PLAIN


def test_a_start_that_loses_the_check_token_keeps_the_one_already_stored(tmp_path, monkeypatch):
    settings, _data, factory, decision = _ready(tmp_path)
    with factory() as db:
        existing = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        real_get = db.get
        hidden = {"left": 2}

        def miss_twice(entity, ident, **kwargs):
            if entity is Setting and ident == secret_store.CHECK_KEY and hidden["left"]:
                hidden["left"] -= 1
                return None
            return real_get(entity, ident, **kwargs)

        monkeypatch.setattr(db, "get", miss_twice)
        started = secret_store.start(db, settings)
        db.commit()
        stored = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert started.state == "ready"
        assert stored == existing
        assert secret_key.unseal(stored.encode(), decision.location) == secret_store.CHECK_PLAIN


def test_one_good_row_proves_the_key_when_the_check_token_is_missing(tmp_path):
    settings, _data, factory, decision = _ready(tmp_path)
    with factory() as db:
        _save(db, settings)
        _save(db, settings, owner_id="branch", value="branch-key-fabricated")
        db.commit()
        branch = db.scalar(select(Secret).where(Secret.owner_id == "branch"))
        branch.token = _damage(branch.token)
        db.delete(db.get(Setting, secret_store.CHECK_KEY))
        db.commit()
        started = secret_store.start(db, settings)
        db.commit()
        token = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert started.state == "ready"
        assert started.message != secret_key.DIFFERENT_KEY
        assert secret_key.unseal(token.encode(), decision.location) == secret_store.CHECK_PLAIN
        assert _open(db, settings) == CANARY
        with pytest.raises(secret_store.Unusable) as error:
            _open(db, settings, owner_id="branch")
        assert str(error.value) == secret_store.UNUSABLE


def test_a_failed_sync_keeps_status_and_saves_locked_until_the_file_is_synced(tmp_path, monkeypatch):
    state = {"ok": False}
    monkeypatch.setattr(secret_key, "_sync_published", lambda _path: state["ok"])
    settings, _data, factory, decision = _ready(tmp_path)
    assert decision.state == "locked"
    assert decision.message == secret_key.DAMAGED
    with factory() as db:
        reported = secret_store.report(db, settings)
        assert reported["state"] == "locked"
        assert reported["message"] == secret_key.UNSYNCED
        with pytest.raises(secret_store.Locked):
            _save(db, settings)
        state["ok"] = True
        recovered = secret_store.report(db, settings)
        assert recovered["state"] == "ready"
        _save(db, settings)
        assert _open(db, settings) == CANARY


def test_status_after_a_failed_sync_is_not_ready_and_a_save_is_refused(tmp_path, monkeypatch):
    state = {"ok": False}
    monkeypatch.setattr(secret_key, "_sync_published", lambda _path: state["ok"])
    app = live_app(tmp_path)
    with TestClient(app) as client:
        headers = live_signin(client)
        body = client.get("/api/secrets/status", headers=headers).json()
        assert body["state"] == "locked"
        assert body["message"] == secret_key.UNSYNCED
        with app.state.session_factory() as db:
            with pytest.raises(secret_store.Locked):
                _save(db, app.state.settings)
        state["ok"] = True
        recovered = client.get("/api/secrets/status", headers=headers).json()
        assert recovered["state"] == "ready"
        with app.state.session_factory() as db:
            _save(db, app.state.settings)
            db.commit()
            assert _open(db, app.state.settings) == CANARY


def test_a_missing_check_token_is_written_the_next_time_nyctr_starts(tmp_path):
    settings, _data, factory, decision = _ready(tmp_path)
    with factory() as db:
        db.delete(db.get(Setting, secret_store.CHECK_KEY))
        db.commit()
        filled = secret_store.start(db, settings)
        db.commit()
        token = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert filled.state == "ready" and filled.attention == ""
        assert secret_key.unseal(token.encode(), decision.location) == secret_store.CHECK_PLAIN
    operator = ring(tmp_path / "operator.key", Fernet.generate_key())
    folder = tmp_path / "operator-data"
    folder.mkdir()
    _other, _data, factory, decision = _ready(folder, secret_key_file=str(operator))
    assert decision.state == "ready" and decision.source == "server" and decision.attention == ""
    with factory() as db:
        token = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert secret_key.unseal(token.encode(), decision.location) == secret_store.CHECK_PLAIN and not (folder / "data" / "keys").exists()


def test_a_portal_session_cannot_read_saved_key_status(tmp_path):
    app = live_app(tmp_path, public_url="http://console.test", portal_url="http://portal.test")
    with TestClient(app, base_url="http://console.test") as desk, TestClient(app, base_url="http://portal.test") as portal:
        seed_live_member(app)
        assert desk.get("/api/secrets/status").status_code == portal.get("/api/secrets/status").status_code == 401
        headers = (live_signin(portal, LIVE_MEMBER), live_signin(portal))
        assert {portal.get("/api/secrets/status", headers=item).status_code for item in headers} == {403}
        assert desk.get("/api/secrets/status", headers=live_signin(desk)).status_code == 200


def test_reading_a_saved_key_does_not_wait_on_the_directory_lock(tmp_path):
    settings, data, factory, _decision = _ready(tmp_path)
    with factory() as db:
        _save(db, settings)
        db.commit()
    held = os.open(data, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        started = time.monotonic()
        with factory() as db:
            assert _open(db, settings) == CANARY and secret_store.report(db, settings)["state"] == "ready"
        assert time.monotonic() - started < 1
    finally:
        fcntl.flock(held, fcntl.LOCK_UN)
        os.close(held)


def test_a_rolled_back_new_key_is_resealed_when_nothing_is_saved(tmp_path):
    """A commit that fails after the key file is published must not leave zero rows locked."""
    settings, data, factory, decision = _ready(tmp_path)
    path = data / "keys" / "secrets.key"
    with factory() as db:
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert secret_key.unseal(stale.encode(), decision.location) == secret_store.CHECK_PLAIN
    path.unlink()
    with factory() as db:
        created = secret_store.start(db, settings)
        assert created.state == "ready" and created.attention == secret_key.MADE
        db.rollback()
        stored = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert stored == stale
        with pytest.raises(secret_key.KeyUnavailable):
            secret_key.unseal(stored.encode(), str(path))
    kept = path.read_bytes()
    with factory() as db:
        assert secret_store.report(db, settings)["state"] == "locked"
        assert secret_store.report(db, settings)["message"] == secret_key.DIFFERENT_KEY
        with pytest.raises(secret_store.Locked):
            _save(db, settings)
    with factory() as db:
        again = secret_store.start(db, settings)
        db.commit()
        assert again.state == "ready" and again.attention == ""
    with factory() as db:
        fresh = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert fresh != stale and path.read_bytes() == kept
        assert secret_key.unseal(fresh.encode(), again.location) == secret_store.CHECK_PLAIN
        assert secret_store.report(db, settings)["state"] == "ready"
        _save(db, settings)
        assert _open(db, settings) == CANARY


def test_a_different_key_stays_locked_while_a_row_is_saved(tmp_path):
    settings, data, factory, _decision = _ready(tmp_path)
    path = data / "keys" / "secrets.key"
    with factory() as db:
        _save(db, settings)
        db.commit()
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
    ring(path, Fernet.generate_key())
    written = path.read_bytes()
    with factory() as db:
        started = secret_store.start(db, settings)
        assert started.state == "locked" and started.message == secret_key.DIFFERENT_KEY
        assert db.get(Setting, secret_store.CHECK_KEY).value["token"] == stale
        with pytest.raises(secret_store.Locked):
            _open(db, settings)
    assert path.read_bytes() == written


def test_an_operator_file_never_replaces_a_mismatched_check_token(tmp_path):
    operator = ring(tmp_path / "operator.key", Fernet.generate_key())
    folder = tmp_path / "operator-data"
    folder.mkdir()
    settings, _data, factory, decision = _ready(folder, secret_key_file=str(operator))
    assert decision.state == "ready" and decision.source == "server"
    with factory() as db:
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert list(db.scalars(select(Secret))) == []
    ring(operator, Fernet.generate_key())
    with factory() as db:
        started = secret_store.start(db, settings)
        assert started.state == "locked" and started.message == secret_key.SERVER_UNREADABLE
        assert db.get(Setting, secret_store.CHECK_KEY).value["token"] == stale
        assert list(db.scalars(select(Secret))) == []


def test_a_row_saved_during_reseal_keeps_the_old_token(tmp_path, monkeypatch):
    """A row that appears while the key is synced blocks the token replacement."""
    settings, data, factory, _decision = _ready(tmp_path)
    path = data / "keys" / "secrets.key"
    path.unlink()
    held = {}
    real_facts = secret_store._facts

    def grab(db, key_path):
        held["db"] = db
        return real_facts(db, key_path)

    def plant(_key_path):
        held["db"].add(Secret(
            owner_kind="integration", owner_id="office", field="api_key", binding=BINDING,
            token="not-a-real-seal", revision="1", created_by=ACTOR, updated_by=ACTOR))
        held["db"].flush()
        return True

    monkeypatch.setattr(secret_store, "_facts", grab)
    with factory() as db:
        created = secret_store.start(db, settings)
        db.rollback()
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert created.attention == secret_key.MADE
    monkeypatch.setattr(secret_key, "_sync_published", plant)
    with factory() as db:
        started = secret_store.start(db, settings)
        assert started.state == "locked" and started.message == secret_key.DIFFERENT_KEY
        assert db.get(Setting, secret_store.CHECK_KEY).value["token"] == stale
        assert db.scalar(select(Secret.id)) is not None


def test_a_reseal_that_cannot_sync_leaves_the_check_token(tmp_path, monkeypatch):
    """A generated key that cannot be synced does not replace the check token."""
    settings, data, factory, _decision = _ready(tmp_path)
    path = data / "keys" / "secrets.key"
    path.unlink()
    with factory() as db:
        created = secret_store.start(db, settings)
        db.rollback()
        stale = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert created.attention == secret_key.MADE
    monkeypatch.setattr(secret_key, "_sync_published", lambda _path: False)
    with factory() as db:
        started = secret_store.start(db, settings)
        assert started.state == "locked" and started.message == secret_key.UNSYNCED
        assert db.get(Setting, secret_store.CHECK_KEY).value["token"] == stale
    monkeypatch.setattr(secret_key, "_sync_published", lambda _path: True)
    with factory() as db:
        again = secret_store.start(db, settings)
        db.commit()
        assert again.state == "ready" and again.attention == ""
        fresh = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        assert fresh != stale
        assert secret_key.unseal(fresh.encode(), again.location) == secret_store.CHECK_PLAIN
