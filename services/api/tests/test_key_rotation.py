"""A new key and a re-encryption survive a simulated crash and a refusal."""

import json
import os
import threading
from pathlib import Path

import pytest
from conftest import LIVE_ADMIN, LIVE_MEMBER, live_app, live_signin, seed_live_member, signin
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select, update
from sqlalchemy.orm import Session
from test_collection_store import POSTGRES, postgres_database
from test_secret_store import ACTOR, BINDING, _open, _ready, _save

from nyctr import notices, secret_key, secret_store
from nyctr.config import Settings
from nyctr.main import create_app
from nyctr.models import Audit, Integration, Secret, Setting, User

CANARY = "CANARY-rotation-9f3a-typed-key"
ENGINES = ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)]
FILE_STEPS = ["pair-temp", "pair-renamed", "single-temp", "single-renamed"]
ROW_STEPS = ["rows", "resealed"]
ROTATE, REENCRYPT = "/api/secrets/rotate", "/api/secrets/reencrypt"
FORGET = "/api/secrets/forget"
WORD = {"confirm": "forget"}
ACTIONS = ("secrets.key_created", "secrets.reencrypted")

def _store(tmp_path, request, engine_kind):
    extra = {}
    if engine_kind == "postgresql":
        extra = postgres_database(request)
        if not extra:
            pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
    return _ready(tmp_path, **extra)

def _app(tmp_path, request, engine_kind, **overrides):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    os.chmod(data, 0o700)
    values = {"data_dir": str(data), "model_hosts": "llm.example", "worker_enabled": False}
    values.update(overrides)
    if engine_kind == "postgresql":
        found = postgres_database(request)
        if not found:
            pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
        values.update(found)
    return live_app(tmp_path, **values), data

def _post(client, path, headers, body):
    if body is None:
        return client.post(path, headers=headers)
    return client.post(path, headers=headers, json=body)

def _user(app):
    with app.state.session_factory() as db:
        return db.scalar(select(User.id).where(User.email == LIVE_ADMIN[0]))

def _rows(app):
    with app.state.session_factory() as db:
        tokens = [row.token for row in db.scalars(select(Secret).order_by(Secret.owner_kind, Secret.owner_id))]
        check = db.get(Setting, secret_store.CHECK_KEY)
        return tokens, None if check is None else check.value["token"]

def _audit(app, action):
    with app.state.session_factory() as db:
        row = db.scalar(select(Audit).where(Audit.action == action).order_by(Audit.created_at.desc()))
        return None if row is None else {"actor": row.actor_id, "details": row.details}

def _changes(app):
    with app.state.session_factory() as db:
        return db.scalar(select(func.count()).select_from(Audit).where(Audit.action.in_(ACTIONS)))

def _stop(monkeypatch, step):
    def checkpoint(name):
        if name == step:
            raise RuntimeError(step)
    monkeypatch.setattr(secret_key, "_checkpoint", checkpoint)

def _crash(tmp_path, request, engine_kind, monkeypatch, step):
    settings, _data, factory, _decision = _store(tmp_path, request, engine_kind)
    path = Path(settings.data_dir) / "keys" / "secrets.key"
    with factory() as db:
        _save(db, settings, value=CANARY)
        db.commit()
        before = db.scalar(select(Secret)).token
        check = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        original = path.read_bytes()
    _stop(monkeypatch, step)
    with factory() as db:
        with pytest.raises(RuntimeError, match=f"^{step}$"):
            kept = secret_store.make_new_key(db, settings, ACTOR)
            db.commit()
            secret_store.finish_new_key(settings, kept)
        db.rollback()
    monkeypatch.setattr(secret_key, "_checkpoint", lambda _name: None)
    old = original.splitlines()[0]
    published = path.read_bytes().splitlines()
    if step == "pair-temp":
        assert path.read_bytes() == original
    elif step == "single-renamed":
        assert len(published) == 1 and published != [old]
    else:
        assert len(published) == 2 and published[1] == old
    assert path.stat().st_mode & 0o777 == 0o600
    with factory() as db:
        token = db.scalar(select(Secret)).token
        sealed = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        if step in {"single-temp", "single-renamed"}:
            assert token != before and sealed != check
        else:
            assert token == before and sealed == check
        assert CANARY not in token and CANARY not in sealed
        decision = secret_store.start(db, settings)
        db.commit()
        assert decision.state == "ready" and _open(db, settings) == CANARY
    return settings, factory, path, published

@pytest.mark.parametrize("step", FILE_STEPS)
def test_a_crash_while_the_key_file_is_written_leaves_a_key_that_opens(tmp_path, request, monkeypatch, step):
    _crash(tmp_path, request, "sqlite", monkeypatch, step)

@pytest.mark.parametrize("engine_kind", ENGINES)
@pytest.mark.parametrize("step", ROW_STEPS)
def test_a_crash_before_the_new_ciphertext_is_committed_keeps_the_old(
        tmp_path, request, engine_kind, monkeypatch, step):
    _crash(tmp_path, request, engine_kind, monkeypatch, step)

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_paused_rotation_keeps_the_next_one_waiting(tmp_path, request, engine_kind, monkeypatch):
    """The next rotation does not re-encrypt until the paused one has committed and finished."""
    settings, _data, factory, _decision = _store(tmp_path, request, engine_kind)
    path = Path(settings.data_dir) / "keys" / "secrets.key"
    with factory() as db:
        _save(db, settings, value=CANARY)
        db.commit()
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 30.0)
    paused, release = threading.Event(), threading.Event()
    second_waiting, second_rows = threading.Event(), threading.Event()
    seen = {"rows": 0, "first": False}
    seen_lock = threading.Lock()
    def stop(step):
        if step == "waiting" and seen["first"]:
            second_waiting.set()
            return
        if step != "rows":
            return
        with seen_lock:
            seen["rows"] += 1
            which = seen["rows"]
        if which == 1:
            seen["first"] = True
            paused.set()
            assert release.wait(30)
            return
        second_rows.set()
    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []
    def rotate():
        try:
            with factory() as db:
                kept = secret_store.make_new_key(db, settings, ACTOR)
                db.commit()
                secret_store.finish_new_key(settings, kept)
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
    first = threading.Thread(target=rotate)
    second = threading.Thread(target=rotate)
    first.start()
    assert paused.wait(30)
    second.start()
    assert second_waiting.wait(30)
    assert not second_rows.is_set()
    release.set()
    first.join(30)
    second.join(30)
    assert not first.is_alive()
    assert not second.is_alive()
    assert errors == []
    assert len(path.read_bytes().splitlines()) == 1
    with factory() as db:
        assert _open(db, settings) == CANARY
        assert db.scalar(select(func.count()).select_from(Audit).where(Audit.action == "secrets.key_created")) == 2

def test_a_refused_write_during_rotation_is_the_fixed_refusal(tmp_path, request, monkeypatch):
    """A filesystem refusal while publishing the pair does not replace the key file."""
    settings, _data, factory, _decision = _store(tmp_path, request, "sqlite")
    path = Path(settings.data_dir) / "keys" / "secrets.key"
    original = path.read_bytes()
    def denied(*_args, **_kwargs):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(secret_key, "_publish_at", denied)
    with factory() as db:
        with pytest.raises(secret_store.Refused) as refused:
            secret_store.make_new_key(db, settings, ACTOR)
        assert str(refused.value) == secret_store.LOCKED
    assert path.read_bytes() == original

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_failed_reencryption_puts_every_saved_token_back(tmp_path, request, engine_kind, monkeypatch):
    """A failure on the second saved key commits neither row. Opening afterwards is not the proof."""
    settings, _data, factory, _decision = _store(tmp_path, request, engine_kind)
    real = secret_key.rotate_token
    with factory() as db:
        _save(db, settings, owner_id="one", value=CANARY)
        _save(db, settings, owner_id="two", value=CANARY + "-b")
        db.commit()
        before = {row.owner_id: row.token for row in db.scalars(select(Secret))}
        check = db.get(Setting, secret_store.CHECK_KEY).value["token"]
        seen = {"n": 0}
        def wrapped(token, key_path):
            seen["n"] += 1
            if seen["n"] == 2:
                db.flush()
                raise secret_key.KeyUnavailable()
            return real(token, key_path)
        monkeypatch.setattr(secret_key, "rotate_token", wrapped)
        with pytest.raises(secret_store.Refused) as refused:
            secret_store.make_new_key(db, settings, ACTOR)
        assert str(refused.value) == secret_store.LOCKED and seen["n"] == 2
        held = {row.owner_id: row.token for row in db.scalars(select(Secret))}
        assert held["one"] != before["one"] and held["two"] == before["two"]
        db.rollback()
    with factory() as db:
        restored = {row.owner_id: row.token for row in db.scalars(select(Secret))}
        assert restored == before
        assert db.get(Setting, secret_store.CHECK_KEY).value["token"] == check
        assert len((Path(settings.data_dir) / "keys" / "secrets.key").read_bytes().splitlines()) == 2

def _source(client, headers, name, **extra):
    body = {"provider": "nextdns", "name": name, "config": {"profile_id": "abc123"},
            "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}
    body.update(extra)
    return client.post("/api/integrations", headers=headers, json=body)

def _model(client, headers):
    body = {"endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": "", "trace": "off",
            "timeout_seconds": 30, "credential": "stored", "key_action": "replace", "api_key": CANARY}
    return client.put("/api/model", headers=headers, json=body)

def _write(path, keys):
    path.write_bytes(b"".join(key + b"\n" for key in keys))
    path.chmod(0o600)

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_making_a_new_key_leaves_one_line_and_the_old_line_cannot_read(tmp_path, request, engine_kind):
    """The committed ciphertext opens with the new line only. The record names the generated key and nothing else."""
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        key = data / "keys" / "secrets.key"
        old, before = key.read_bytes().splitlines()[0], _rows(app)[0]
        made = _post(client, ROTATE, headers, None)
        assert made.status_code == 200, made.text
        assert CANARY not in made.text and made.json()["source"] == "generated" and made.json()["count"] == 1
        new = key.read_bytes().splitlines()
        assert len(new) == 1 and new[0] != old and new[0].decode() not in made.text
        assert key.stat().st_mode & 0o777 == 0o600
        tokens, check = _rows(app)
        assert tokens != before and CANARY.encode() in Fernet(new[0]).decrypt(tokens[0].encode())
        with pytest.raises(InvalidToken):
            Fernet(old).decrypt(tokens[0].encode())
        with pytest.raises(InvalidToken):
            Fernet(old).decrypt(check.encode())
        assert secret_key.unseal(check.encode(), key) == secret_store.CHECK_PLAIN
        record = _audit(app, "secrets.key_created")
        assert record == {"actor": _user(app), "details": {"source": "generated"}}
        assert CANARY not in json.dumps(record)

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_an_operator_file_is_reencrypted_and_never_written(tmp_path, request, engine_kind):
    """The server file, including a link to it, stays byte for byte. A generated key and a single line are refused."""
    made = tmp_path / "made"
    made.mkdir()
    plain, data = _app(made, request, engine_kind)
    with TestClient(plain) as client:
        key = data / "keys" / "secrets.key"
        before = key.read_bytes()
        refused = _post(client, REENCRYPT, live_signin(client), None)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.OWN_KEY
        assert key.read_bytes() == before and len(before.splitlines()) == 1
    new, old = Fernet.generate_key(), Fernet.generate_key()
    target, link = tmp_path / "held.key", tmp_path / "server.key"
    _write(target, [new, old])
    link.symlink_to(target)
    held, inode = target.read_bytes(), target.stat().st_ino
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, engine_kind, secret_key_file=str(link))
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        refused = _post(client, ROTATE, headers, None)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.SERVER_ROTATE
        assert CANARY not in refused.text
        assert target.read_bytes() == held and target.stat().st_ino == inode and link.is_symlink()
        done = _post(client, REENCRYPT, headers, None)
        assert done.status_code == 200, done.text
        assert CANARY not in done.text and new.decode() not in done.text and old.decode() not in done.text
        assert target.read_bytes() == held and target.stat().st_ino == inode and link.is_symlink()
        tokens, check = _rows(app)
        assert CANARY.encode() in Fernet(new).decrypt(tokens[0].encode())
        with pytest.raises(InvalidToken):
            Fernet(old).decrypt(tokens[0].encode())
        with pytest.raises(InvalidToken):
            Fernet(old).decrypt(check.encode())
        record = _audit(app, "secrets.reencrypted")
        assert record == {"actor": _user(app), "details": {"source": "server"}}
        broken = b"not-a-key\n"
        target.write_bytes(broken)
        target.chmod(0o600)
        for path, body in ((REENCRYPT, None), (FORGET, WORD)):
            refused = _post(client, path, headers, body)
            assert refused.status_code == 409 and refused.json()["detail"] == secret_key.DAMAGED, refused.text
            assert target.read_bytes() == broken and link.is_symlink() and _rows(app)[0] == tokens
    alone = tmp_path / "one.key"
    _write(alone, [Fernet.generate_key()])
    snapshot = alone.read_bytes()
    one_dir = tmp_path / "one"
    one_dir.mkdir()
    one, _data = _app(one_dir, request, engine_kind, secret_key_file=str(alone))
    with TestClient(one) as client:
        refused = _post(client, REENCRYPT, live_signin(client), None)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.NEED_BOTH
        assert alone.read_bytes() == snapshot


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_reencrypt_that_cannot_hold_the_folder_is_the_locked_sentence(
        tmp_path, request, engine_kind, monkeypatch):
    """When the hold cannot open the key folder, re-encrypt answers 409 and leaves every row as it was."""
    key = tmp_path / "server.key"
    _write(key, [Fernet.generate_key(), Fernet.generate_key()])
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, engine_kind, secret_key_file=str(key))
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        before = _rows(app)

        def boom(_path):
            raise secret_key.KeyUnavailable()

        monkeypatch.setattr(secret_key, "hold_for_rotation", boom)
        refused = _post(client, REENCRYPT, headers, None)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.LOCKED
        assert _rows(app) == before and _audit(app, "secrets.reencrypted") is None


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_member_the_portal_a_missing_token_the_demo_and_a_wrong_origin_change_nothing(
        tmp_path, request, engine_kind):
    """Rotate, re-encrypt and forget stay as they were for those callers. The demo refuses forget."""
    app, _data = _app(tmp_path, request, engine_kind, public_url="http://console.test",
                      portal_url="http://portal.test")
    with TestClient(app, base_url="http://console.test") as desk, \
            TestClient(app, base_url="http://portal.test") as portal:
        admin = live_signin(desk)
        assert _source(desk, admin, "Office DNS").status_code == 201
        before, changes = _rows(app), _changes(app)
        key = Path(secret_store.key_path(app.state.settings)).read_bytes()
        seed_live_member(app)
        callers = (
            (portal, live_signin(portal, LIVE_MEMBER)),
            (portal, live_signin(portal, LIVE_ADMIN)),
            (desk, {}),
            (desk, {**admin, "Origin": "https://evil.example"}),
        )
        calls = ((ROTATE, None), (REENCRYPT, None), (FORGET, WORD))
        for client, headers in callers:
            for path, body in calls:
                refused = _post(client, path, headers, body)
                assert refused.status_code == 403 and CANARY not in refused.text
        assert _rows(app) == before and _changes(app) == changes
        assert Path(secret_store.key_path(app.state.settings)).read_bytes() == key
    demo = create_app(Settings(mode="demo", database_url="sqlite:///:memory:", public_url="http://testserver",
                               cookie_secure=False))
    with TestClient(demo) as client:
        headers = signin(client)
        for path, body in ((ROTATE, None), (REENCRYPT, None), (FORGET, WORD)):
            refused = _post(client, path, headers, body)
            assert refused.status_code == 409 and refused.json()["detail"] == secret_key.DEMO
            assert CANARY not in refused.text

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_damaged_key_file_is_left_where_it_is(tmp_path, request, engine_kind):
    """Make a new key and forget both stop before the commit, and both say to move the file away."""
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        path = data / "keys" / "secrets.key"
        held = b"not-a-key\n"
        path.write_bytes(held)
        path.chmod(0o600)
        before = _rows(app)
        for route, body in ((ROTATE, None), (FORGET, WORD)):
            refused = _post(client, route, headers, body)
            assert refused.status_code == 409 and refused.json()["detail"] == secret_key.DAMAGED
            assert CANARY not in refused.text
            assert path.read_bytes() == held and _rows(app) == before
            assert list(path.parent.glob(".secrets.key.new")) == []

def _identity(app, owner_id):
    with app.state.session_factory() as db:
        row = db.scalar(select(Secret).where(Secret.owner_id == owner_id))
        return row.revision, row.updated_at, row.updated_by

def _replace(client, headers, saved, value):
    return client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
        "name": saved["name"], "config": saved["config"], "secret_ref": "",
        "credential": "stored", "key_action": "replace", "api_key": value,
        "expected_secret_revision": saved["credential"]["revision"]})

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_save_that_waits_out_a_rotation_says_the_key_is_busy(tmp_path, request, engine_kind, monkeypatch):
    """A save blocked by a rotation is asked to wait. It is not told to restore the key file."""
    app, _data = _app(tmp_path, request, engine_kind)
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 0.3)
    paused, release = threading.Event(), threading.Event()
    def stop(step):
        if step == "rows":
            paused.set()
            assert release.wait(30)
    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []
    def rotate():
        try:
            with app.state.session_factory() as db:
                kept = secret_store.make_new_key(db, app.state.settings, ACTOR)
                db.commit()
                secret_store.finish_new_key(app.state.settings, kept)
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            secret_store.end_rotation()
    worker = threading.Thread(target=rotate)
    with TestClient(app) as client:
        headers = live_signin(client)
        worker.start()
        try:
            assert paused.wait(30)
            refused = _source(client, headers, "During")
            assert refused.status_code == 409, refused.text
            assert refused.json()["detail"] == secret_key.BUSY
            assert secret_store.LOCKED not in refused.text
            notice = client.put("/api/notices", headers=headers, json={
                "target": "", "secret_ref": "", "credential": "stored", "key_action": "replace",
                "api_key": CANARY})
            assert notice.status_code == 409, notice.text
            assert notice.json()["detail"] == secret_key.BUSY
            assert secret_store.LOCKED not in notice.text
        finally:
            release.set()
            worker.join(30)
    assert errors == []

def test_a_refused_lock_uses_the_lock_sentence(tmp_path, request, monkeypatch):
    """A lock the system will not grant is not the same sentence as a missing key file."""
    settings, _data, factory, _decision = _store(tmp_path, request, "sqlite")
    def boom(*_args, **_kwargs):
        raise secret_key.KeyRefused()
    monkeypatch.setattr(secret_key, "hold_for_rotation", boom)
    with factory() as db:
        with pytest.raises(secret_store.Refused) as refused:
            secret_store.hold_save(db, settings)
        assert str(refused.value) == secret_key.LOCK_REFUSED

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_file_step_that_fails_after_commit_does_not_say_nothing_was_saved(
        tmp_path, request, engine_kind, monkeypatch):
    """The rows are committed. The answer says the old key is still in the file."""
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        key = data / "keys" / "secrets.key"
        before = _rows(app)[0]
        def boom(*_args, **_kwargs):
            raise secret_key.KeyBusy()
        monkeypatch.setattr(secret_key, "finish_rotation", boom)
        made = _post(client, ROTATE, headers, None)
        assert made.status_code == 200, made.text
        assert made.json()["note"] == secret_store.ROTATE_NOTE
        assert "Nothing new was saved" not in made.text and CANARY not in made.text
        assert len(key.read_bytes().splitlines()) == 2
        tokens, _check = _rows(app)
        assert tokens != before and made.json()["count"] == 1

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_failed_commit_does_not_drop_the_old_key(tmp_path, request, engine_kind, monkeypatch):
    """Finish runs after the commit. A commit that fails leaves the pair and the old ciphertext."""
    app, data = _app(tmp_path, request, engine_kind)
    original = Session.commit
    def commit(self):
        pending = any(isinstance(obj, Audit) and obj.action == "secrets.key_created" for obj in self.new)
        if pending:
            raise RuntimeError("commit failed")
        return original(self)
    monkeypatch.setattr(Session, "commit", commit)
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = live_signin(client)
        made_source = _source(client, headers, "Office DNS")
        assert made_source.status_code == 201, made_source.text
        key = data / "keys" / "secrets.key"
        before = _rows(app)[0]
        old = key.read_bytes().splitlines()[0]
        refused = _post(client, ROTATE, headers, None)
        assert refused.status_code == 500
        assert CANARY not in refused.text
        lines = key.read_bytes().splitlines()
        kept_pair = len(lines) == 2 and lines[1] == old
        assert kept_pair
        assert _rows(app)[0] == before

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_rotation_keeps_the_revision_and_the_old_form_still_replaces(tmp_path, request, engine_kind):
    """Re-encryption does not change who saved a key, or when. That form can still replace it."""
    app, _data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _source(client, headers, "Office DNS")
        assert saved.status_code == 201, saved.text
        body = saved.json()
        stamp = _identity(app, body["id"])
        made = _post(client, ROTATE, headers, None)
        assert made.status_code == 200, made.text
        assert _identity(app, body["id"]) == stamp
        replaced = _replace(client, headers, body, CANARY + "-b")
        assert replaced.status_code == 200, replaced.text
        assert _identity(app, body["id"])[0] != stamp[0]
    held = tmp_path / "held.key"
    _write(held, [Fernet.generate_key(), Fernet.generate_key()])
    root = tmp_path / "operator"
    root.mkdir()
    operator, _data = _app(root, request, engine_kind, secret_key_file=str(held))
    with TestClient(operator) as client:
        headers = live_signin(client)
        saved = _source(client, headers, "Office DNS")
        assert saved.status_code == 201, saved.text
        body = saved.json()
        stamp = _identity(operator, body["id"])
        again = _post(client, REENCRYPT, headers, None)
        assert again.status_code == 200, again.text
        assert _identity(operator, body["id"]) == stamp
        replaced = _replace(client, headers, body, CANARY + "-c")
        assert replaced.status_code == 200, replaced.text
        assert _identity(operator, body["id"])[0] != stamp[0]

def _outside(path, monkeypatch):
    """Hold the key on another thread, before it has written a row, until ``release`` is set."""
    held, release, waiting = threading.Event(), threading.Event(), threading.Event()
    owner = {"done": False}

    def stop(step):
        if step == "held" and not owner["done"]:
            owner["done"] = True
            held.set()
            assert release.wait(30)
        elif step == "waiting" and owner["done"]:
            waiting.set()

    monkeypatch.setattr(secret_key, "LOCK_WAIT", 30.0)
    monkeypatch.setattr(secret_key, "_checkpoint", stop)

    def run():
        try:
            secret_key.hold_for_rotation(path)
        finally:
            secret_key.release_rotation()

    thread = threading.Thread(target=run)
    thread.start()
    assert held.wait(30)
    return release, waiting, thread

@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_typed_save_holds_until_its_commit(tmp_path, request, engine_kind, monkeypatch):
    """A rotation hold stays outside until the save commits. A savepoint must not drop the hold."""
    settings, data, factory, _decision = _store(tmp_path, request, engine_kind)
    path = data / "keys" / "secrets.key"
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 30.0)
    paused, release = threading.Event(), threading.Event()
    parked, allow = threading.Event(), threading.Event()
    committed, close = threading.Event(), threading.Event()
    waiting, held = threading.Event(), threading.Event()

    def stop(step):
        if step == "sealed":
            paused.set()
            assert release.wait(30)
        elif step == "save-parked":
            parked.set()
            assert allow.wait(30)
        elif step == "save-committed":
            committed.set()
            assert close.wait(30)
        elif paused.is_set() and step == "waiting":
            waiting.set()
        elif paused.is_set() and step == "held":
            held.set()

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []

    def save():
        try:
            with factory() as db:
                secret_store.put(db, settings, owner_kind="notices", owner_id="signing", field="signing_secret",
                                 binding=BINDING, value=CANARY, actor=ACTOR)
                secret_key._checkpoint("save-parked")
                db.commit()
                # Still inside the session. The commit has to have released the hold already.
                secret_key._checkpoint("save-committed")
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            # The check already ran. This only clears a hold the commit left behind.
            secret_key.release_rotation()

    def rotate():
        try:
            secret_key.hold_for_rotation(path)
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            secret_key.release_rotation()

    saver, rotator = threading.Thread(target=save), threading.Thread(target=rotate)
    try:
        saver.start()
        assert paused.wait(30)
        rotator.start()
        assert waiting.wait(30) and not held.is_set()
        release.set()
        assert parked.wait(30) and not held.is_set()
        allow.set()
        assert committed.wait(30)
        assert held.wait(30)
        close.set()
        saver.join(30)
        rotator.join(30)
        assert errors == []
    finally:
        release.set()
        allow.set()
        close.set()
        saver.join(30)
        rotator.join(30)

def test_a_row_that_appears_while_a_save_waits_is_a_conflict(tmp_path, request, monkeypatch):
    """The save that waited records no row. The one that committed keeps its revision."""
    settings, _data, factory, _decision = _store(tmp_path, request, "sqlite")
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 30.0)
    paused, release, waiting = threading.Event(), threading.Event(), threading.Event()
    saves = {"n": 0}

    def stop(step):
        if step == "sealed":
            saves["n"] += 1
            if saves["n"] == 1:
                paused.set()
                assert release.wait(30)
        elif step == "waiting" and paused.is_set():
            waiting.set()

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    revisions, errors = [], []

    def once():
        try:
            with factory() as db:
                revisions.append(secret_store.put(
                    db, settings, owner_kind="notices", owner_id="signing", field="signing_secret",
                    binding=BINDING, value=CANARY, actor=ACTOR))
                db.commit()
        except HTTPException as error:
            errors.append((error.status_code, error.detail))
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            secret_key.release_rotation()

    first, second = threading.Thread(target=once), threading.Thread(target=once)
    try:
        first.start()
        assert paused.wait(30)
        second.start()
        assert waiting.wait(30)
        release.set()
        first.join(30)
        second.join(30)
    finally:
        release.set()
        first.join(30)
        second.join(30)
    assert errors == [(409, secret_store.CONFLICT)] and len(revisions) == 1
    with factory() as db:
        row = db.scalar(select(Secret).where(Secret.owner_id == "signing"))
        assert row.revision == revisions[0]

@pytest.mark.parametrize("engine_kind", ENGINES)
@pytest.mark.parametrize("which", ["new", "edit", "model"])
def test_a_save_holds_the_key_before_it_locks_a_row(tmp_path, request, monkeypatch, engine_kind, which):
    """Another connection can still write while this save waits for the key."""
    app, data = _app(tmp_path, request, engine_kind)
    path = data / "keys" / "secrets.key"
    errors, found = [], []

    def pin_during(_mapper, _connection, target):
        # The new row's id is chosen here, so the probe can insert that same primary key.
        if target.name == "During":
            target.id = "during-save"

    if which == "new":
        event.listen(Integration, "before_insert", pin_during)
    try:
        with TestClient(app) as client:
            headers = live_signin(client)
            target = None
            if which == "edit":
                made = client.post("/api/integrations", headers=headers, json={
                    "provider": "nextdns", "name": "Office", "config": {"profile_id": "abc123"},
                    "secret_ref": "NYCTR_CONNECTOR_SECRET_DNS"})
                assert made.status_code == 201, made.text
                target = made.json()
            elif which == "model":
                made = client.put("/api/model", headers=headers, json={
                    "endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": "",
                    "trace": "off", "timeout_seconds": 30, "credential": "none", "key_action": "keep"})
                assert made.status_code == 200, made.text
            release, waiting, holder = _outside(path, monkeypatch)
            saver = None
            probe_thread = None
            try:
                def go():
                    try:
                        if which == "new":
                            errors.append(_source(client, headers, "During").status_code)
                        elif which == "edit":
                            errors.append(_replace(client, headers, target, CANARY + "-b").status_code)
                        else:
                            errors.append(_model(client, headers).status_code)
                    except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
                        errors.append(type(exc).__name__)

                saver = threading.Thread(target=go)
                saver.start()
                assert waiting.wait(30)
                done = threading.Event()

                def probe():
                    try:
                        with app.state.session_factory() as db:
                            if which == "new":
                                # A count is not blocked by an uncommitted insert. This insert conflicts
                                # with the flushed row, then rolls back so the save can still store it.
                                db.add(Integration(
                                    id="during-save", provider="nextdns", name="During",
                                    config={"profile_id": "abc123"}, secret_ref="", capabilities=[]))
                                db.flush()
                                db.rollback()
                                found.append(0)
                            elif which == "edit":
                                db.execute(update(Integration).where(
                                    Integration.id == target["id"]).values(name="Office"))
                                db.commit()
                            else:
                                db.execute(update(Setting).where(Setting.key == "model_connection").values(
                                    updated_by="probe"))
                                db.commit()
                        done.set()
                    except Exception as exc:  # noqa: BLE001 - a locked row surfaces here
                        errors.append(type(exc).__name__)

                probe_thread = threading.Thread(target=probe)
                probe_thread.start()
                assert done.wait(8)
            finally:
                release.set()
                holder.join(30)
                if saver is not None:
                    saver.join(30)
                if probe_thread is not None:
                    probe_thread.join(30)
    finally:
        if which == "new":
            event.remove(Integration, "before_insert", pin_during)
    assert found == ([0] if which == "new" else [])
    assert all(item in (200, 201, 409) for item in errors)


STORED = {"target": "", "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}


def test_a_failed_notice_save_releases_the_hold(tmp_path, request, monkeypatch):
    """An audit failure after the hold does not leave the key busy."""
    app, data = _app(tmp_path, request, "sqlite")

    def boom(*_args, **_kwargs):
        raise RuntimeError("audit once")

    monkeypatch.setattr(notices, "audit", boom)
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = live_signin(client)
        failed = client.put("/api/notices", headers=headers, json=STORED)
        assert failed.status_code == 500 and CANARY not in failed.text
    assert secret_key._rotation_gate.locked() is False
    secret_key.hold_for_rotation(data / "keys" / "secrets.key")
    secret_key.release_rotation()


def test_a_legacy_notice_refusal_is_the_busy_sentence(tmp_path, request, monkeypatch):
    """The older notice body returns the refusal, not an internal error."""
    app, _data = _app(tmp_path, request, "sqlite")

    def boom(*_args, **_kwargs):
        raise secret_store.Refused(secret_key.BUSY)

    monkeypatch.setattr(notices, "save", boom)
    with TestClient(app) as client:
        headers = live_signin(client)
        refused = client.put("/api/notices", headers=headers, json={"target": "", "secret_ref": ""})
        assert refused.status_code == 409 and refused.json()["detail"] == secret_key.BUSY


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_waiting_notice_save_does_not_stop_another_request(tmp_path, request, monkeypatch, engine_kind):
    """A status read is answered while a notice save waits for the key on another thread."""
    app, data = _app(tmp_path, request, engine_kind)
    loop_thread = {}

    @app.middleware("http")
    async def remember_loop(incoming, call_next):
        loop_thread["thread"] = threading.current_thread()
        return await call_next(incoming)

    outcome, save_thread = [], {}
    with TestClient(app) as client:
        headers = live_signin(client)
        release, waiting, holder = _outside(data / "keys" / "secrets.key", monkeypatch)
        checkpoint = secret_key._checkpoint

        def watch(step):
            if step == "waiting":
                save_thread["thread"] = threading.current_thread()
            checkpoint(step)

        monkeypatch.setattr(secret_key, "_checkpoint", watch)
        saver = None
        try:
            def go():
                try:
                    outcome.append(client.put("/api/notices", headers=headers, json=STORED).status_code)
                except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
                    outcome.append(type(exc).__name__)

            saver = threading.Thread(target=go)
            saver.start()
            assert waiting.wait(30)
            # TestClient ignores a request timeout, so the pin is which thread waits.
            assert save_thread["thread"] is not loop_thread["thread"]
            status = client.get("/api/secrets/status", headers=headers)
            assert status.status_code == 200
        finally:
            release.set()
            holder.join(30)
            if saver is not None:
                saver.join(30)
    assert outcome == [200]


def _operator(tmp_path, request, engine_kind):
    """An operator file with one key, and a check token sealed under that key."""
    extra = {}
    if engine_kind == "postgresql":
        extra = postgres_database(request)
        if not extra:
            pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
    old, new = Fernet.generate_key(), Fernet.generate_key()
    key = tmp_path / "server.key"
    _write(key, [old])
    folder = tmp_path / "install"
    folder.mkdir()
    settings, _data, factory, decision = _ready(folder, secret_key_file=str(key), **extra)
    assert decision.state == "ready" and decision.source == "server"
    return settings, factory, key, new, old


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_reencrypt_waits_for_the_save_sealed_under_the_old_key(
        tmp_path, request, engine_kind, monkeypatch):
    """The save commits its old-key token before re-encrypt reads, so that row is sealed under the new key."""
    settings, factory, key, new, old = _operator(tmp_path, request, engine_kind)
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 30.0)
    sealed, release, waiting = threading.Event(), threading.Event(), threading.Event()

    def stop(step):
        if step == "sealed":
            sealed.set()
            assert release.wait(30)
        elif step == "waiting" and sealed.is_set():
            waiting.set()

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []

    def save():
        try:
            with factory() as db:
                _save(db, settings, owner_id="during", value=CANARY)
                db.commit()
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)

    def reseal():
        try:
            with factory() as db:
                secret_store.reencrypt(db, settings, ACTOR)
                db.commit()
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)

    saver = threading.Thread(target=save)
    saver.start()
    assert sealed.wait(30)
    _write(key, [new, old])
    worker = threading.Thread(target=reseal)
    worker.start()
    assert waiting.wait(30)
    release.set()
    saver.join(30)
    worker.join(30)
    assert errors == [] and not saver.is_alive() and not worker.is_alive()
    with factory() as db:
        token = db.scalar(select(Secret.token).where(Secret.owner_id == "during"))
        assert CANARY.encode() in Fernet(new).decrypt(token.encode())
        with pytest.raises(InvalidToken):
            Fernet(old).decrypt(token.encode())


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_save_while_reencrypt_is_open_is_the_busy_sentence(
        tmp_path, request, engine_kind, monkeypatch):
    """A save that arrives after the rows are read is busy, so it cannot commit an old-key token."""
    settings, factory, key, new, old = _operator(tmp_path, request, engine_kind)
    with factory() as db:
        _save(db, settings, value=CANARY)
        db.commit()
    _write(key, [new, old])
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 0.5)
    parked, release = threading.Event(), threading.Event()

    def stop(step):
        if step == "rows":
            parked.set()
            assert release.wait(30)

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []

    def reseal():
        try:
            with factory() as db:
                secret_store.reencrypt(db, settings, ACTOR)
                db.commit()
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)

    worker = threading.Thread(target=reseal)
    worker.start()
    try:
        assert parked.wait(30)
        _write(key, [old])
        with pytest.raises(secret_store.Refused) as refused:
            with factory() as db:
                _save(db, settings, owner_id="racer", value=CANARY)
                db.commit()
        assert str(refused.value) == secret_key.BUSY
        with factory() as db:
            assert db.scalar(select(func.count()).select_from(Secret)) == 1
    finally:
        _write(key, [new, old])
        release.set()
        worker.join(30)
    assert errors == [] and not worker.is_alive()
    with factory() as db:
        token = db.scalar(select(Secret.token))
        assert CANARY.encode() in Fernet(new).decrypt(token.encode())
        with pytest.raises(InvalidToken):
            Fernet(old).decrypt(token.encode())


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_refused_reencrypt_releases_the_hold(tmp_path, request, engine_kind, monkeypatch):
    """A refusal after the hold rolls the session back, and another thread can take the hold."""
    settings, factory, key, new, _old = _operator(tmp_path, request, engine_kind)
    _write(key, [new, _old])
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 1.0)
    taken = {}
    real_hold, real_rotate = secret_key.hold_for_rotation, secret_key.rotate_token

    def watch(path):
        taken["yes"] = True
        real_hold(path)

    def boom(_token, _path):
        raise secret_key.KeyUnavailable()

    monkeypatch.setattr(secret_key, "hold_for_rotation", watch)
    monkeypatch.setattr(secret_key, "rotate_token", boom)
    with factory() as db:
        with pytest.raises(secret_store.Refused) as refused:
            secret_store.reencrypt(db, settings, ACTOR)
        assert str(refused.value) == secret_store.LOCKED and taken == {"yes": True}
        db.rollback()
    monkeypatch.setattr(secret_key, "hold_for_rotation", real_hold)
    monkeypatch.setattr(secret_key, "rotate_token", real_rotate)
    outcome = []

    def other():
        try:
            secret_key.hold_for_rotation(key)
        except secret_key.KeyBusy:
            outcome.append("busy")
            return
        secret_key.release_rotation()
        outcome.append("free")

    probe = threading.Thread(target=other)
    probe.start()
    probe.join(30)
    assert outcome == ["free"] and not probe.is_alive()
    with factory() as db:
        _save(db, settings, owner_id="after", value=CANARY)
        db.commit()
        assert _open(db, settings, owner_id="after") == CANARY
