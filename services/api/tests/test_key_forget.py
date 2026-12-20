"""Forget removes every saved key, sets a generated file aside, and asks for a typed key again."""

import json
import shutil
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import live_signin
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_key_rotation import (
    CANARY,
    ENGINES,
    FORGET,
    WORD,
    _app,
    _audit,
    _model,
    _rows,
    _source,
    _store,
    _user,
    _write,
)
from test_secret_store import ACTOR, BINDING, _ready

from nyctr import model_credential, secret_key, secret_store, source_credential
from nyctr.main import create_app
from nyctr.models import Audit, Integration, Secret, Setting
from nyctr.source_credential import binding_for


def _typed_save(db, settings, kind):
    """Save one typed key the way that owner does. A notice key has no route of its own."""
    if kind == "source":
        source = SimpleNamespace(id="office", provider="nextdns", config={"profile_id": "abc123"})
        source_credential.write(
            db, settings, source, source_credential.Plan("stored", "replaced", "", CANARY, None), ACTOR)
        return
    if kind == "model":
        model_credential.write(
            db, settings, model_credential.Plan("stored", "replaced", "", CANARY, None, True, {}),
            "https://llm.example/v1", ACTOR)
        return
    secret_store.put(db, settings, owner_kind="notices", owner_id="signing", field="signing_secret",
                     binding=BINDING, value=CANARY, actor=ACTOR)


@pytest.mark.parametrize("kind", ["source", "model", "notices"])
@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_typed_save_keeps_the_key_until_that_save_commits(tmp_path, request, engine_kind, kind, monkeypatch):
    """Forget cannot drop the key file while a source, model, or notice save still holds it.

    The save commits first. Removing the hold lets Forget finish during the pause, and this test fails.
    """
    settings, _data, factory, _decision = _store(tmp_path, request, engine_kind)
    path = Path(settings.data_dir) / "keys" / "secrets.key"
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 30.0)
    paused, release = threading.Event(), threading.Event()
    parked, allow_commit = threading.Event(), threading.Event()
    forget_waiting, forget_held = threading.Event(), threading.Event()

    def stop(step):
        # The save's own hold happens before it pauses. Only the later wait belongs to Forget.
        if step == "sealed":
            paused.set()
            assert release.wait(30)
        elif step == "save-parked":
            parked.set()
            assert allow_commit.wait(30)
        elif step == "waiting" and paused.is_set():
            forget_waiting.set()
        elif step == "held" and paused.is_set():
            forget_held.set()

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []

    def save():
        try:
            with factory() as db:
                _typed_save(db, settings, kind)
                secret_key._checkpoint("save-parked")
                db.commit()
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            secret_store.end_rotation()

    def forget():
        try:
            with factory() as db:
                secret_store.forget(db, settings, ACTOR)
                db.commit()
                secret_store.retire_generated(settings)
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            secret_store.end_rotation()

    saver = threading.Thread(target=save)
    forgetter = threading.Thread(target=forget)
    try:
        saver.start()
        assert paused.wait(30)
        forgetter.start()
        assert forget_waiting.wait(30)
        assert not forget_held.is_set()
        assert path.is_file()
        release.set()
        assert parked.wait(30)
        assert not forget_held.is_set()
        allow_commit.set()
        saver.join(30)
        assert forget_held.wait(30)
        forgetter.join(30)
        assert not saver.is_alive()
        assert not forgetter.is_alive()
        assert errors == []
        aside = list(path.parent.glob("secrets.key.forgotten-*"))
        assert not path.exists() and len(aside) == 1
        with factory() as db:
            assert db.scalar(select(func.count()).select_from(Secret)) == 0
    finally:
        release.set()
        allow_commit.set()
        saver.join(30)
        forgetter.join(30)


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_forget_asks_for_every_typed_key_again_and_makes_the_new_key_at_once(tmp_path, request, engine_kind):
    """The word forget removes every saved key in one commit. A damaged file is a different test."""
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        office = _source(client, headers, "Office DNS")
        assert office.status_code == 201, office.text
        server = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Controller", "config": {"profile_id": "abc124"},
            "secret_ref": "NYCTR_CONNECTOR_SECRET_DNS"})
        assert server.status_code == 201 and server.json()["credential"]["source"] == "server"
        assert _model(client, headers).status_code == 200
        notice = client.put("/api/notices", headers=headers, json={
            "target": "", "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY})
        assert notice.status_code == 200, notice.text
        assert CANARY not in notice.text
        status = client.get("/api/secrets/status", headers=headers).json()
        assert status["count"] == 3 and status["owners"] == {"integration": 1, "model": 1, "notices": 1}
        for body in ({"confirm": "forgot"}, {"confirm": "forget", "also": CANARY}, {"confirm": CANARY}):
            refused = client.post(FORGET, headers=headers, json=body)
            assert refused.status_code == 409 and refused.json()["detail"] == secret_store.NEED_WORD
            assert CANARY not in refused.text
        for raw in (b"[]", b"true", b'"forget"'):
            refused = client.post(FORGET, headers={**headers, "Content-Type": "application/json"}, content=raw)
            assert refused.status_code == 409 and refused.json()["detail"] == secret_store.NEED_WORD
        wide = b'{"confirm":"forget"' + (b" " * 240) + b"}"
        assert len(wide) > 256
        refused = client.post(FORGET, headers={**headers, "Content-Type": "application/json"}, content=wide)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.UNREADABLE_BODY
        assert len(_rows(app)[0]) == 3
        key = data / "keys" / "secrets.key"
        assert key.is_file()
        held = key.read_bytes()
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert CANARY not in forgotten.text
        body = forgotten.json()
        assert body["state"] == "ready" and body["source"] == "generated"
        assert body["count"] == 0 and body["owners"] == {"integration": 0, "model": 0, "notices": 0}
        aside = list(key.parent.glob("secrets.key.forgotten-*"))
        assert key.is_file() and key.read_bytes() != held
        assert len(aside) == 1 and aside[0].stat().st_mode & 0o777 == 0o600 and aside[0].read_bytes() == held
        listed = {row["name"]: row["credential"] for row in client.get("/api/integrations", headers=headers).json()}
        assert listed["Office DNS"]["source"] == "stored" and listed["Office DNS"]["saved"] is False
        assert listed["Office DNS"]["problem"] == secret_store.UNUSABLE
        assert listed["Controller"]["source"] == "server" and listed["Controller"]["problem"] is None
        model = client.get("/api/model", headers=headers).json()
        assert model["problem"] == secret_store.UNUSABLE
        assert model["credential"]["source"] == "stored" and model["credential"]["saved"] is False
        assert client.get("/api/notices", headers=headers).json()["problem"] == secret_store.UNUSABLE
        sync = client.post(f"/api/integrations/{office.json()['id']}/sync", headers=headers)
        assert sync.status_code == 409 and sync.json()["detail"] == secret_store.UNUSABLE
        assert CANARY not in sync.text
        with app.state.session_factory() as db:
            assert db.scalar(select(func.count()).select_from(Secret)) == 0
            assert db.get(Setting, secret_store.FORGOTTEN).value == {"notices": True}
            assert secret_store._facts(db, secret_store.key_path(app.state.settings))[1] == "matches"
        record = _audit(app, "secrets.forgotten")
        assert record == {"actor": _user(app), "details": {
            "integration": 1, "model": 1, "notices": 1, "file": "set aside"}}
        assert CANARY not in json.dumps(record)
        cleared = client.put("/api/notices", headers=headers, json={"target": "", "secret_ref": ""})
        assert cleared.status_code == 200
        with app.state.session_factory() as db:
            assert db.get(Setting, secret_store.FORGOTTEN) is None
    restarted = create_app(app.state.settings)
    with TestClient(restarted) as again:
        headers = live_signin(again)
        status = again.get("/api/secrets/status", headers=headers).json()
        assert status["state"] == "ready" and status["attention"] == "" and status["count"] == 0
        saved = _source(again, headers, "Office DNS")
        assert saved.status_code == 201 and CANARY not in saved.text
        with restarted.state.session_factory() as db:
            opened = secret_store.open(
                db, restarted.state.settings, owner_kind="integration", owner_id=saved.json()["id"],
                field="api_key", binding=binding_for(saved.json()["provider"], saved.json()["config"]))
            assert opened == CANARY


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_newer_forgotten_row_is_not_marked_set_aside(tmp_path, request, engine_kind):
    """The file note is written on the row this forget recorded, even when a newer forgotten row exists."""
    app, _data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        with app.state.session_factory() as db:
            decoy = Audit(actor_id="decoy", action="secrets.forgotten",
                          details={"integration": 9, "model": 9, "notices": 9},
                          created_at=datetime.now(UTC) + timedelta(days=1))
            db.add(decoy)
            db.commit()
            decoy_id = decoy.id
            newest = db.scalar(select(Audit.id).where(Audit.action == "secrets.forgotten")
                               .order_by(Audit.created_at.desc()))
            assert newest == decoy_id
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert CANARY not in forgotten.text
        with app.state.session_factory() as db:
            rows = list(db.scalars(select(Audit).where(Audit.action == "secrets.forgotten")))
            by_id = {row.id: row.details for row in rows}
            assert len(by_id) == 2 and decoy_id in by_id
            real_id = next(row_id for row_id in by_id if row_id != decoy_id)
            assert by_id[decoy_id] == {"integration": 9, "model": 9, "notices": 9}
            assert by_id[real_id] == {"integration": 1, "model": 0, "notices": 0, "file": "set aside"}
            assert CANARY not in json.dumps(by_id)


def test_a_notice_signed_on_the_server_is_not_marked_for_typing_again(tmp_path):
    """A notice secret that stays on the server is not a saved key the next start has to ask for."""
    settings, _data, factory, _decision = _ready(tmp_path)
    with factory() as db:
        db.add(Setting(key="notices", value={"target": "", "secret_ref": "NYCTR_NOTICE_SECRET_TEST"},
                       updated_by=ACTOR))
        secret_store.put(db, settings, owner_kind="notices", owner_id="signing", field="signing_secret",
                         binding=BINDING, value=CANARY, actor=ACTOR)
        db.commit()
        secret_store.forget(db, settings, ACTOR)
        try:
            db.commit()
            assert db.get(Setting, secret_store.FORGOTTEN) is None
            assert db.scalar(select(Secret)) is None
            record = db.scalar(select(Audit).where(Audit.action == "secrets.forgotten"))
            assert record.details == {"integration": 0, "model": 0, "notices": 1}
            assert CANARY not in json.dumps(record.details)
        finally:
            secret_store.end_rotation()


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_forget_leaves_an_operator_file_where_it_is(tmp_path, request, engine_kind):
    """Forget removes saved rows and does not rename, delete, or replace a key the operator provided."""
    target = tmp_path / "held.key"
    _write(target, [Fernet.generate_key(), Fernet.generate_key()])
    before, inode = target.read_bytes(), target.stat().st_ino
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, engine_kind, secret_key_file=str(target))
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert "note" not in forgotten.json() and CANARY not in forgotten.text
        assert target.read_bytes() == before and target.stat().st_ino == inode and target.is_file()
        assert list(target.parent.glob("*.forgotten-*")) == []
        record = _audit(app, "secrets.forgotten")
        assert record["details"] == {"integration": 1, "model": 0, "notices": 0}
        assert "file" not in record["details"]


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_forget_whose_file_step_fails_says_the_file_is_still_there(
        tmp_path, request, engine_kind, monkeypatch):
    """The rows are gone. The answer does not say nothing was saved, and the file is still the key."""
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        key = data / "keys" / "secrets.key"
        held = key.read_bytes()

        def boom(*_args, **_kwargs):
            raise secret_key.KeyBusy()

        monkeypatch.setattr(secret_key, "retire_key_file", boom)
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert forgotten.json()["note"] == secret_store.FORGET_NOTE
        assert "Nothing new was saved" not in forgotten.text and CANARY not in forgotten.text
        assert key.read_bytes() == held
        assert _rows(app)[0] == []
        record = _audit(app, "secrets.forgotten")
        assert "file" not in record["details"]


def test_a_source_save_holds_the_key_before_its_first_write(tmp_path, monkeypatch):
    """On SQLite the new source waits for Forget before it inserts, so it does not keep the write lock."""
    app, _data = _app(tmp_path, None, "sqlite")
    monkeypatch.setattr(secret_key, "LOCK_WAIT", 20.0)
    held, release = threading.Event(), threading.Event()
    waiting = threading.Event()
    seen = {"forget": False}

    def stop(step):
        if step == "forget-held":
            seen["forget"] = True
            held.set()
            assert release.wait(30)
        elif step == "waiting" and seen["forget"]:
            waiting.set()

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    errors = []

    def do_forget():
        try:
            with app.state.session_factory() as db:
                secret_store.forget(db, app.state.settings, ACTOR)
                db.commit()
                secret_store.retire_generated(app.state.settings)
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
            secret_store.end_rotation()

    forgetter = threading.Thread(target=do_forget)
    saver = None
    with TestClient(app) as client:
        headers = live_signin(client)
        forgetter.start()
        try:
            assert held.wait(30)

            def do_save():
                try:
                    outcome = _source(client, headers, "During")
                    errors.append(outcome.status_code)
                except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
                    errors.append(exc)

            saver = threading.Thread(target=do_save)
            saver.start()
            assert waiting.wait(30)
            found = []

            def count():
                with app.state.session_factory() as db:
                    found.append(db.scalar(select(func.count()).select_from(Integration)))

            counter = threading.Thread(target=count)
            counter.start()
            counter.join(8)
            assert not counter.is_alive()
            assert found == [0]
        finally:
            release.set()
            if saver is not None:
                saver.join(30)
            forgetter.join(30)
    assert 409 in errors
    assert not any(isinstance(item, Exception) for item in errors)


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_forget_makes_the_keys_folder_again_when_the_key_volume_was_lost(tmp_path, request, engine_kind):
    """A lost keys folder is the recovery Forget exists for. It is made again with startup's mode."""
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        shutil.rmtree(data / "keys")
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert CANARY not in forgotten.text
        assert forgotten.json()["count"] == 0
        keys = data / "keys"
        assert keys.is_dir() and not keys.is_symlink() and keys.stat().st_mode & 0o777 == 0o700
        assert [item.name for item in keys.iterdir()] == ["secrets.key"]
        assert _rows(app)[0] == []
        assert _audit(app, "secrets.forgotten")["details"] == {
            "integration": 1, "model": 0, "notices": 0, "file": "none to set aside"}


@pytest.mark.parametrize("engine_kind", ENGINES)
@pytest.mark.parametrize("stand_in", ["dangling-link", "link-to-folder", "file"])
def test_forget_still_refuses_a_keys_path_that_is_not_a_folder(tmp_path, request, engine_kind, stand_in):
    """A link or a file where the folder belongs is refused. Nothing is made, followed or removed.

    The link to a real folder is the one that catches a missing O_NOFOLLOW: the refusal would
    otherwise pass through the link and clear the saved keys.
    """
    app, data = _app(tmp_path, request, engine_kind)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        shutil.rmtree(data / "keys")
        keys = data / "keys"
        if stand_in == "file":
            keys.write_bytes(b"not a folder")
        else:
            keys.symlink_to(elsewhere if stand_in == "link-to-folder" else tmp_path / "gone")
        refused = client.post(FORGET, headers=headers, json=WORD)
        # A file where the folder belongs reads as a damaged key file. A link is the locked sentence.
        assert refused.status_code == 409 and CANARY not in refused.text
        assert refused.json()["detail"] == (secret_key.DAMAGED if stand_in == "file" else secret_store.LOCKED)
        assert keys.is_symlink() == (stand_in != "file") and keys.is_file() == (stand_in == "file")
        if stand_in == "file":
            assert keys.read_bytes() == b"not a folder"
        assert not (tmp_path / "gone").exists() and list(elsewhere.iterdir()) == []
        assert len(_rows(app)[0]) == 1
        assert _audit(app, "secrets.forgotten") is None


@pytest.mark.parametrize("engine_kind", ENGINES)
@pytest.mark.parametrize("when", ["before", "after"])
def test_a_link_planted_around_the_folder_being_made_is_refused(tmp_path, request, engine_kind, when, monkeypatch):
    """A link that appears just before the folder is made, or just after, is not followed.

    Before: mkdir finds a link and the refusal follows. A path that follows links would make
    the folder in the target. After: the folder is replaced with a link before it is reopened,
    and only O_NOFOLLOW on that reopen refuses it.
    """
    app, data = _app(tmp_path, request, engine_kind)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    real = secret_key._mkdir_private

    def plant(parent_fd, name):
        if when == "before":
            (data / name).symlink_to(elsewhere)
        real(parent_fd, name)
        if when == "after":
            (data / name).rmdir()
            (data / name).symlink_to(elsewhere)

    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        shutil.rmtree(data / "keys")
        monkeypatch.setattr(secret_key, "_mkdir_private", plant)
        refused = client.post(FORGET, headers=headers, json=WORD)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.LOCKED
        assert (data / "keys").is_symlink() and list(elsewhere.iterdir()) == []
        assert len(_rows(app)[0]) == 1
        assert _audit(app, "secrets.forgotten") is None
        monkeypatch.setattr(secret_key, "_mkdir_private", real)
        (data / "keys").unlink()
        # The hold was given back, so Forget can run once the link is gone.
        assert client.post(FORGET, headers=headers, json=WORD).status_code == 200


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_forget_does_not_make_a_folder_for_an_operator_named_key_file(tmp_path, request, engine_kind):
    """An operator-named file keeps today's refusal when its folder is missing."""
    folder = tmp_path / "operator" / "keys"
    folder.mkdir(parents=True)
    target = folder / "held.key"
    _write(target, [Fernet.generate_key()])
    app, _data = _app(tmp_path, request, engine_kind, secret_key_file=str(target))
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Office DNS").status_code == 201
        shutil.rmtree(folder)
        refused = client.post(FORGET, headers=headers, json=WORD)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.LOCKED
        assert not folder.exists()
        assert len(_rows(app)[0]) == 1
        assert _audit(app, "secrets.forgotten") is None
