"""A typed save holds the key until its own commit."""

import os
import threading

import pytest
from conftest import live_app, live_signin
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from test_collection_store import POSTGRES, postgres_database
from test_secret_store import ACTOR, BINDING, _ready

from nyctr import secret_key, secret_store
from nyctr.models import Integration, Secret, Setting

CANARY = "CANARY-rotation-9f3a-typed-key"
ENGINES = ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)]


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


def _source(client, headers, name, **extra):
    body = {"provider": "nextdns", "name": name, "config": {"profile_id": "abc123"},
            "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}
    body.update(extra)
    return client.post("/api/integrations", headers=headers, json=body)


def _model(client, headers):
    body = {"endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": "", "trace": "off",
            "timeout_seconds": 30, "credential": "stored", "key_action": "replace", "api_key": CANARY}
    return client.put("/api/model", headers=headers, json=body)


def _replace(client, headers, saved, value):
    return client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
        "name": saved["name"], "config": saved["config"], "secret_ref": "",
        "credential": "stored", "key_action": "replace", "api_key": value,
        "expected_secret_revision": saved["credential"]["revision"]})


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
    waiting, held = threading.Event(), threading.Event()

    def stop(step):
        if step == "sealed":
            paused.set()
            assert release.wait(30)
        elif step == "save-parked":
            parked.set()
            assert allow.wait(30)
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
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)
        finally:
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
        saver.join(30)
        assert held.wait(30)
        rotator.join(30)
        assert errors == []
    finally:
        release.set()
        allow.set()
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


@pytest.mark.parametrize("which", ["new", "edit", "model"])
def test_a_save_holds_the_key_before_it_locks_a_row(tmp_path, monkeypatch, which):
    """Another connection can still write the row while this save waits for the key."""
    app, data = _app(tmp_path, None, "sqlite")
    path = data / "keys" / "secrets.key"
    errors, found = [], []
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
                            found.append(db.scalar(select(func.count()).select_from(Integration)))
                        elif which == "edit":
                            db.execute(update(Integration).where(Integration.id == target["id"]).values(name="Office"))
                            db.commit()
                        else:
                            db.execute(update(Setting).where(Setting.key == "model_connection").values(
                                updated_by="probe"))
                            db.commit()
                    done.set()
                except Exception as exc:  # noqa: BLE001 - a locked row surfaces here
                    errors.append(type(exc).__name__)

            threading.Thread(target=probe).start()
            assert done.wait(8)
        finally:
            release.set()
            holder.join(30)
            if saver is not None:
                saver.join(30)
    assert found == ([0] if which == "new" else [])
    assert all(item in (200, 201, 409) for item in errors)
