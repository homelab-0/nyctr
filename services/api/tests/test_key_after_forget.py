"""After Forget, a typed key can be saved and used at once. Nyctr makes its own key; an operator's file is not made."""

import shutil
from pathlib import Path

import pytest
from conftest import live_signin
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_key_rotation import CANARY, ENGINES, FORGET, WORD, _app, _audit, _model, _source, _write

from nyctr import model_credential, notice_credential, secret_key, secret_store
from nyctr.main import create_app
from nyctr.models import Setting
from nyctr.source_credential import binding_for

NOTICE = {"target": "", "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}


def _type_every_key(client, app, headers):
    """Type a source key, the model key and a notice key, then open each one. No restart in between."""
    source = _source(client, headers, "Office DNS")
    assert source.status_code == 201, source.text
    assert _model(client, headers).status_code == 200
    notice = client.put("/api/notices", headers=headers, json=NOTICE)
    assert notice.status_code == 200, notice.text
    settings = app.state.settings
    with app.state.session_factory() as db:
        shown = source.json()
        assert secret_store.open(
            db, settings, owner_kind="integration", owner_id=shown["id"], field="api_key",
            binding=binding_for(shown["provider"], shown["config"])) == CANARY
        assert model_credential.open_key(db, settings, "https://llm.example/v1") == CANARY
        assert secret_store.open(
            db, settings, owner_kind="notices", owner_id="signing", field="signing_secret",
            binding=notice_credential.BINDING) == CANARY
        # The check token follows the new key, so the next start finds the file and the rows agree.
        assert secret_store.report(db, settings)["state"] == "ready"
        assert secret_store._facts(db, secret_store.key_path(settings))[1] == "matches"
    assert client.get("/api/model", headers=headers).json()["problem"] is None
    assert client.get("/api/notices", headers=headers).json()["problem"] is None


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_typed_key_is_saved_and_used_right_after_forget(tmp_path, request, engine_kind):
    app, data = _app(tmp_path, request, engine_kind)
    key = data / "keys" / "secrets.key"
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        before = key.read_bytes()
        # Start-up's own reminder is already gone, so only Forget can bring it back.
        app.state.secret_attention = ""
        assert client.get("/api/secrets/status", headers=headers).json()["attention"] == ""
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        body = forgotten.json()
        assert body["state"] == "ready" and body["source"] == "generated" and body["count"] == 0
        assert "note" not in body and CANARY not in forgotten.text
        assert key.is_file() and key.read_bytes() != before
        # The new key opens nothing older, so the backup reminder is shown again.
        assert body["attention"] == secret_key.MADE
        assert key.stat().st_mode & 0o777 == 0o600 and key.parent.stat().st_mode & 0o777 == 0o700
        assert len(list(key.parent.glob("secrets.key.forgotten-*"))) == 1
        # Typing works without a restart, for each kind of key.
        _type_every_key(client, app, headers)
        # The audit row stays key-free and keeps its shape.
        assert _audit(app, "secrets.forgotten")["details"] == {
            "integration": 1, "model": 0, "notices": 0, "file": "set aside"}


@pytest.mark.parametrize("engine_kind", ENGINES)
def test_a_typed_key_is_used_right_after_a_lost_volume_forget(tmp_path, request, engine_kind):
    app, data = _app(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        shutil.rmtree(data / "keys")
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert forgotten.json()["state"] == "ready"
        keys = data / "keys"
        assert keys.stat().st_mode & 0o777 == 0o700
        assert (keys / "secrets.key").stat().st_mode & 0o777 == 0o600
        _type_every_key(client, app, headers)
        assert _audit(app, "secrets.forgotten")["details"]["file"] == "none to set aside"


def test_nothing_is_made_where_the_key_would_not_last(tmp_path, request, monkeypatch):
    """A required mount that is missing writes no key, and the answer says what is needed, not to restart."""
    app, data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        app.state.settings.data_dir_mounted = True
        # Whatever the host's layout, this data directory is not on a volume of its own.
        monkeypatch.setattr(secret_key, "_separate_mount", lambda _data_dir: False)
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert forgotten.json()["state"] == "unavailable" and forgotten.json()["message"] == secret_key.NOWHERE
        assert not (data / "keys" / "secrets.key").exists()
        refused = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "After", "config": {"profile_id": "abc125"},
            "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY})
        assert refused.status_code == 409
        assert refused.json()["detail"] == secret_key.NOWHERE
        assert "restore" not in refused.text and "Restart" not in refused.text
        assert CANARY not in refused.text


def test_an_operator_file_that_cannot_be_read_asks_for_a_new_file(tmp_path, request):
    """Nyctr never writes a file the operator named, and does not say to restore what was never there."""
    target = tmp_path / "held.key"
    _write(target, [Fernet.generate_key()])
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, "sqlite", secret_key_file=str(target))
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        target.unlink()
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        body = forgotten.json()
        assert body["state"] == "locked" and body["source"] == "server" and body["count"] == 0
        assert body["message"] == secret_key.SERVER_NEW and "restore" not in body["message"]
        assert not target.exists()
        refused = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "After", "config": {"profile_id": "abc125"},
            "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY})
        assert refused.status_code == 409
        assert refused.json()["detail"] == "Give Nyctr a new key file. It is read the next time a key is used."
        assert "restore" not in refused.text and CANARY not in refused.text
        refused_model = _model(client, headers)
        assert refused_model.status_code in {409, 422} and "restore" not in refused_model.text
        listed = client.get("/api/notices", headers=headers).json()
        assert "restore" not in str(listed)
        with app.state.session_factory() as db:
            assert db.get(Setting, secret_store.CHECK_KEY) is None
    assert Path(target.parent).is_dir() and not list(root.glob("**/*.forgotten-*"))


def test_a_key_that_is_still_locked_with_saved_keys_still_says_to_restore(tmp_path):
    """With keys saved the file really is missing, so the old sentence stands."""
    from test_secret_store import _ready
    settings, _data, factory, _decision = _ready(tmp_path)
    with factory() as db:
        from test_key_forget import _typed_save
        _typed_save(db, settings, "source")
        db.commit()
    (Path(settings.data_dir) / "keys" / "secrets.key").unlink()
    with factory() as db:
        with pytest.raises(secret_store.Locked) as locked:
            secret_store._path_or_locked(db, settings)
        assert str(locked.value) == secret_store.LOCKED
        assert db.scalars(select(Setting)).first() is not None


def test_a_key_that_could_not_be_written_leaves_nothing_that_blocks_the_next_start(tmp_path, request, monkeypatch):
    """A half-written file would read as damaged and stop the restart the card asks for."""
    app, data = _app(tmp_path, request, "sqlite")
    key = data / "keys" / "secrets.key"
    real = secret_key._initialize_at

    def fail(dir_fd, name):
        import os
        os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd))
        raise OSError("disk full")

    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        monkeypatch.setattr(secret_key, "_initialize_at", fail)
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert forgotten.json()["note"] == secret_store.RENEW_NOTE and CANARY not in forgotten.text
        assert not key.exists()
        monkeypatch.setattr(secret_key, "_initialize_at", real)
    with TestClient(create_app(app.state.settings)) as again:
        headers = live_signin(again)
        assert again.get("/api/secrets/status", headers=headers).json()["state"] == "ready"
        assert key.is_file()


def test_a_data_folder_startup_would_refuse_gets_no_new_key(tmp_path, request, monkeypatch):
    """Forget makes a key only where startup would keep one (not a link, not group or world writable)."""
    app, data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        monkeypatch.setattr(secret_key, "_can_keep", lambda _data_dir: False)
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert not (data / "keys" / "secrets.key").exists()
        assert forgotten.json()["state"] != "ready" and forgotten.json()["attention"] == ""


def test_a_keys_folder_that_is_not_private_says_so_instead_of_asking_for_a_restart(tmp_path, request):
    app, data = _app(tmp_path, request, "sqlite")
    key = data / "keys" / "secrets.key"
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        key.parent.chmod(0o755)
        forgotten = client.post(FORGET, headers=headers, json=WORD)
        assert forgotten.status_code == 200, forgotten.text
        assert forgotten.json()["note"] == secret_store.PRIVATE_FOLDER and not key.exists()
        assert CANARY not in forgotten.text


def test_the_status_read_after_forget_gives_the_same_new_file_sentence_as_the_answer(tmp_path, request):
    target = tmp_path / "held.key"
    _write(target, [Fernet.generate_key()])
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, "sqlite", secret_key_file=str(target))
    with TestClient(app) as client:
        headers = live_signin(client)
        assert _source(client, headers, "Before").status_code == 201
        target.unlink()
        answer = client.post(FORGET, headers=headers, json=WORD).json()
        read = client.get("/api/secrets/status", headers=headers).json()
        assert answer["message"] == read["message"] == secret_key.SERVER_NEW


def test_a_lost_operator_file_with_a_check_still_stored_asks_to_restore_or_forget(tmp_path, request):
    """A new file cannot open the old check, so it is not offered as the way out until Forget removes it."""
    target = tmp_path / "held.key"
    _write(target, [Fernet.generate_key()])
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, "sqlite", secret_key_file=str(target))
    typed = {"provider": "nextdns", "name": "After", "config": {"profile_id": "abc125"},
             "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}
    with TestClient(app) as client:
        headers = live_signin(client)
        with app.state.session_factory() as db:
            assert db.get(Setting, secret_store.CHECK_KEY) is not None and not secret_store._owners(db)["integration"]
        target.unlink()
        read = client.get("/api/secrets/status", headers=headers).json()
        assert read["state"] == "locked" and read["message"] == secret_store.RESTORE_OR_FORGET
        _write(target, [Fernet.generate_key()])
        refused = client.post("/api/integrations", headers=headers, json=typed)
        assert refused.status_code == 409 and refused.json()["detail"] == secret_store.RESTORE_OR_FORGET
        assert "new key file" not in refused.text and CANARY not in refused.text
        # Forget removes the old check. Then the new file is the way out, and typing works.
        target.unlink()
        answer = client.post(FORGET, headers=headers, json=WORD).json()
        assert answer["message"] == secret_key.SERVER_NEW
        _write(target, [Fernet.generate_key()])
        assert client.post("/api/integrations", headers=headers, json=typed).status_code == 201
