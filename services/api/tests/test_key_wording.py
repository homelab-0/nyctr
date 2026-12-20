"""One sentence per state: the cards, the Forget answer and a refused typed key say the same thing."""

import os

from conftest import live_signin
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from test_key_after_forget import NOTICE
from test_key_rotation import CANARY, FORGET, WORD, _app, _model, _source, _write

from nyctr import secret_key, secret_store

TYPED = {"provider": "nextdns", "name": "After", "config": {"profile_id": "abc125"},
         "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}


def test_forget_with_no_lasting_folder_says_what_the_status_says(tmp_path, request):
    """Nothing can be saved here, so there is no key file to restore. Forget must not say there is."""
    app, data = _app(tmp_path, request, "sqlite", data_dir_mounted=False)
    os.chmod(data, 0o500)
    try:
        with TestClient(app) as client:
            headers = live_signin(client)
            status = client.get("/api/secrets/status", headers=headers).json()
            assert status["message"] == secret_key.NOWHERE
            forgotten = client.post(FORGET, headers=headers, json=WORD)
            assert forgotten.status_code == 409
            assert forgotten.json()["detail"] == secret_key.NOWHERE
            assert "restore the key file" not in forgotten.text.lower()
            refused = client.post("/api/integrations", headers=headers, json=TYPED)
            assert refused.status_code == 409 and refused.json()["detail"] == secret_key.NOWHERE
    finally:
        os.chmod(data, 0o700)


def test_every_card_asks_for_a_new_file_after_a_lost_operator_file_is_forgotten(tmp_path, request):
    """Typing is refused until a new file is given, so no card says to type the key again."""
    target = tmp_path / "held.key"
    _write(target, [Fernet.generate_key()])
    root = tmp_path / "operator"
    root.mkdir()
    app, _data = _app(root, request, "sqlite", secret_key_file=str(target))
    with TestClient(app) as client:
        headers = live_signin(client)
        source = _source(client, headers, "Before").json()
        assert _model(client, headers).status_code == 200
        assert client.put("/api/notices", headers=headers, json=NOTICE).status_code == 200
        target.unlink()
        assert client.post(FORGET, headers=headers, json=WORD).json()["message"] == secret_key.SERVER_NEW
        listed = {row["id"]: row for row in client.get("/api/integrations", headers=headers).json()}
        assert listed[source["id"]]["credential"]["problem"] == secret_key.SERVER_NEW
        assert client.get("/api/model", headers=headers).json()["credential"]["problem"] == secret_key.SERVER_NEW
        assert client.get("/api/model", headers=headers).json()["problem"] == secret_key.SERVER_NEW
        notices = client.get("/api/notices", headers=headers).json()
        assert notices["problem"] == secret_key.SERVER_NEW
        for text in (str(listed), str(notices)):
            assert "Type it again" not in text
        # Once a new file is given, typing works and the cards ask for the key again.
        _write(target, [Fernet.generate_key()])
        listed = {row["id"]: row for row in client.get("/api/integrations", headers=headers).json()}
        assert listed[source["id"]]["credential"]["problem"] == secret_store.UNUSABLE


def _actions(app, action):
    from sqlalchemy import select

    from nyctr.models import Audit
    with app.state.session_factory() as db:
        rows = db.scalars(select(Audit).where(Audit.action == action).order_by(Audit.created_at)).all()
        return [row.details["key_action"] for row in rows]


def test_a_first_save_is_recorded_as_saved_and_a_later_one_as_replaced(tmp_path, request):
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        source = _source(client, headers, "Office").json()
        assert _model(client, headers).status_code == 200
        assert client.put("/api/notices", headers=headers, json=NOTICE).status_code == 200
        assert _actions(app, "integration.created") == ["saved"]
        assert _actions(app, "model.changed") == ["saved"]
        assert _actions(app, "notices.changed") == ["saved"]
        edit = {"name": "Office", "config": {"profile_id": "abc123"}, "secret_ref": "", "credential": "stored",
                "key_action": "replace", "api_key": CANARY + "2",
                "expected_secret_revision": source["credential"]["revision"]}
        assert client.put(f"/api/integrations/{source['id']}", headers=headers, json=edit).status_code == 200
        model = {"endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": "", "trace": "off",
                 "timeout_seconds": 30, "credential": "stored", "key_action": "replace", "api_key": CANARY + "2",
                 "expected_secret_revision": client.get("/api/model", headers=headers).json()["credential"]["revision"]}
        assert client.put("/api/model", headers=headers, json=model).status_code == 200
        revision = client.get("/api/notices", headers=headers).json()["credential"]["revision"]
        again = {**NOTICE, "expected_secret_revision": revision}
        assert client.put("/api/notices", headers=headers, json=again).status_code == 200
        assert _actions(app, "integration.updated") == ["replaced"]
        assert _actions(app, "model.changed") == ["saved", "replaced"]
        assert _actions(app, "notices.changed") == ["saved", "replaced"]
