"""A typed model key: who may save it, where it may go, and what is never returned."""

import json
from pathlib import Path

import httpx
import pytest
from conftest import LIVE_ADMIN, LIVE_MEMBER, live_app, live_signin, seed_live_member, signin
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_collection_store import POSTGRES, postgres_database

from nyctr import model
from nyctr.config import Settings
from nyctr.main import create_app
from nyctr.model_credential import BOUND, RELOAD
from nyctr.models import Audit, Secret, Setting
from nyctr.secret_store import CONFLICT, LOCKED, UNUSABLE

CANARY = "CANARY-model-key-9f3e2b"
ROTATED = "CANARY-model-key-rotated-1"
SERVER = "fabricated-server-key-77ab"
REFERENCE = "fabricated-reference-key-55cd"
ASK = {"question": "What is open?"}
ENGINES = ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)]
pytestmark = pytest.mark.parametrize("engine_kind", ENGINES)


def answer(text="ready"):
    """A well-formed reply from a chat endpoint."""
    return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


class StandIn:
    """A stand-in endpoint. It records what would have been sent and answers without a network call."""

    def __init__(self):
        self.requests = []

    async def __call__(self, request):
        self.requests.append(request)
        return answer()


@pytest.fixture(autouse=True)
def endpoint(monkeypatch):
    """Every test in this file talks to the stand-in, never to the network."""
    stand_in = StandIn()
    monkeypatch.setattr(model, "transport", httpx.MockTransport(stand_in))
    monkeypatch.setenv("NYCTR_MODEL_SECRET_MAIN", REFERENCE)
    return stand_in


def installation(tmp_path, request, engine_kind, **overrides):
    """A live installation on SQLite, or on a PostgreSQL database of this test's own."""
    values = {"model_hosts": "llm.example, proxy.internal.example", "worker_enabled": False,
              "ai_base_url": "https://llm.example/v1", "ai_model": "server-model", "ai_api_key": SERVER}
    values.update(overrides)
    if engine_kind == "postgresql":
        found = postgres_database(request)
        if not found:
            pytest.skip(f"No PostgreSQL server is named in {POSTGRES}")
        values.update(found, data_dir=str(tmp_path))
    return live_app(tmp_path, **values)


def saved_secret(app):
    """The model key row, without opening it. None when there is no row."""
    with app.state.session_factory() as db:
        row = db.scalar(select(Secret).where(
            Secret.owner_kind == "model", Secret.owner_id == "connection", Secret.field == "api_key"))
        if row is None:
            return None
        return {"token": row.token, "revision": row.revision, "binding": row.binding}


def saved_setting(app):
    """The stored connection, or None when nothing has been saved."""
    with app.state.session_factory() as db:
        row = db.get(Setting, model.KEY)
        return None if row is None else dict(row.value)


def change_count(app):
    """How many model changes have been audited."""
    with app.state.session_factory() as db:
        return db.scalar(select(func.count()).select_from(Audit).where(Audit.action == "model.changed"))


def typed(key=None, action="replace", revision=None, **overrides):
    """One save body. The key is present only when the caller is replacing it."""
    body = {"endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": "",
            "trace": "off", "timeout_seconds": 30, "credential": "stored", "key_action": action,
            "expected_secret_revision": revision}
    if key is not None:
        body["api_key"] = key
    body.update(overrides)
    return body


def legacy(secret_ref="NYCTR_MODEL_SECRET_MAIN", **overrides):
    """A save from the current Model card, which does not send a credential choice."""
    body = {"endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": secret_ref,
            "trace": "off", "timeout_seconds": 30}
    body.update(overrides)
    return body


def test_a_member_a_portal_session_a_missing_token_a_demo_and_a_wrong_origin_cannot_write_the_key(
        tmp_path, request, engine_kind, endpoint):
    """Every write is refused for those callers, and an administrator's replace of the same body is kept."""
    app = installation(tmp_path, request, engine_kind, public_url="http://console.test",
                       portal_url="http://portal.test")
    with TestClient(app, base_url="http://console.test") as desk, \
            TestClient(app, base_url="http://portal.test") as portal:
        admin = live_signin(desk, LIVE_ADMIN)
        saved = desk.put("/api/model", headers=admin, json=typed(CANARY))
        assert saved.status_code == 200 and saved.json()["credential"]["source"] == "stored"
        assert CANARY not in saved.text
        before, audited = saved_secret(app), change_count(app)
        revision = before["revision"]
        seed_live_member(app)
        # A member signs in on the network address. An administrator's session is a member's there too.
        portal_admin = live_signin(portal, LIVE_ADMIN)
        portal_member = live_signin(portal, LIVE_MEMBER)
        writes = (typed(ROTATED, revision=revision),
                  typed(action="remove", revision=revision, credential="none"))
        callers = (
            (portal, portal_member, 403),
            (portal, portal_admin, 403),
            (desk, {}, 403),
            (desk, {**admin, "Origin": "https://evil.example"}, 403),
        )
        for client, headers, status in callers:
            for body in writes:
                refused = client.put("/api/model", headers=headers, json=body)
                assert refused.status_code == status and CANARY not in refused.text and ROTATED not in refused.text
                assert saved_secret(app) == before and change_count(app) == audited
        assert endpoint.requests == []
    demo = create_app(Settings(mode="demo", database_url="sqlite:///:memory:", public_url="http://testserver",
                               cookie_secure=False))
    with TestClient(demo) as client:
        refused = client.put("/api/model", headers=signin(client), json=typed(CANARY))
        assert refused.status_code == 409 and CANARY not in refused.text
    assert saved_secret(app) == before and endpoint.requests == []


def test_a_stale_or_missing_revision_writes_nothing(tmp_path, request, engine_kind, endpoint):
    """Replace and remove name the revision just read. A mismatch keeps the key and the setting."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        invented = "a" * 32
        first = client.put("/api/model", headers=headers, json=typed(CANARY, revision=invented))
        assert first.status_code == 409 and first.json()["detail"] == CONFLICT
        assert CANARY not in first.text and saved_secret(app) is None and saved_setting(app) is None
        assert change_count(app) == 0
        saved = client.put("/api/model", headers=headers, json=typed(CANARY))
        assert saved.status_code == 200
        revision, before = saved.json()["credential"]["revision"], saved_secret(app)
        assert before["revision"] == revision and CANARY not in saved.text
        for stale in (None, invented, revision[:-1] + ("b" if revision[-1] != "b" else "c")):
            refused = client.put("/api/model", headers=headers, json=typed(ROTATED, revision=stale, model="other"))
            assert refused.status_code == 409 and refused.json()["detail"] == CONFLICT, stale
            assert ROTATED not in refused.text and CANARY not in refused.text
            assert saved_secret(app) == before and saved_setting(app)["model"] == "local/reasoner"
        removed = client.put("/api/model", headers=headers,
                             json=typed(action="remove", revision=invented, credential="reference",
                                        secret_ref="NYCTR_MODEL_SECRET_MAIN"))
        assert removed.status_code == 409 and saved_secret(app) == before
        assert change_count(app) == 1 and endpoint.requests == []


def test_a_typed_key_is_replaced_kept_and_removed_and_an_old_body_cannot_wipe_it(
        tmp_path, request, engine_kind, endpoint):
    """The choice is stored, reference, none or the server's own key. A saved key is not sent."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        named = client.put("/api/model", headers=headers, json=legacy())
        assert named.status_code == 200 and named.json()["key"] == "reference"
        assert client.post("/api/model/test", headers=headers).json()["outcome"] == "reachable"
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {REFERENCE}"
        blank = client.put("/api/model", headers=headers, json=legacy(""))
        assert blank.status_code == 200 and blank.json()["key"] == "server"
        client.post("/api/model/test", headers=headers)
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {SERVER}"
        elsewhere = client.put("/api/model", headers=headers, json=typed(
            action="keep", credential="server", endpoint="https://proxy.internal.example/v1"))
        assert elsewhere.status_code == 422 and SERVER not in elsewhere.text
        assert saved_setting(app)["secret_ref"] == "" and "credential" not in saved_setting(app)
        stored = client.put("/api/model", headers=headers, json=typed(CANARY))
        assert stored.status_code == 200
        shown = stored.json()
        revision = shown["credential"]["revision"]
        assert shown["key"] == "stored" and shown["credential"]["saved"] is True and shown["credential"]["saved_by"]
        assert shown["problem"] == model.NOT_SENT and shown["credential"]["problem"] is None and CANARY not in stored.text
        assert set(shown["credential"]) == {"source", "saved", "saved_at", "saved_by", "revision", "problem"}
        assert "credential" in saved_setting(app) and CANARY not in json.dumps(saved_setting(app))
        with app.state.session_factory() as db:
            record = db.scalars(select(Audit).where(Audit.action == "model.changed")).all()[-1]
        assert record.details["credential"] == "stored" and record.details["key_action"] == "replaced"
        assert record.details["field"] == "api_key" and CANARY not in json.dumps(record.details)
        kept = client.put("/api/model", headers=headers, json=typed(action="keep", revision=revision, model="renamed",
                                                                    endpoint="https://llm.example/v1/"))
        assert kept.status_code == 200 and kept.json()["model"] == "renamed"
        assert kept.json()["credential"]["revision"] == revision
        moved = client.put("/api/model", headers=headers, json=typed(
            action="keep", revision=revision, endpoint="https://llm.example/v1/other"))
        assert moved.status_code == 422 and moved.json()["detail"] == BOUND
        assert saved_secret(app)["revision"] == revision and saved_setting(app)["endpoint"] == "https://llm.example/v1"
        with app.state.session_factory() as db:
            row = db.get(Setting, model.KEY)
            row.value = {**row.value, "endpoint": ""}
            db.commit()
            assert client.get("/api/model").json()["credential"]["revision"] == revision
            row.value = {**row.value, "endpoint": "https://llm.example/v1/moved"}
            db.commit()
        broken = client.get("/api/model").json()
        assert broken["problem"] == UNUSABLE and broken["credential"]["revision"] == revision
        assert CANARY not in json.dumps(broken)
        sent = len(endpoint.requests)
        for path, payload in (("/api/model/test", None), ("/api/assistant/ask", ASK)):
            refused = client.post(path, headers=headers, json=payload)
            assert refused.status_code == 409 and UNUSABLE in refused.json()["detail"]
            assert CANARY not in refused.text and SERVER not in refused.text and REFERENCE not in refused.text
        assert len(endpoint.requests) == sent
        recovered = client.put("/api/model", headers=headers, json=typed(
            ROTATED, revision=revision, endpoint="https://llm.example/v1/moved"))
        assert recovered.status_code == 200 and recovered.json()["credential"]["revision"] != revision
        sent = len(endpoint.requests)
        held = client.post("/api/model/test", headers=headers)
        assert held.status_code == 409 and model.NOT_SENT in held.json()["detail"]
        assert ROTATED not in held.text and SERVER not in held.text and REFERENCE not in held.text
        assert len(endpoint.requests) == sent
        current = recovered.json()["credential"]["revision"]
        wiped = client.put("/api/model", headers=headers, json=legacy())
        assert wiped.status_code == 422 and wiped.json()["detail"] == RELOAD
        assert saved_secret(app)["revision"] == current and ROTATED not in wiped.text
        referenced = client.put("/api/model", headers=headers, json=typed(
            action="remove", revision=current, credential="reference", secret_ref="NYCTR_MODEL_SECRET_MAIN"))
        assert referenced.status_code == 200 and referenced.json()["key"] == "reference" and saved_secret(app) is None
        client.post("/api/model/test", headers=headers)
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {REFERENCE}"
        silent = client.put("/api/model", headers=headers, json=typed(action="keep", credential="none"))
        assert silent.status_code == 200 and silent.json()["key"] == "none"
        client.post("/api/model/test", headers=headers)
        assert "authorization" not in endpoint.requests[-1].headers
        own = client.put("/api/model", headers=headers, json=typed(action="keep", credential="server"))
        assert own.status_code == 200 and own.json()["key"] == "server"
        client.post("/api/model/test", headers=headers)
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {SERVER}"


def test_a_saved_key_sends_nothing_and_no_other_key_is_used(tmp_path, request, engine_kind, endpoint):
    """With a stored key saved, Test and Ask send nothing and do not use the server key or a named secret."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=typed(CANARY)).status_code == 200
        sent = len(endpoint.requests)
        for path, payload in (("/api/model/test", None), ("/api/assistant/ask", ASK)):
            refused = client.post(path, headers=headers, json=payload)
            assert refused.status_code == 409 and model.NOT_SENT in refused.json()["detail"]
            assert CANARY not in refused.text and SERVER not in refused.text and REFERENCE not in refused.text
        assert len(endpoint.requests) == sent


def test_a_locked_store_turns_the_typed_key_off_and_does_not_fall_back(
        tmp_path, request, engine_kind, endpoint):
    """Nothing is sent. Replace stays refused while the key file is missing, and remove deletes the row."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = client.put("/api/model", headers=headers, json=typed(CANARY))
        assert saved.status_code == 200
        before = saved_secret(app)
        key_file = Path(app.state.settings.data_dir) / "keys" / "secrets.key"
        original = key_file.read_bytes()
        key_file.unlink()
        shown = client.get("/api/model").json()
        assert shown["problem"] == LOCKED and shown["credential"]["problem"] == LOCKED
        assert shown["credential"]["revision"] == before["revision"] and CANARY not in json.dumps(shown)
        for path, payload in (("/api/model/test", None), ("/api/assistant/ask", ASK)):
            refused = client.post(path, headers=headers, json=payload)
            assert refused.status_code == 409 and LOCKED in refused.json()["detail"]
            assert CANARY not in refused.text and SERVER not in refused.text and REFERENCE not in refused.text
        (line,) = [item for item in client.get("/api/attention").json() if item["kind"] == "model"]
        assert line["detail"] == LOCKED
        revision = before["revision"]
        refused = client.put("/api/model", headers=headers, json=typed(ROTATED, revision=revision))
        assert refused.status_code == 409 and refused.json()["detail"] == LOCKED and saved_secret(app) == before
        removed = client.put("/api/model", headers=headers, json=typed(
            action="remove", revision=revision, credential="reference", secret_ref="NYCTR_MODEL_SECRET_MAIN"))
        assert removed.status_code == 200 and removed.json()["key"] == "reference" and saved_secret(app) is None
        assert ROTATED not in removed.text and endpoint.requests == []
        key_file.write_bytes(original)


def test_a_value_that_is_not_a_key_is_refused(tmp_path, request, engine_kind, endpoint):
    """A space, a mask and a secret name are not saved, and the saved key stays."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=legacy()).status_code == 200
        blank = typed(action="keep", credential="reference", secret_ref="   ")
        assert client.put("/api/model", headers=headers, json=blank).status_code == 422
        assert "credential" not in saved_setting(app)
        saved = client.put("/api/model", headers=headers, json=typed(CANARY))
        revision, token = saved.json()["credential"]["revision"], saved_secret(app)["token"]
        for key in (" " + CANARY, "*" * 8, "NYCTR_MODEL_SECRET_MAIN"):
            refused = client.put("/api/model", headers=headers, json=typed(key, revision=revision))
            assert refused.status_code == 422 and CANARY not in refused.text and saved_secret(app)["token"] == token
        assert endpoint.requests == []
