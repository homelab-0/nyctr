"""A typed model key: who may save it, where it may go, and what is never returned."""

import asyncio
import json
import logging
import threading
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from conftest import LIVE_ADMIN, LIVE_MEMBER, live_app, live_signin, seed_live_member, signin
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select
from test_collection_store import POSTGRES, postgres_database

from nyctr import model, model_credential
from nyctr.config import Settings
from nyctr.main import create_app
from nyctr.model_credential import BOUND, COPIED, EMPTY_KEY, NEED_REMOVE, RELOAD, SPACED_KEY
from nyctr.models import Audit, Secret, Setting
from nyctr.secret_store import CONFLICT, LOCKED, UNUSABLE

CANARY = "CANARY-model-key-9f3e2b"
ROTATED = "CANARY-model-key-rotated-1"
ASKED = "CANARY-model-key-ask-2"
SERVER = "fabricated-server-key-77ab"
REFERENCE = "fabricated-reference-key-55cd"
LONG = "CANARY-long-" + ("k" * (4096 - len("CANARY-long-")))
ASK = {"question": "What is open?"}
ENGINES = ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)]
pytestmark = pytest.mark.parametrize("engine_kind", ENGINES)


def answer(text="ready"):
    """A well-formed reply from a chat endpoint."""
    return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


class StandIn:
    """A stand-in endpoint. `gate` holds the next call until the test releases it."""

    def __init__(self):
        self.requests, self.gate = [], None

    async def __call__(self, request):
        self.requests.append(request)
        gate, self.gate = self.gate, None
        if gate is not None:
            started, release = gate
            started.set()
            assert release.wait(30)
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


def replace_directly(app, key):
    """Save a new key on its own session, the way a request that is not this one would."""
    with app.state.session_factory() as db:
        settings = app.state.settings
        revision = model.describe(db, settings)["credential"]["revision"]
        model.save(db, settings, typed(key, revision=revision), "race-saver")
        db.commit()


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


def test_an_empty_key_and_a_key_with_a_space_are_refused_in_their_own_words(tmp_path, request, engine_kind, endpoint):
    """Both are refused over HTTP with their own sentence, nothing is echoed and nothing is saved."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        empty = client.put("/api/model", headers=headers, json=typed("", revision=None))
        assert empty.status_code == 422 and empty.json()["detail"] == EMPTY_KEY
        spaced = client.put("/api/model", headers=headers, json=typed("two words", revision=None))
        assert spaced.status_code == 422 and spaced.json()["detail"] == SPACED_KEY
        assert "two words" not in spaced.text and saved_secret(app) is None and saved_setting(app) is None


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
    """The choice is stored, reference, none or the server's own key. A path change cannot keep the old key."""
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
        assert shown["credential"]["problem"] is None and CANARY not in stored.text
        assert set(shown["credential"]) == {"source", "saved", "saved_at", "saved_by", "revision", "problem"}
        assert "credential" in saved_setting(app) and CANARY not in json.dumps(saved_setting(app))
        client.post("/api/model/test", headers=headers)
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {CANARY}"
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
        client.post("/api/model/test", headers=headers)
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {ROTATED}"
        assert str(endpoint.requests[-1].url) == "https://llm.example/v1/moved/chat/completions"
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


def test_the_key_reaches_only_an_allowed_host_and_only_in_the_provider_header(
        tmp_path, request, engine_kind, endpoint):
    """The host list is checked again before the key is opened. Another host gets nothing."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        # This host is allowed only by the operator's list, so taking it off the list stops the call.
        # The server's own address stays allowed either way, and is not the one under test.
        assert client.put("/api/model", headers=headers, json=typed(
            CANARY, endpoint="https://proxy.internal.example/v1")).status_code == 200
        assert client.post("/api/model/test", headers=headers).json()["outcome"] == "reachable"
        sent = endpoint.requests[-1]
        assert sent.url.host == "proxy.internal.example"
        assert sent.headers["authorization"] == f"Bearer {CANARY}"
        assert CANARY not in sent.content.decode()
        assert [name for name, value in sent.headers.items() if CANARY in value] == ["authorization"]
        app.state.settings.model_hosts = "llm.example"
        refused = client.post("/api/model/test", headers=headers)
        assert refused.status_code == 409 and CANARY not in refused.text
        assert len(endpoint.requests) == 1
        app.state.settings.model_hosts = "llm.example, proxy.internal.example"
        moved = client.put("/api/model", headers=headers, json=typed(
            ROTATED, revision=client.get("/api/model").json()["credential"]["revision"],
            endpoint="https://llm.example/v1"))
        assert moved.status_code == 200
        client.post("/api/model/test", headers=headers)
        assert endpoint.requests[-1].url.host == "llm.example"
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {ROTATED}"
        assert all(CANARY not in item.headers.get("authorization", "") or item is sent
                   for item in endpoint.requests)


def test_a_save_before_the_key_is_read_is_the_key_that_is_sent(
        tmp_path, request, engine_kind, endpoint, monkeypatch):
    """A call that has not opened the key yet sends the key saved while it waited."""
    app = installation(tmp_path, request, engine_kind)
    real = model._fresh

    def waiting(db, settings, given):
        try:
            started.set()
            assert release.wait(30)
            return real(db, settings, given)
        finally:
            release.set()

    monkeypatch.setattr(model, "_fresh", waiting)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=typed(CANARY)).status_code == 200
        for path, payload, key in (("/api/model/test", None, ROTATED), ("/api/assistant/ask", ASK, ASKED)):
            started, release, errors = threading.Event(), threading.Event(), []

            def saver(key=key, started=started, release=release, errors=errors):
                try:
                    assert started.wait(30)
                    replace_directly(app, key)
                except Exception as error:  # shown after the request returns, so the call cannot hang
                    errors.append(error)
                finally:
                    release.set()

            worker = threading.Thread(target=saver)
            worker.start()
            result = client.post(path, headers=headers, json=payload)
            worker.join(60)
            assert not worker.is_alive() and errors == []
            assert result.status_code == 200, result.text
            assert endpoint.requests[-1].headers["authorization"] == f"Bearer {key}"


def test_a_call_already_sent_keeps_the_key_it_read_and_the_next_call_reads_again(
        tmp_path, request, engine_kind, endpoint):
    """Saving while the request is in flight does not change that request. The next call reads the new key."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=typed(CANARY)).status_code == 200
        for path, payload, old, new in (("/api/model/test", None, CANARY, ROTATED),
                                        ("/api/assistant/ask", ASK, ROTATED, ASKED)):
            started, release, errors = threading.Event(), threading.Event(), []
            endpoint.gate = (started, release)

            def saver(new=new, started=started, release=release, errors=errors):
                try:
                    assert started.wait(30)
                    replace_directly(app, new)
                except Exception as error:
                    errors.append(error)
                finally:
                    release.set()

            worker = threading.Thread(target=saver)
            worker.start()
            result = client.post(path, headers=headers, json=payload)
            worker.join(60)
            assert not worker.is_alive() and errors == [] and result.status_code == 200
            assert endpoint.requests[-1].headers["authorization"] == f"Bearer {old}"
        assert client.post("/api/model/test", headers=headers).status_code == 200
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {ASKED}"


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


def test_the_canary_is_absent_from_responses_audit_activity_logs_and_the_evidence_pack(
        tmp_path, request, engine_kind, endpoint, caplog):
    """The key is on the allowed request only. Refusals, records and the evidence pack do not carry it.

    A secret name that is only spaces is refused before any key is stored.
    """
    caplog.set_level(logging.DEBUG)
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=legacy()).status_code == 200
        blank = typed(action="keep", credential="reference", secret_ref="   ")
        assert client.put("/api/model", headers=headers, json=blank).status_code == 422
        assert "credential" not in saved_setting(app)
        long_key = LONG
        assert len(long_key) == 4096
        too_long = "CANARY-long-" + ("k" * (4097 - len("CANARY-long-")))
        saved = client.put("/api/model", headers=headers, json=typed(long_key))
        assert saved.status_code == 200 and "CANARY-long-" not in saved.text
        assert client.post("/api/model/test", headers=headers).json()["outcome"] == "reachable"
        sent = endpoint.requests[-1]
        assert sent.headers["authorization"] == f"Bearer {long_key}"
        assert "CANARY-long-" not in sent.content.decode() and sent.url.host == "llm.example"
        replaced = client.put("/api/model", headers=headers,
                              json=typed(CANARY, revision=saved.json()["credential"]["revision"]))
        assert replaced.status_code == 200 and CANARY not in replaced.text
        asked = client.post("/api/assistant/ask", headers=headers, json=ASK)
        assert asked.status_code == 200 and CANARY not in asked.text
        assert CANARY not in endpoint.requests[-1].content.decode()
        pages = "".join(client.get(path).text for path in (
            "/api/model", "/api/audit", "/api/attention", "/api/assistant", "/api/secrets/status"))
        with app.state.session_factory() as db:
            record = db.scalars(select(Audit).where(Audit.action == "model.changed")).all()
            stored = json.dumps(db.get(Setting, model.KEY).value)
            row = saved_secret(app)
        recorded = json.dumps([item.details for item in record])
        assert record[-1].details["credential"] == "stored" and record[-1].details["key_action"] == "replaced"
        assert record[-1].details["field"] == "api_key"
        assert CANARY not in pages + recorded + stored + caplog.text
        assert CANARY not in row["token"] and CANARY not in row["binding"] and "CANARY-long-" not in row["token"]
        revision = row["revision"]
        bodies = [
            typed(" " + CANARY, revision=revision),
            typed(CANARY + " ", revision=revision),
            typed("*" * 12, revision=revision),
            typed("••••", revision=revision),
            typed("[stored]", revision=revision),
            typed("NYCTR_MODEL_SECRET_MAIN", revision=revision),
            typed(CANARY, revision=revision, model=CANARY),
            typed(CANARY, action="keep", revision=revision),
            {**typed(revision=revision), "api_key": None},
            typed(too_long, revision=revision),
        ]
        for body in bodies:
            refused = client.put("/api/model", headers=headers, json=body)
            assert refused.status_code == 422 and CANARY not in refused.text and "CANARY-long-" not in refused.text
            assert saved_secret(app)["token"] == row["token"]
        raw = json.dumps(typed(CANARY, revision=revision))
        # A repeated key is not a value the parser can choose between.
        duplicate = raw[:-1] + ', "api_key": "' + CANARY + '"}'
        refused = client.put("/api/model", headers={**headers, "content-type": "application/json"}, content=duplicate)
        assert refused.status_code == 422 and refused.json()["detail"] == f"Not saved. {model.SHAPE}"
        assert CANARY not in refused.text
        nested = CANARY
        for _level in range(12):
            nested = {"down": nested}
        deep = typed("short-fabricated-key", revision=revision)
        deep["down"] = nested
        refused = client.put("/api/model", headers=headers, json=deep)
        assert refused.status_code == 422 and CANARY not in refused.text
        stale = client.put("/api/model", headers=headers, json=typed(CANARY, revision="b" * 32))
        assert stale.status_code == 409 and CANARY not in stale.text
        assert saved_secret(app)["revision"] == revision
        assert endpoint.requests[-1].headers["authorization"] == f"Bearer {CANARY}"


@pytest.mark.parametrize("field,value", [
    ("model", "prefix-" + CANARY),
    ("endpoint", "https://llm.example/v1/" + CANARY),
])
def test_a_key_contained_in_the_model_name_or_the_endpoint_is_refused(
        tmp_path, request, engine_kind, endpoint, field, value):
    """The key is refused when a shown field contains it, not only when the field is the key."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        refused = client.put("/api/model", headers=headers, json=typed(CANARY, **{field: value}))
        assert refused.status_code == 422 and refused.json()["detail"] == COPIED
        assert CANARY not in refused.text and saved_secret(app) is None


def test_a_key_contained_in_the_secret_name_is_refused(tmp_path, request, engine_kind, endpoint):
    """The secret name is checked the same way, including when the key is only part of it."""
    plan = model_credential.prepare(typed(CANARY))
    with pytest.raises(HTTPException) as error:
        model_credential.refuse_copied(plan, "https://llm.example/v1", "local/reasoner", "name-" + CANARY)
    assert error.value.status_code == 422 and error.value.detail == COPIED


def test_a_key_equal_to_the_endpoint_as_typed_is_refused(tmp_path, request, engine_kind, endpoint):
    """A trailing slash leaves the typed address different from the one that is stored."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        typed_address = "https://llm.example/v1/"
        refused = client.put("/api/model", headers=headers, json=typed(typed_address, endpoint=typed_address))
        assert refused.status_code == 422 and refused.json()["detail"] == COPIED
        assert typed_address not in refused.text and saved_secret(app) is None


def test_a_non_ascii_revision_is_the_fixed_conflict(tmp_path, request, engine_kind, endpoint):
    """A revision that is not ASCII gets the same 409 as a stale one, and nothing is written."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = client.put("/api/model", headers=headers, json=typed(CANARY))
        revision, before = saved.json()["credential"]["revision"], saved_secret(app)
        bad = "é" * len(revision)
        for body in (typed(ROTATED, revision=bad), typed(action="remove", revision=bad, credential="none")):
            refused = client.put("/api/model", headers=headers, json=body)
            assert refused.status_code == 409 and refused.json()["detail"] == CONFLICT
            assert ROTATED not in refused.text and saved_secret(app) == before


def test_nesting_past_the_limit_or_the_parser_is_refused(
        tmp_path, request, engine_kind, endpoint, monkeypatch):
    """Depth past the walk, and a parser that cannot finish the nest, are both unreadable."""
    past_depth = b'{"endpoint":"https://llm.example/v1","x":' + b"[" * 20 + b"]" * 20 + b"}"
    with pytest.raises(model_credential.Unreadable):
        model_credential.read_object(past_depth)
    past_parser = b'{"x":' + b"[" * 12000 + b"]" * 12000 + b"}"
    with pytest.raises(model_credential.Unreadable):
        model_credential.read_object(past_parser)

    def crashed(*_args, **_kwargs):
        raise RecursionError()

    monkeypatch.setattr(json, "loads", crashed)
    with pytest.raises(model_credential.Unreadable):
        model_credential.read_object(b'{"endpoint":"https://llm.example/v1"}')


def test_keeping_another_choice_does_not_clear_the_saved_key(tmp_path, request, engine_kind, endpoint):
    """Switching away from a saved key has to remove it. Keep leaves the row where it is."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = client.put("/api/model", headers=headers, json=typed(CANARY))
        revision, before = saved.json()["credential"]["revision"], saved_secret(app)
        refused = client.put("/api/model", headers=headers, json=typed(
            action="keep", revision=revision, credential="none"))
        assert refused.status_code == 422 and refused.json()["detail"] == NEED_REMOVE
        assert CANARY not in refused.text and saved_secret(app) == before


def test_a_second_save_waits_until_the_first_has_checked_the_revision(
        tmp_path, request, engine_kind, endpoint):
    """The row is locked before the revision is checked, so the later save sees the new revision."""
    app = installation(tmp_path, request, engine_kind)
    if app.state.engine.dialect.name == "sqlite":
        @event.listens_for(app.state.engine, "connect")
        def _wait(connection, _record):
            connection.execute("PRAGMA busy_timeout=8000")
        app.state.engine.dispose()
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = client.put("/api/model", headers=headers, json=typed(CANARY))
        revision = saved.json()["credential"]["revision"]
    entered, release = threading.Event(), threading.Event()
    real = model_credential.write

    def gated(db, settings, plan, address, actor):
        if plan.api_key == ROTATED:
            entered.set()
            assert release.wait(30)
        return real(db, settings, plan, address, actor)

    def run(body, box):
        db = app.state.session_factory()
        try:
            model.save(db, app.state.settings, body, "writer")
            db.commit()
            box.append(200)
        except HTTPException as error:
            db.rollback()
            box.append(error.status_code)
        finally:
            db.close()

    first, second = [], []
    monkey_write = pytest.MonkeyPatch()
    try:
        opener = threading.Thread(target=run, args=(typed(ROTATED, revision=revision), first))
        follower = threading.Thread(target=run, args=(
            typed(action="remove", revision=revision, credential="none"), second))
        monkey_write.setattr(model_credential, "write", gated)
        opener.start()
        assert entered.wait(30)
        follower.start()
        follower.join(1)
        assert follower.is_alive()
        release.set()
        opener.join(30)
        follower.join(30)
    finally:
        release.set()
        monkey_write.undo()
    assert not opener.is_alive() and not follower.is_alive()
    assert first == [200] and second == [409]
    assert saved_secret(app)["revision"] != revision


def test_an_unknown_credential_still_shows_the_saved_key(tmp_path, request, engine_kind, endpoint):
    """A secret row is reported as a saved key even when the stored choice is not one this version names."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        revision = client.put("/api/model", headers=headers, json=typed(CANARY)).json()["credential"]["revision"]
        with app.state.session_factory() as db:
            row = db.get(Setting, model.KEY)
            row.value = {**row.value, "credential": "weird"}
            db.commit()
        shown = client.get("/api/model").json()["credential"]
        assert shown["source"] == "stored" and shown["saved"] is True and shown["revision"] == revision
        assert CANARY not in json.dumps(shown)


def test_a_replace_that_moves_the_endpoint_is_what_the_next_call_uses(
        tmp_path, request, engine_kind, endpoint, monkeypatch):
    """A key read with its endpoint is sent there, including when the save lands before the read."""
    app = installation(tmp_path, request, engine_kind)
    real = model._fresh

    def waiting(db, settings, given):
        with app.state.session_factory() as other:
            current = model.describe(other, settings)["credential"]["revision"]
            model.save(other, settings, typed(
                ROTATED, revision=current, endpoint="https://proxy.internal.example/v1"), "race")
            other.commit()
        return real(db, settings, given)

    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=typed(CANARY)).status_code == 200
        monkeypatch.setattr(model, "_fresh", waiting)
        assert client.post("/api/model/test", headers=headers).status_code == 200
        sent = [(item.url.host, item.headers.get("authorization")) for item in endpoint.requests]
        assert sent == [("proxy.internal.example", f"Bearer {ROTATED}")]


def test_a_shorter_time_limit_is_the_one_the_call_uses(tmp_path, request, engine_kind, endpoint, monkeypatch):
    """The call keeps the shorter of the saved limit and the one it was given."""
    app = installation(tmp_path, request, engine_kind)
    seen = []
    real_timeout = httpx.Timeout

    def spy(value, *args, **kwargs):
        seen.append(value)
        return real_timeout(value, *args, **kwargs)

    monkeypatch.setattr(httpx, "Timeout", spy)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=typed(CANARY)).status_code == 200
        seen.clear()
        with app.state.session_factory() as db:
            given = replace(model.in_force(db, app.state.settings), timeout_seconds=5)
            asyncio.run(model.call("nyctr.test", None, given, app.state.settings, system="s", user="u", db=db))
    assert seen[:1] == [5]


def test_a_call_without_a_session_does_not_send_another_key(tmp_path, request, engine_kind, endpoint):
    """No session and a blank secret name sends nothing, rather than the server's own key."""
    app = installation(tmp_path, request, engine_kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        assert client.put("/api/model", headers=headers, json=typed(CANARY)).status_code == 200
        with app.state.session_factory() as db:
            connection = model.in_force(db, app.state.settings)
    with pytest.raises(model.Refused):
        asyncio.run(model.call("nyctr.test", None, connection, app.state.settings, system="s", user="u"))
    assert endpoint.requests == []
