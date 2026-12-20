"""A typed signing secret is saved with the notice setting and never comes back out."""

import json
import logging
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import live_app, live_signin
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_collection_store import postgres_database
from test_notices import _close, _serve

from nyctr import assistant, notice_credential, notices
from nyctr.models import AccessRequest, Audit, Integration, Notice, Observation, Secret, Setting, User, utcnow
from nyctr.secret_store import CONFLICT, LOCKED, UNUSABLE
from nyctr.source_credential import COPIED, LOOKS_LIKE, STORED_NAME

CANARY = "fabricated-canary-NOTICE-KEY-4b1d"
KEY = "fabricated-notice-key-typed"
OTHER = "fabricated-notice-key-replaced"
ENV_VALUE = "fabricated-server-notice-value"
REFERENCE = "NYCTR_NOTICE_SECRET_TEST"
FIELDS = {"source", "saved", "saved_at", "saved_by", "revision", "problem"}
BOTH = pytest.mark.parametrize("kind", ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)])


def _app(tmp_path, request, kind, origin):
    data = tmp_path / "keys-data"
    data.mkdir(mode=0o700)
    overrides = {"data_dir": str(data), "notice_hosts": origin, "public_url": "http://testserver"}
    if kind == "postgresql":
        found = postgres_database(request)
        if not found:
            pytest.skip("No PostgreSQL server is named in NYCTR_TEST_POSTGRES")
        overrides.update(found)
    else:
        overrides["database_url"] = f"sqlite:///{tmp_path}/live.db"
    return live_app(tmp_path, **overrides), data


def _body(origin, **extra):
    body = {"target": f"{origin}/hook", "credential": "stored", "key_action": "replace", "secret_ref": "",
            "api_key": KEY}
    body.update(extra)
    return body


def _rows(app):
    with app.state.session_factory() as db:
        return list(db.scalars(select(Secret)))


@BOTH
def test_a_locked_store_holds_the_notice_and_does_not_send_it_unsigned(tmp_path, request, monkeypatch, kind):
    """A damaged key file holds the notice. It is not sent unsigned and the server secret is not used."""
    server = _serve([])
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, data = _app(tmp_path, request, kind, origin)
        monkeypatch.setenv(REFERENCE, ENV_VALUE)
        with TestClient(app) as client:
            headers = live_signin(client)
            saved = client.put("/api/notices", headers=headers, json=_body(origin))
            assert saved.status_code == 200, saved.text
            revision = saved.json()["credential"]["revision"]
            with app.state.session_factory() as db:
                notice_id = notices._queue_test(db, app.state.settings).id
                row = db.get(Setting, notices.KEY)
                row.value = {**row.value, "secret_ref": REFERENCE}
                db.commit()
            (data / "keys" / "secrets.key").write_bytes(b"not a key file\n")
            assert notices.deliver_due(app.state.session_factory, app.state.settings) == []
            assert server.hits == []
            with app.state.session_factory() as db:
                notice = db.get(Notice, notice_id)
                assert notice.state == "due" and notice.attempts == 0
            listed = client.get("/api/notices", headers=headers)
            assert listed.status_code == 200 and KEY not in listed.text and ENV_VALUE not in listed.text
            assert listed.json()["unsigned"] is False and listed.json()["credential"]["problem"] == LOCKED
            refused = client.put("/api/notices", headers=headers, json=_body(
                origin, api_key=OTHER, expected_secret_revision=revision))
            assert refused.status_code == 409 and refused.json()["detail"] == LOCKED and OTHER not in refused.text
            assert _rows(app)[0].revision == revision
    finally:
        _close(server)


@BOTH
def test_a_typed_secret_signs_the_notice_and_a_new_address_keeps_it(tmp_path, request, kind):
    """The signature verifies with the typed secret. A new address keeps it, and don't-sign sends nothing signed."""
    server = _serve([204, 204, 204])
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, _data = _app(tmp_path, request, kind, origin)
        with TestClient(app) as client:
            headers = live_signin(client)
            saved = client.put("/api/notices", headers=headers, json=_body(origin))
            assert saved.status_code == 200, saved.text
            body = saved.json()
            assert set(body["credential"]) == FIELDS and body["credential"]["source"] == "stored"
            assert body["credential"]["saved"] is True and KEY not in saved.text
            revision = body["credential"]["revision"]
            tested = client.post("/api/notices/test", headers=headers)
            assert tested.status_code == 200, tested.text
            assert notices.verify(KEY, server.hits[0]["body"], server.hits[0]["headers"]["x-nyctr-signature"])
            moved = client.put("/api/notices", headers=headers, json={
                "target": f"{origin}/later", "credential": "stored", "key_action": "keep", "secret_ref": ""})
            assert moved.status_code == 200, moved.text
            assert moved.json()["credential"]["revision"] == revision and KEY not in moved.text
            again = client.post("/api/notices/test", headers=headers)
            assert again.status_code == 200, again.text
            assert notices.verify(KEY, server.hits[1]["body"], server.hits[1]["headers"]["x-nyctr-signature"])
            unsigned = client.put("/api/notices", headers=headers, json={
                "target": f"{origin}/later", "credential": "none", "key_action": "remove", "secret_ref": "",
                "expected_secret_revision": revision})
            assert unsigned.status_code == 200 and unsigned.json()["unsigned"] is True and _rows(app) == []
            plain = client.post("/api/notices/test", headers=headers)
            assert plain.status_code == 200, plain.text
            assert "x-nyctr-signature" not in server.hits[2]["headers"]
    finally:
        _close(server)


@BOTH
def test_a_stale_or_missing_revision_writes_nothing(tmp_path, request, kind):
    """Replace and remove notice a revision that is missing, stale, or not the current one."""
    server = _serve([])
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, _data = _app(tmp_path, request, kind, origin)
        with TestClient(app) as client:
            headers = live_signin(client)
            saved = client.put("/api/notices", headers=headers, json=_body(origin))
            assert saved.status_code == 200, saved.text
            revision = saved.json()["credential"]["revision"]
            before = _rows(app)[0].revision
            for extra in ({"expected_secret_revision": "stale-revision"}, {},
                          {"expected_secret_revision": "é" * len(revision)}):
                refused = client.put("/api/notices", headers=headers, json=_body(origin, api_key=OTHER, **extra))
                assert refused.status_code == 409 and refused.json()["detail"] == CONFLICT, refused.text
                assert OTHER not in refused.text and KEY not in refused.text
            removed = client.put("/api/notices", headers=headers, json={
                "target": f"{origin}/hook", "credential": "none", "key_action": "remove", "secret_ref": ""})
            assert removed.status_code == 409 and removed.json()["detail"] == CONFLICT
            assert _rows(app)[0].revision == before
            with app.state.session_factory() as db:
                assert db.scalar(select(func.count()).select_from(Audit).where(Audit.action == "notices.changed")) == 1
    finally:
        _close(server)


@BOTH
def test_a_key_copied_into_the_address_is_refused(tmp_path, request, kind):
    """A key typed into the address, or into a path the card would keep, is refused and nothing is written."""
    server = _serve([])
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, _data = _app(tmp_path, request, kind, origin)
        with TestClient(app) as client:
            headers = live_signin(client)
            # The name holds the key without equalling it. An equality check would not refuse this.
            named = client.put("/api/notices", headers=headers, json=_body(
                origin, api_key="NOTICE", secret_ref="NYCTR_NOTICE_SECRET_TEST"))
            assert named.status_code == 422 and named.json()["detail"] == COPIED and "NOTICE" not in named.text
            assert _rows(app) == []
            separate = client.put("/api/notices", headers=headers, json=_body(origin, secret_ref=REFERENCE))
            assert separate.status_code == 422 and separate.json()["detail"] == STORED_NAME and KEY not in separate.text
            fresh = client.put("/api/notices", headers=headers, json=_body(origin, target=f"{origin}/hook/{KEY}"))
            assert fresh.status_code == 422 and fresh.json()["detail"] == COPIED and KEY not in fresh.text
            assert _rows(app) == []
            saved = client.put("/api/notices", headers=headers, json=_body(origin, api_key=OTHER))
            assert saved.status_code == 200, saved.text
            revision = saved.json()["credential"]["revision"]
            with app.state.session_factory() as db:
                row = db.get(Setting, notices.KEY)
                row.value = {**row.value, "target": f"{origin}/hook/{KEY}"}
                db.commit()
            copied = client.put("/api/notices", headers=headers, json=_body(
                origin, target=origin, api_key=KEY, expected_secret_revision=revision))
            assert copied.status_code == 422 and copied.json()["detail"] == COPIED and KEY not in copied.text
            assert _rows(app)[0].revision == revision
    finally:
        _close(server)


def test_denied_callers_write_nothing_and_learn_nothing(tmp_path, request, client, admin_headers):
    """A member, the portal, a missing token, the demo and a foreign page cannot change how notices are signed."""
    app, _data = _app(tmp_path, request, "sqlite", "http://127.0.0.1:9")
    payload = _body("http://127.0.0.1:9", api_key=CANARY)
    keep = {"target": "http://127.0.0.1:9/hook", "credential": "stored", "key_action": "keep",
            "secret_ref": "", "api_key": CANARY}
    remove = {"target": "http://127.0.0.1:9/hook", "credential": "none", "key_action": "remove",
              "secret_ref": "", "expected_secret_revision": CANARY}
    writes = (("put", "/api/notices", payload), ("put", "/api/notices", keep),
              ("put", "/api/notices", remove), ("post", "/api/notices/test", {"note": CANARY}))

    def denied(caller, headers, method, url, body):
        got = getattr(caller, method)(url, headers=headers, json=body)
        assert got.status_code == 403 and CANARY not in got.text, (method, got.status_code)

    with TestClient(app) as live:
        headers = live_signin(live)
        for method, url, body in writes:
            denied(live, {}, method, url, body)
            denied(live, {**headers, "Origin": "http://evil.example"}, method, url, body)
        with live.app.state.session_factory() as db:
            db.scalar(select(User)).role = "member"
            db.commit()
        for method, url, body in writes:
            denied(live, headers, method, url, body)
        assert _rows(app) == []
    portal_dir = tmp_path / "portal"
    portal_dir.mkdir()
    (tmp_path / "portal-data").mkdir(mode=0o700)
    portal = live_app(portal_dir, public_url="http://testserver", portal_url="http://portal.test",
                      data_dir=str(tmp_path / "portal-data"))
    with TestClient(portal, base_url="http://portal.test") as signed:
        refused = signed.put("/api/notices", headers={**live_signin(signed), "Origin": "http://portal.test"},
                             json=payload)
        assert refused.status_code == 403 and CANARY not in refused.text
        assert _rows(portal) == []
    demo = client.put("/api/notices", headers=admin_headers, json=payload)
    assert demo.status_code == 409 and demo.json()["detail"] == "Notices cannot be set in the demo workspace."
    assert CANARY not in demo.text


def test_the_canary_stays_out_of_responses_audit_attention_logs_and_the_evidence_pack(
        tmp_path, request, caplog):
    """Nothing that is shown, recorded or given to the assistant contains the typed key."""
    caplog.set_level(logging.DEBUG)
    server = _serve([204])
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, _data = _app(tmp_path, request, "sqlite", origin)
        with TestClient(app) as client:
            headers = live_signin(client)
            saved = client.put("/api/notices", headers=headers, json=_body(origin, api_key=CANARY))
            assert saved.status_code == 200, saved.text
            tested = client.post("/api/notices/test", headers=headers)
            assert tested.status_code == 200, tested.text
            stale = client.put("/api/notices", headers=headers, json=_body(
                origin, api_key=CANARY, expected_secret_revision="not-the-revision"))
            assert stale.status_code == 409 and stale.json()["detail"] == CONFLICT
            shaped = client.put("/api/notices", headers=headers,
                                json=_body(origin, api_key="NYCTR_NOTICE_SECRET_OFFICE"))
            assert shaped.status_code == 422 and shaped.json()["detail"] == LOOKS_LIKE
            padded = client.put("/api/notices", headers=headers, json=_body(origin, api_key=f" {CANARY}"))
            assert padded.status_code == 422 and padded.json()["detail"] == notice_credential.SPACED_KEY
            surfaces = [
                saved.text, tested.text, stale.text, shaped.text, padded.text,
                client.get("/api/notices", headers=headers).text,
                client.get("/api/audit", headers=headers).text,
                client.get("/api/attention", headers=headers).text,
                caplog.text,
            ]
            with app.state.session_factory() as db:
                pack, _refs = assistant.evidence_pack(db, app.state.settings)
                noted = assistant.attention(db, app.state.settings)
                token = db.scalar(select(Secret.token))
                audits = list(db.scalars(select(Audit).where(Audit.action == "notices.changed")))
            surfaces.extend((str(pack), json.dumps([row.details for row in audits]), str(noted)))
            assert token != CANARY and CANARY not in token
            for surface in surfaces:
                assert CANARY not in surface
            assert notices.verify(CANARY, server.hits[0]["body"], server.hits[0]["headers"]["x-nyctr-signature"])
    finally:
        _close(server)


def test_the_current_card_still_saves_a_server_secret_or_sends_unsigned(tmp_path, request, monkeypatch):
    """The Notices card still sends only the address and the secret's name, and that still works."""
    server = _serve([204, 204, 204])
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, _data = _app(tmp_path, request, "sqlite", origin)
        monkeypatch.setenv(REFERENCE, ENV_VALUE)
        with TestClient(app) as client:
            headers = live_signin(client)
            plain = client.put("/api/notices", headers=headers, json={"target": f"{origin}/hook", "secret_ref": ""})
            assert plain.status_code == 200, plain.text
            shown = plain.json()
            assert shown["unsigned"] is True and shown["secret_ref"] == "" and "without a signature" in shown["signing"]
            for key in ("target", "secret_ref", "unsigned", "signing", "problem", "editable", "hosts", "recent"):
                assert key in shown
            assert client.post("/api/notices/test", headers=headers).status_code == 200
            assert "x-nyctr-signature" not in server.hits[0]["headers"]
            named = client.put("/api/notices", headers=headers,
                               json={"target": f"{origin}/hook", "secret_ref": REFERENCE})
            assert named.status_code == 200, named.text
            assert named.json()["unsigned"] is False and named.json()["secret_ref"] == REFERENCE
            assert ENV_VALUE not in named.text and _rows(app) == []
            assert client.post("/api/notices/test", headers=headers).status_code == 200
            assert notices.verify(ENV_VALUE, server.hits[1]["body"], server.hits[1]["headers"]["x-nyctr-signature"])
            kept = client.put("/api/notices", headers=headers, json=_body(origin))
            assert kept.status_code == 200, kept.text
            revision = kept.json()["credential"]["revision"]
            moved = client.put("/api/notices", headers=headers,
                               json={"target": f"{origin}/later", "secret_ref": ""})
            assert moved.status_code == 200, moved.text
            assert moved.json()["credential"]["source"] == "stored"
            assert moved.json()["credential"]["revision"] == revision
            assert moved.json()["unsigned"] is False
            with app.state.session_factory() as db:
                assert db.get(Setting, notices.KEY).value["target"].endswith("/later")
            assert client.post("/api/notices/test", headers=headers).status_code == 200
            assert notices.verify(KEY, server.hits[2]["body"], server.hits[2]["headers"]["x-nyctr-signature"])
            named = client.put("/api/notices", headers=headers,
                               json={"target": f"{origin}/later", "secret_ref": REFERENCE})
            assert named.status_code == 422 and _rows(app)[0].revision == revision
            cleared = client.put("/api/notices", headers=headers, json={"target": "", "secret_ref": ""})
            assert cleared.status_code == 200 and cleared.json()["target"] == ""
            assert cleared.json()["unsigned"] is False and _rows(app)[0].revision == revision
            shaped = client.put("/api/notices", headers=headers, json=_body(origin, key_action=["replace"]))
            assert shaped.status_code == 422 and KEY not in shaped.text and _rows(app)[0].revision == revision
            shaped = client.put("/api/notices", headers=headers, json=_body(origin, key_action={"keep": True}))
            assert shaped.status_code == 422 and _rows(app)[0].revision == revision
    finally:
        _close(server)


def _edit(app, **changes):
    with app.state.session_factory() as db:
        row = db.get(Setting, notices.KEY)
        row.value = {**row.value, **changes}
        db.commit()


def _queue(app):
    with app.state.session_factory() as db:
        notice_id = notices._queue_test(db, app.state.settings).id
        db.commit()
        return notice_id


@contextmanager
def _desk(tmp_path, request, kind, codes):
    server = _serve(codes)
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        app, _data = _app(tmp_path, request, kind, origin)
        with TestClient(app) as client:
            yield server, origin, app, client, live_signin(client)
    finally:
        _close(server)


@BOTH
def test_an_unknown_choice_does_not_send_unsigned(tmp_path, request, kind):
    """A choice that is not one of the three holds the notice. Only a database edit can store it."""
    with _desk(tmp_path, request, kind, [204]) as (server, origin, app, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin)).status_code == 200
        with app.state.session_factory() as db:
            db.delete(db.scalar(select(Secret)))
            db.commit()
        _edit(app, credential="Stored")
        _queue(app)
        notices.deliver_due(app.state.session_factory, app.state.settings)
        assert server.hits == []


@BOTH
def test_a_saved_row_signs_and_a_missing_row_holds(tmp_path, request, kind, monkeypatch):
    """A secrets row wins over a server name written behind the route, and a missing row holds."""
    monkeypatch.setenv(REFERENCE, ENV_VALUE)
    with _desk(tmp_path, request, kind, [204, 204]) as (server, origin, app, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin)).status_code == 200
        _edit(app, credential="server", secret_ref=REFERENCE)
        shown = client.get("/api/notices", headers=headers).json()
        assert shown["credential"]["source"] == "stored" and shown["unsigned"] is False
        _queue(app)
        notices.deliver_due(app.state.session_factory, app.state.settings)
        assert notices.verify(KEY, server.hits[0]["body"], server.hits[0]["headers"]["x-nyctr-signature"])
        _edit(app, credential="stored", secret_ref="")
        with app.state.session_factory() as db:
            db.delete(db.scalar(select(Secret)))
            db.commit()
        _queue(app)
        assert notices.deliver_due(app.state.session_factory, app.state.settings) == []
        assert len(server.hits) == 1


@BOTH
@pytest.mark.parametrize("step", ["checked", "sending"])
def test_a_replace_during_send_does_not_sign_with_the_old_key(tmp_path, request, kind, step):
    """A replace that commits after the key is opened is not sent with that key."""
    with _desk(tmp_path, request, kind, [204, 204]) as (server, origin, app, client, headers):
        saved = client.put("/api/notices", headers=headers, json=_body(origin))
        revision = saved.json()["credential"]["revision"]
        _queue(app)
        fired = []

        def hook(name):
            if name == step and not fired:
                fired.append(name)
                done = client.put("/api/notices", headers=headers, json=_body(
                    origin, api_key=OTHER, expected_secret_revision=revision))
                assert done.status_code == 200, done.text

        notices.pause = hook
        try:
            notices.deliver_due(app.state.session_factory, app.state.settings)
        finally:
            notices.pause = None
        assert fired
        for hit in server.hits:
            header = hit["headers"].get("x-nyctr-signature", "")
            assert not notices.verify(KEY, hit["body"], header)


@BOTH
def test_a_key_that_will_not_open_at_send_holds(tmp_path, request, kind, monkeypatch):
    """The key can be read with the setting and then fail when signing. Nothing goes out unsigned."""
    from nyctr.secret_store import Locked as StoreLocked

    monkeypatch.setenv(REFERENCE, ENV_VALUE)
    with _desk(tmp_path, request, kind, [204]) as (server, origin, app, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin)).status_code == 200
        _edit(app, secret_ref=REFERENCE)
        notice_id = _queue(app)

        def lost(_db):
            raise StoreLocked()

        monkeypatch.setattr(notices.notice_credential, "value", lost)
        notices.deliver_due(app.state.session_factory, app.state.settings)
        assert server.hits == []
        with app.state.session_factory() as db:
            assert db.get(Notice, notice_id).state == "due"


@BOTH
def test_saved_by_names_the_person(tmp_path, request, kind):
    """Setup is told who saved the key, not that person's account id."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        shown = client.put("/api/notices", headers=headers, json=_body(origin)).json()["credential"]
        with app.state.session_factory() as db:
            admin = db.scalar(select(User))
        assert shown["saved_by"] == admin.name
        assert shown["saved_by"] != admin.id


@BOTH
def test_saved_by_an_unnamed_account_is_an_administrator(tmp_path, request, kind):
    """An account whose name is blank is shown as an administrator, never by its email."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin)).status_code == 200
        with app.state.session_factory() as db:
            admin = db.scalar(select(User))
            admin.name = "   "
            admin.email = "someone@example.test"
            db.commit()
        shown = client.get("/api/notices", headers=headers).json()["credential"]
        assert shown["saved_by"] == "an administrator"


@BOTH
def test_saved_by_an_account_named_by_its_email_is_an_administrator(tmp_path, request, kind):
    """An identity provider that sends no name leaves the email as the display name. The card never shows it."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin)).status_code == 200
        with app.state.session_factory() as db:
            admin = db.scalar(select(User))
            admin.email = admin.name = "pat.example@sso.example.test"
            db.commit()
        response = client.get("/api/notices", headers=headers)
        assert response.json()["credential"]["saved_by"] == "an administrator"
        assert "sso.example.test" not in response.text
        # A name that only holds an @ is treated the same way.
        with app.state.session_factory() as db:
            db.scalar(select(User)).name = "Pat @ Example"
            db.commit()
        assert client.get("/api/notices", headers=headers).json()["credential"]["saved_by"] == "an administrator"


@BOTH
def test_a_keep_refuses_an_address_that_contains_the_saved_key(tmp_path, request, kind):
    """Keeping the address, or the old card saving it, does not store the key in the path."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, _app_unused, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin)).status_code == 200
        kept = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/hook/{KEY}", "credential": "stored", "key_action": "keep", "secret_ref": ""})
        legacy = client.put("/api/notices", headers=headers, json={"target": f"{origin}/x/{KEY}", "secret_ref": ""})
        assert (kept.status_code, legacy.status_code) == (422, 422)
        assert kept.json()["detail"] == COPIED and KEY not in kept.text and KEY not in legacy.text


@BOTH
def test_a_typed_key_is_scrubbed_when_the_notice_is_queued(tmp_path, request, kind):
    """Member text that contains the saved key is scrubbed before the notice is stored."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        assert client.put("/api/notices", headers=headers, json=_body(origin, api_key=CANARY)).status_code == 200
        with app.state.session_factory() as db:
            db.add(User(id="probe-member", email="m@example.net", name=f"Pat {CANARY}", role="member"))
            db.add(Integration(id="dns", provider="nextdns", name="Office DNS", config={"profile_id": "abc123"},
                               secret_ref="NYCTR_CONNECTOR_SECRET_DNS", status="connected"))
            db.flush()
            db.add(Observation(id="probe-b", integration_id="dns", device_name="Pat's phone",
                               domain="blocked.example", source="acme_dns", reason=f"list {CANARY}",
                               observed_at=utcnow(), expires_at=utcnow() + timedelta(hours=1),
                               evidence_kind="observed", attribution="assigned", risk_score=None,
                               risk_explanation=""))
            db.flush()
            row = AccessRequest(id="probe-r", block_id="probe-b", domain="blocked.example",
                                device_name="Pat's phone", requester_id="probe-member",
                                reason=f"please {CANARY}", duration_minutes=30, status="pending",
                                decision_note=f"note {CANARY}", risk_score=None)
            db.add(row)
            db.flush()
            queued = notices.waiting(db, app.state.settings, row)
            db.commit()
            stored = json.dumps(db.get(Notice, queued.id).payload)
        assert CANARY not in stored


@BOTH
def test_a_fresh_card_asks_for_a_secret_instead_of_a_replacement(tmp_path, request, kind):
    """Nothing is saved yet, so the card does not talk about replacing a key, and the banner says a secret can be pasted."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, _app_unused, client, headers):
        shown = client.get("/api/notices", headers=headers).json()["signing"]
        assert shown == "Notices are sent without a signature. Paste a signing secret, or name one on the server."
        fresh = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/hook", "credential": "stored", "key_action": "keep", "secret_ref": ""})
        assert fresh.status_code == 422, fresh.text
        assert fresh.json()["detail"] == "Not saved. Paste a signing secret."
        assert "replace the saved one" not in fresh.text and KEY not in fresh.text


@BOTH
def test_a_locked_store_refuses_an_address_change_and_still_removes(tmp_path, request, kind):
    """A keep or the old card cannot move the address while the key is locked. Removal still can."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        saved = client.put("/api/notices", headers=headers, json=_body(origin))
        assert saved.status_code == 200, saved.text
        revision = saved.json()["credential"]["revision"]
        Path(app.state.settings.data_dir, "keys", "secrets.key").write_bytes(b"not a key file\n")
        moved = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/later", "credential": "stored", "key_action": "keep", "secret_ref": ""})
        legacy = client.put("/api/notices", headers=headers, json={"target": f"{origin}/legacy", "secret_ref": ""})
        assert moved.status_code == 409 and moved.json()["detail"] == LOCKED and KEY not in moved.text
        assert legacy.status_code == 409 and legacy.json()["detail"] == LOCKED and KEY not in legacy.text
        same = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/hook", "credential": "stored", "key_action": "keep", "secret_ref": ""})
        assert same.status_code == 200, same.text
        with app.state.session_factory() as db:
            assert db.get(Setting, notices.KEY).value["target"] == f"{origin}/hook"
        removed = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/gone", "credential": "none", "key_action": "remove", "secret_ref": "",
            "expected_secret_revision": revision})
        assert removed.status_code == 200, removed.text
        assert removed.json()["unsigned"] is True and _rows(app) == [] and KEY not in removed.text


@BOTH
def test_an_unusable_key_refuses_an_address_change_and_still_removes(tmp_path, request, kind):
    """A keep or the old card cannot move the address while the key cannot be opened. Removal still can."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        saved = client.put("/api/notices", headers=headers, json=_body(origin))
        assert saved.status_code == 200, saved.text
        revision = saved.json()["credential"]["revision"]
        with app.state.session_factory() as db:
            row = db.scalar(select(Secret))
            assert row is not None
            row.token = "gAAAAA" + "x" * 80
            db.commit()
        shown = client.get("/api/notices", headers=headers)
        assert shown.json()["credential"]["problem"] == UNUSABLE
        moved = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/hook/{KEY}", "credential": "stored", "key_action": "keep", "secret_ref": ""})
        legacy = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/legacy/{KEY}", "secret_ref": ""})
        assert moved.status_code == 409 and moved.json()["detail"] == UNUSABLE and KEY not in moved.text
        assert legacy.status_code == 409 and legacy.json()["detail"] == UNUSABLE and KEY not in legacy.text
        with app.state.session_factory() as db:
            assert db.get(Setting, notices.KEY).value["target"] == f"{origin}/hook"
        same = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/hook", "credential": "stored", "key_action": "keep", "secret_ref": ""})
        assert same.status_code == 200, same.text
        removed = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/gone", "credential": "none", "key_action": "remove", "secret_ref": "",
            "expected_secret_revision": revision})
        assert removed.status_code == 200, removed.text
        assert removed.json()["unsigned"] is True and _rows(app) == [] and KEY not in removed.text


@BOTH
def test_an_unusable_key_can_be_replaced_and_moved_together(tmp_path, request, kind):
    """Typing a new key can change the address in the same save. The old key is not kept."""
    with _desk(tmp_path, request, kind, []) as (_server, origin, app, client, headers):
        saved = client.put("/api/notices", headers=headers, json=_body(origin))
        assert saved.status_code == 200, saved.text
        revision = saved.json()["credential"]["revision"]
        with app.state.session_factory() as db:
            row = db.scalar(select(Secret))
            assert row is not None
            row.token = "gAAAAA" + "x" * 80
            db.commit()
        replaced = client.put("/api/notices", headers=headers, json={
            "target": f"{origin}/moved", "credential": "stored", "key_action": "replace", "secret_ref": "",
            "api_key": OTHER, "expected_secret_revision": revision})
        assert replaced.status_code == 200, replaced.text
        assert replaced.json()["credential"]["problem"] is None
        assert KEY not in replaced.text and OTHER not in replaced.text
        with app.state.session_factory() as db:
            assert db.get(Setting, notices.KEY).value["target"] == f"{origin}/moved"


@BOTH
def test_replace_between_open_and_revision_read(tmp_path, request, kind, monkeypatch):
    """A replace that commits as the key opens must not send the key that was just replaced."""
    with _desk(tmp_path, request, kind, [204, 204]) as (server, origin, app, client, headers):
        revision = client.put("/api/notices", headers=headers, json=_body(origin)).json()["credential"]["revision"]
        _queue(app)
        real = notices.notice_credential.value
        fired = []

        def opened_then_replaced(db):
            key = real(db)
            if not fired:
                fired.append(1)
                done = client.put("/api/notices", headers=headers, json=_body(
                    origin, api_key=OTHER, expected_secret_revision=revision))
                assert done.status_code == 200, done.text
            return key

        monkeypatch.setattr(notices.notice_credential, "value", opened_then_replaced)
        notices.deliver_due(app.state.session_factory, app.state.settings)
        assert fired
        for hit in server.hits:
            assert not notices.verify(KEY, hit["body"], hit["headers"].get("x-nyctr-signature", ""))


def test_a_notice_key_refusal_says_what_is_wrong_and_never_repeats_the_value():
    from fastapi import HTTPException

    from nyctr import notice_credential

    for value, expected in (("", notice_credential.EMPTY_KEY), ("two words", notice_credential.SPACED_KEY),
                            ("tab\there", notice_credential.SPACED_KEY),
                            ("\u00e9clair", notice_credential.NOT_A_KEY), (7, notice_credential.NOT_A_KEY)):
        with pytest.raises(HTTPException) as refused:
            notice_credential._typed_key(value)
        assert refused.value.status_code == 422 and refused.value.detail == expected
        assert "two words" not in refused.value.detail
    assert notice_credential.EMPTY_KEY == "Not saved. Type the key."
    assert notice_credential.SPACED_KEY == "Not saved. A key has no spaces in it."
