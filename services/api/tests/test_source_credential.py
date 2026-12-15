"""A typed connector key is saved with the source and never comes back out."""

import asyncio
import logging

import httpx
import pytest
from conftest import live_app, live_signin
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_collection_store import postgres_database

from nyctr.collection import collect_integration
from nyctr.integrations import Snapshot, core
from nyctr.models import Audit, Integration, Secret, User, utcnow
from nyctr.secret_store import CONFLICT, LOCKED, UNUSABLE
from nyctr.source_credential import LOOKS_LIKE, NOT_A_KEY, UNREADABLE

CANARY = "fabricated-canary-SOURCE-KEY-7c2e"
KEY = "fabricated-source-key-typed"
OTHER = "fabricated-source-key-replaced"
ENV_VALUE = "fabricated-server-secret-value"
REFERENCE = "NYCTR_CONNECTOR_SECRET_DNS"
BOTH = pytest.mark.parametrize("kind", ["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)])


def _app(tmp_path, request, kind):
    data = tmp_path / "keys-data"
    data.mkdir(mode=0o700)
    if kind == "sqlite":
        overrides = {"database_url": f"sqlite:///{tmp_path}/live.db", "data_dir": str(data)}
    else:
        found = postgres_database(request)
        if not found:
            pytest.skip("No PostgreSQL server is named in NYCTR_TEST_POSTGRES")
        overrides = {**found, "data_dir": str(data)}
    return live_app(tmp_path, **overrides), data


def _create(client, headers, **extra):
    body = {"provider": "nextdns", "name": "Office DNS", "config": {"profile_id": "abc123"},
            "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": KEY}
    body.update(extra)
    return client.post("/api/integrations", headers=headers, json=body)


def _replace(headers, revision, **extra):
    body = {"name": "Office DNS", "config": {"profile_id": "abc123"}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": OTHER,
            "expected_secret_revision": revision}
    body.update(extra)
    return body


def _secrets(app, owner_id=None):
    with app.state.session_factory() as db:
        query = select(Secret)
        if owner_id is not None:
            query = query.where(Secret.owner_id == owner_id)
        return list(db.scalars(query))


def test_denied_callers_write_nothing_and_learn_nothing(tmp_path, request, client, admin_headers):
    """A member, the portal, a missing token, the demo and a foreign page cannot save a key."""
    app, _data = _app(tmp_path, request, "sqlite")
    payload = {"provider": "nextdns", "name": "Office DNS", "config": {"profile_id": "abc123"},
               "secret_ref": "", "credential": "stored", "key_action": "replace", "api_key": CANARY}
    with TestClient(app) as live:
        headers = live_signin(live)
        missing = live.post("/api/integrations", json=payload)
        assert missing.status_code == 403 and CANARY not in missing.text
        foreign = live.post("/api/integrations", headers={**headers, "Origin": "http://evil.example"}, json=payload)
        assert foreign.status_code == 403 and CANARY not in foreign.text
        with live.app.state.session_factory() as db:
            db.scalar(select(User)).role = "member"
            db.commit()
        member = live.post("/api/integrations", headers=headers, json=payload)
        assert member.status_code == 403 and CANARY not in member.text
        assert _secrets(app) == []
    (tmp_path / "portal").mkdir()
    (tmp_path / "portal-data").mkdir(mode=0o700)
    portal = live_app(tmp_path / "portal", public_url="http://testserver", portal_url="http://portal.test",
                      data_dir=str(tmp_path / "portal-data"))
    with TestClient(portal, base_url="http://portal.test") as signed:
        headers = {**live_signin(signed), "Origin": "http://portal.test"}
        refused = signed.post("/api/integrations", headers=headers, json=payload)
        assert refused.status_code == 403 and CANARY not in refused.text
        assert _secrets(portal) == []
    before = client.get("/api/integrations").json()
    demo = client.post("/api/integrations", headers=admin_headers, json=payload)
    assert demo.status_code == 409 and CANARY not in demo.text
    assert client.get("/api/integrations").json() == before


def test_a_stale_revision_writes_nothing(tmp_path, request):
    """Replace and remove notice a revision that is no longer current, and leave the row as it was."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        created = _create(client, headers)
        assert created.status_code == 201, created.text
        saved = created.json()
        revision = saved["credential"]["revision"]
        stale = client.put(f"/api/integrations/{saved['id']}", headers=headers,
                           json=_replace(headers, "stale-revision-not-current"))
        assert stale.status_code == 409 and stale.json()["detail"] == CONFLICT
        assert CANARY not in stale.text and KEY not in stale.text and OTHER not in stale.text
        again = client.get("/api/integrations").json()[0]
        assert again["credential"]["revision"] == revision and again["status"] == "configured"
        with app.state.session_factory() as db:
            assert db.scalar(select(func.count()).select_from(Audit).where(
                Audit.action == "integration.updated")) == 0
            assert _secrets(app, saved["id"])[0].revision == revision
        first = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Second", "config": {"profile_id": "abc124"}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": OTHER,
            "expected_secret_revision": revision})
        assert first.status_code == 409 and first.json()["detail"] == CONFLICT
        assert [row["name"] for row in client.get("/api/integrations").json()] == ["Office DNS"]


def test_replacing_a_key_after_collection_sends_the_source_back_to_configured(tmp_path, request):
    """A source that has already collected can take a new key, and then needs a test."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        with app.state.session_factory() as db:
            row = db.get(Integration, saved["id"])
            row.status, row.last_sync, row.last_error = "connected", utcnow(), "an old note"
            db.commit()
        replaced = client.put(f"/api/integrations/{saved['id']}", headers=headers,
                              json=_replace(headers, saved["credential"]["revision"]))
        assert replaced.status_code == 200, replaced.text
        body = replaced.json()
        assert body["status"] == "configured" and body["last_error"] is None and body["last_sync"]
        assert body["credential"]["revision"] != saved["credential"]["revision"]
        assert body["credential"]["saved"] is True and OTHER not in replaced.text
        moved = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
            "name": "Office DNS", "config": {"profile_id": "def456"}, "secret_ref": "",
            "credential": "stored", "key_action": "keep"})
        assert moved.status_code == 409


def test_changing_the_address_leaves_the_saved_key_unusable(tmp_path, request, monkeypatch):
    """A kept key stays bound to the old address, and collection sends nothing."""
    app, _data = _app(tmp_path, request, "sqlite")
    calls = []
    monkeypatch.setattr(core, "make_http_client", lambda key: calls.append(key))
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        edited = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
            "name": "Office DNS", "config": {"profile_id": "def456"}, "secret_ref": "",
            "credential": "stored", "key_action": "keep"})
        assert edited.status_code == 200, edited.text
        assert edited.json()["credential"]["problem"] == UNUSABLE
        assert KEY not in edited.text
        sync = client.post(f"/api/integrations/{saved['id']}/sync", headers=headers)
        assert sync.status_code == 409 and sync.json()["detail"] == UNUSABLE and calls == []
        with app.state.session_factory() as db:
            db.get(Integration, saved["id"]).config = {"profile_id": "abc123", "lookback_hours": 24}
            db.commit()
        assert client.get("/api/integrations").json()[0]["credential"]["problem"] is None
        with app.state.session_factory() as db:
            db.get(Integration, saved["id"]).config = {"profile_id": "zzz999", "lookback_hours": 24}
            db.commit()
        again = client.post(f"/api/integrations/{saved['id']}/sync", headers=headers)
        assert again.status_code == 409 and again.json()["detail"] == UNUSABLE and calls == []


def test_removing_the_source_deletes_the_saved_key(tmp_path, request):
    """The secret row goes in the same transaction as the source."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        assert _secrets(app, saved["id"])
        removed = client.request("DELETE", f"/api/integrations/{saved['id']}", headers=headers,
                                 json={"name": "Office DNS"})
        assert removed.status_code == 200, removed.text
        assert KEY not in removed.text
        assert client.get("/api/integrations").json() == []
        assert _secrets(app) == []
        with app.state.session_factory() as db:
            record = db.scalar(select(Audit).where(Audit.action == "integration.removed"))
            assert record.details["credential"] == "stored" and record.details["key_action"] == "removed"
            assert record.details["field"] == "api_key" and KEY not in str(record.details)


def test_the_key_reaches_only_the_validated_host_in_the_provider_header(tmp_path, request, monkeypatch):
    """Collection sends the saved key as the provider header, and only to that provider's host."""
    app, _data = _app(tmp_path, request, "sqlite")
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"data": {"name": "Office", "settings": {"logs": {"enabled": False}}}})

    monkeypatch.setattr(core, "make_http_client", lambda key: httpx.AsyncClient(
        transport=httpx.MockTransport(handler), headers={"X-Api-Key": key, "Accept": "application/json"},
        follow_redirects=False, trust_env=False))
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        synced = client.post(f"/api/integrations/{saved['id']}/sync", headers=headers)
        assert synced.status_code == 200, synced.text
        assert KEY not in synced.text and KEY not in client.get("/api/audit").text
    assert len(calls) == 1
    sent = calls[0]
    assert sent.url.host == "api.nextdns.io" and sent.headers["X-Api-Key"] == KEY
    assert KEY not in str(sent.url)
    assert all(KEY not in value for name, value in sent.headers.items() if name.lower() != "x-api-key")
    assert KEY.encode() not in (sent.content or b"")


@BOTH
def test_an_edit_during_collection_does_not_replace_the_key(tmp_path, request, kind, monkeypatch):
    """A replace while the collection lease is held is refused, on SQLite and on PostgreSQL."""
    app, _data = _app(tmp_path, request, kind)
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        used = []

        def during():
            other = TestClient(client.app, cookies=dict(client.cookies))
            refused = other.put(f"/api/integrations/{saved['id']}", headers=headers,
                                json=_replace(headers, saved["credential"]["revision"]))
            assert refused.status_code == 409, refused.text
            assert "being collected or tested" in refused.json()["detail"]

        async def collect(provider, integration_id, config, api_key):
            used.append(api_key)
            during()
            return Snapshot()

        monkeypatch.setattr("nyctr.integrations.collect", collect)
        snapshot, error = asyncio.run(collect_integration(
            app.state.session_factory, app.state.settings, saved["id"], "person"))
        assert error is None and snapshot is not None and used == [KEY]
        assert _secrets(app, saved["id"])[0].revision == saved["credential"]["revision"]
        with app.state.session_factory() as db:
            assert db.scalar(select(func.count()).select_from(Audit).where(
                Audit.action == "integration.updated")) == 0


def test_a_locked_store_refuses_the_save_and_the_read_without_falling_back(tmp_path, request, monkeypatch):
    """A damaged key file stops a save and a read. The server secret is not used in its place."""
    app, data = _app(tmp_path, request, "sqlite")
    monkeypatch.setenv(REFERENCE, ENV_VALUE)
    calls = []
    monkeypatch.setattr(core, "make_http_client", lambda key: calls.append(key))
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        key_file = data / "keys" / "secrets.key"
        key_file.write_bytes(b"not a key file\n")
        listed = client.get("/api/integrations").json()[0]
        assert listed["credential"]["problem"] == LOCKED and KEY not in str(listed)
        refused = client.put(f"/api/integrations/{saved['id']}", headers=headers,
                             json=_replace(headers, saved["credential"]["revision"]))
        assert refused.status_code == 409 and refused.json()["detail"] == LOCKED
        assert _secrets(app, saved["id"])[0].revision == saved["credential"]["revision"]
        with app.state.session_factory() as db:
            db.get(Integration, saved["id"]).secret_ref = REFERENCE
            db.commit()
        sync = client.post(f"/api/integrations/{saved['id']}/sync", headers=headers)
        assert sync.status_code == 409 and sync.json()["detail"] == LOCKED
        assert ENV_VALUE not in sync.text and calls == []


def test_a_server_secret_still_collects_and_is_described_as_one(tmp_path, request, monkeypatch):
    """A source with only a server secret name works as it did, and says so."""
    app, _data = _app(tmp_path, request, "sqlite")
    monkeypatch.setenv(REFERENCE, ENV_VALUE)
    seen = []

    async def collect(provider, integration_id, config, api_key):
        seen.append(api_key)
        return Snapshot()

    monkeypatch.setattr("nyctr.integrations.collect", collect)
    with TestClient(app) as client:
        headers = live_signin(client)
        created = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Office DNS", "config": {"profile_id": "abc123"},
            "secret_ref": REFERENCE})
        assert created.status_code == 201, created.text
        credential = created.json()["credential"]
        assert credential == {"source": "server", "saved": False, "saved_at": None, "saved_by": None,
                              "revision": None, "problem": None}
        assert client.post(f"/api/integrations/{created.json()['id']}/sync", headers=headers).status_code == 200
        assert seen == [ENV_VALUE] and _secrets(app) == []


def test_a_reference_or_a_padded_value_is_refused_without_being_trimmed(tmp_path, request):
    """A name-shaped value is refused, and spaces around a key are not removed."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        shaped = _create(client, headers, api_key="NYCTR_CONNECTOR_SECRET_OFFICE")
        assert shaped.status_code == 422 and shaped.json()["detail"] == LOOKS_LIKE
        padded = _create(client, headers, api_key=f" {KEY}")
        assert padded.status_code == 422 and padded.json()["detail"] == NOT_A_KEY
        assert KEY not in padded.text and _secrets(app) == []
        duplicate = client.post("/api/integrations", headers=headers, content=(
            b'{"provider":"nextdns","name":"Office DNS","name":"Other","config":{"profile_id":"abc123"},'
            b'"secret_ref":"","credential":"stored","key_action":"replace","api_key":"' + KEY.encode() + b'"}'))
        assert duplicate.status_code == 422 and duplicate.json()["detail"] == UNREADABLE
        assert _secrets(app) == []


def test_the_canary_stays_out_of_responses_audit_attention_logs_and_the_evidence_pack(
        tmp_path, request, monkeypatch, caplog):
    """Nothing that is shown, recorded or given to the assistant contains the typed key."""
    app, _data = _app(tmp_path, request, "sqlite")
    caplog.set_level(logging.DEBUG)

    async def collect(*args):
        return Snapshot()

    monkeypatch.setattr("nyctr.integrations.collect", collect)
    with TestClient(app) as client:
        headers = live_signin(client)
        created = _create(client, headers, api_key=CANARY)
        assert created.status_code == 201, created.text
        saved = created.json()
        diagnosed = client.post(f"/api/integrations/{saved['id']}/diagnostics", headers=headers)
        assert diagnosed.status_code == 200, diagnosed.text
        replaced = client.put(f"/api/integrations/{saved['id']}", headers=headers,
                              json=_replace(headers, "not-the-revision", api_key=CANARY))
        assert replaced.status_code == 409 and replaced.json()["detail"] == CONFLICT
        surfaces = [
            created.text, diagnosed.text, replaced.text,
            client.get("/api/integrations").text,
            client.get("/api/audit").text,
            client.get("/api/attention").text,
            caplog.text,
        ]
        from nyctr.assistant import evidence_pack

        with app.state.session_factory() as db:
            pack, _refs = evidence_pack(db, app.state.settings)
            token = db.scalar(select(Secret.token))
        surfaces.append(str(pack))
        assert pack["sources"][0]["has_a_working_credential"] == "yes"
        assert token != CANARY and CANARY not in token
        for surface in surfaces:
            assert CANARY not in surface


@BOTH
def test_a_key_replaced_before_the_lease_is_never_sent(tmp_path, request, kind, monkeypatch):
    """A replace that commits after the key was read, and before the lease, sends nothing."""
    app, _data = _app(tmp_path, request, kind)
    import nyctr.collection as collection

    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        with app.state.session_factory() as db:
            row = db.get(Integration, saved["id"])
            row.status, row.last_sync = "connected", utcnow()
            db.commit()
        used = []
        real = collection.release_abandoned

        def edit_then_release(db, **kwargs):
            replaced = client.put(f"/api/integrations/{saved['id']}", headers=headers, json=_replace(
                headers, saved["credential"]["revision"]))
            assert replaced.status_code == 200, replaced.text
            assert replaced.json()["status"] == "configured"
            return real(db, **kwargs)

        async def collect(provider, integration_id, config, api_key, **_kwargs):
            used.append(api_key)
            return Snapshot()

        monkeypatch.setattr(collection, "release_abandoned", edit_then_release)
        monkeypatch.setattr("nyctr.integrations.collect", collect)
        snapshot, error = asyncio.run(collect_integration(
            app.state.session_factory, app.state.settings, saved["id"], "person"))
        with app.state.session_factory() as db:
            status = db.get(Integration, saved["id"]).status
        assert used == [] and snapshot is None and error == "replaced"
        assert status == "configured"
        kept = _secrets(app, saved["id"])
        assert len(kept) == 1 and kept[0].revision != saved["credential"]["revision"]


@BOTH
def test_an_address_edit_before_the_lease_sends_nothing(tmp_path, request, kind, monkeypatch):
    """An address saved after the key was opened, and before the lease, is not sent that key."""
    app, _data = _app(tmp_path, request, kind)
    import nyctr.collection as collection

    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        used, real = [], collection.release_abandoned

        def edit_then_release(db, **kwargs):
            edited = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
                "name": "Office DNS", "config": {"profile_id": "def456"}, "secret_ref": "",
                "credential": "stored", "key_action": "keep"})
            assert edited.status_code == 200, edited.text
            return real(db, **kwargs)

        async def collect(provider, integration_id, config, api_key, **_kwargs):
            used.append((config, api_key))
            return Snapshot()

        monkeypatch.setattr(collection, "release_abandoned", edit_then_release)
        monkeypatch.setattr("nyctr.integrations.collect", collect)
        snapshot, error = asyncio.run(collect_integration(
            app.state.session_factory, app.state.settings, saved["id"], "person"))
        assert used == [] and snapshot is None, (used, error)


@BOTH
def test_a_key_replaced_during_the_revision_read_is_never_the_old_key(tmp_path, request, kind, monkeypatch):
    """A replace that commits inside the first revision read never sends the key saved before it."""
    app, _data = _app(tmp_path, request, kind)
    import nyctr.collection as collection

    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        with app.state.session_factory() as db:
            row = db.get(Integration, saved["id"])
            row.status, row.last_sync = "connected", utcnow()
            db.commit()
        used, calls = [], []
        real = collection._saved_revision

        def replace_then_read(db, integration_id):
            if not calls:
                replaced = client.put(f"/api/integrations/{saved['id']}", headers=headers, json=_replace(
                    headers, saved["credential"]["revision"]))
                assert replaced.status_code == 200, replaced.text
            calls.append(1)
            return real(db, integration_id)

        async def collect(provider, integration_id, config, api_key, **_kwargs):
            used.append(api_key)
            return Snapshot()

        monkeypatch.setattr(collection, "_saved_revision", replace_then_read)
        monkeypatch.setattr("nyctr.integrations.collect", collect)
        snapshot, error = asyncio.run(collect_integration(
            app.state.session_factory, app.state.settings, saved["id"], "person"))
        assert used == [OTHER] and snapshot is not None and error is None
        assert KEY not in used
        kept = _secrets(app, saved["id"])
        assert len(kept) == 1 and kept[0].revision != saved["credential"]["revision"]


def test_a_blank_or_broken_server_secret_is_not_called_working(tmp_path, request, monkeypatch):
    """A server value that is blank or contains a line break is not a key that can be sent."""
    app, _data = _app(tmp_path, request, "sqlite")
    from nyctr.assistant import evidence_pack

    with TestClient(app) as client:
        headers = live_signin(client)
        created = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Office DNS", "config": {"profile_id": "abc123"},
            "secret_ref": REFERENCE})
        assert created.status_code == 201, created.text
        for value in ("bad\r\ncredential", "   ", "\n"):
            monkeypatch.setenv(REFERENCE, value)
            with app.state.session_factory() as db:
                pack, _refs = evidence_pack(db, app.state.settings)
            assert pack["sources"][0]["has_a_working_credential"] == "no"
            assert value not in str(pack)
        monkeypatch.setenv(REFERENCE, ENV_VALUE)
        with app.state.session_factory() as db:
            pack, _refs = evidence_pack(db, app.state.settings)
        assert pack["sources"][0]["has_a_working_credential"] == "yes"
        assert ENV_VALUE not in str(pack)
