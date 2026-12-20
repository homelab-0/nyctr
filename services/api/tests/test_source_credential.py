"""A typed connector key is saved with the source and never comes back out."""

import asyncio
import logging
import threading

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
from nyctr.source_credential import (
    COPIED,
    LOOKS_LIKE,
    NEED_KEY,
    NEED_NAME,
    NEED_REMOVE,
    EMPTY_KEY,
    SPACED_KEY,
    UNREADABLE,
)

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
        assert padded.status_code == 422 and padded.json()["detail"] == SPACED_KEY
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


def _rows(app):
    with app.state.session_factory() as db:
        return [(row.owner_id, row.revision) for row in db.scalars(select(Secret))]


def test_remove_keep_and_a_missing_revision(tmp_path, request):
    """Remove needs the current revision. Keep does not, and a key sent with keep is refused."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        source_id, revision = saved["id"], saved["credential"]["revision"]
        missing = client.put(f"/api/integrations/{source_id}", headers=headers,
                             json=_replace(headers, None, api_key=OTHER))
        assert missing.status_code == 409 and missing.json()["detail"] == CONFLICT
        assert _rows(app) == [(source_id, revision)]
        for expected in (None, "nope"):
            body = {"name": "Office DNS", "config": {"profile_id": "abc123"}, "secret_ref": REFERENCE,
                    "credential": "server", "key_action": "remove"}
            if expected is not None:
                body["expected_secret_revision"] = expected
            refused = client.put(f"/api/integrations/{source_id}", headers=headers, json=body)
            assert refused.status_code == 409, refused.text
        assert _rows(app) == [(source_id, revision)]
        kept_with_key = client.put(f"/api/integrations/{source_id}", headers=headers, json={
            "name": "Renamed", "config": {"profile_id": "abc123"}, "secret_ref": "",
            "credential": "stored", "key_action": "keep", "api_key": None})
        assert kept_with_key.status_code == 422
        renamed = client.put(f"/api/integrations/{source_id}", headers=headers, json={
            "name": "Renamed", "config": {"profile_id": "abc123"}, "secret_ref": "",
            "credential": "stored", "key_action": "keep"})
        assert renamed.status_code == 200, renamed.text
        assert renamed.json()["name"] == "Renamed" and renamed.json()["credential"]["revision"] == revision
        with app.state.session_factory() as db:
            row = db.get(Integration, source_id)
            row.status, row.last_sync = "connected", utcnow()
            db.commit()
        removed = client.put(f"/api/integrations/{source_id}", headers=headers, json={
            "name": "Renamed", "config": {"profile_id": "abc123"}, "secret_ref": REFERENCE,
            "credential": "server", "key_action": "remove", "expected_secret_revision": revision})
        assert removed.status_code == 200, removed.text
        assert removed.json()["credential"]["source"] == "server" and removed.json()["status"] == "configured"
        assert _rows(app) == []
        with app.state.session_factory() as db:
            last = db.scalars(select(Audit).where(Audit.action == "integration.updated")
                              .order_by(Audit.created_at.desc())).first()
            assert last.details["key_action"] == "removed" and last.details["credential"] == "server"


def test_a_copied_key_and_a_server_choice_over_a_saved_key_are_refused(tmp_path, request):
    """A key repeated in the name or a setting is not saved, and a server secret cannot sit on top of one."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        copied_name = _create(client, headers, api_key=CANARY, name=CANARY)
        assert copied_name.status_code == 422 and copied_name.json()["detail"] == COPIED
        copied_setting = _create(client, headers, api_key="abc123", config={"profile_id": "abc123"})
        assert copied_setting.status_code == 422 and copied_setting.json()["detail"] == COPIED
        assert CANARY not in copied_name.text and _rows(app) == []
        saved = _create(client, headers).json()
        covered = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
            "name": "Office DNS", "config": {"profile_id": "abc123"}, "secret_ref": REFERENCE,
            "credential": "server", "key_action": "keep"})
        assert covered.status_code == 422 and covered.json()["detail"] == NEED_REMOVE
        assert _rows(app) == [(saved["id"], saved["credential"]["revision"])]
        assert client.get("/api/integrations").json()[0]["secret_ref"] == ""


@BOTH
def test_a_key_inside_the_name_is_refused_when_adding_and_when_editing(tmp_path, request, kind):
    """A name that contains the key is refused whole, so the key is never saved or shown in it."""
    app, _data = _app(tmp_path, request, kind)
    inside = f"Office {CANARY} DNS"
    with TestClient(app) as client:
        headers = live_signin(client)
        added = _create(client, headers, api_key=CANARY, name=inside)
        assert added.status_code == 422 and added.json()["detail"] == COPIED
        assert _rows(app) == []
        saved = _create(client, headers).json()
        edited = client.put(f"/api/integrations/{saved['id']}", headers=headers,
                            json=_replace(headers, saved["credential"]["revision"], api_key=CANARY, name=inside))
        assert edited.status_code == 422 and edited.json()["detail"] == COPIED
        assert CANARY not in added.text + edited.text + client.get("/api/integrations").text
        assert _rows(app) == [(saved["id"], saved["credential"]["revision"])]


def test_a_key_typed_into_an_address_is_refused(tmp_path, request, monkeypatch):
    """A key pasted into the address is refused, including after that address is rewritten."""
    monkeypatch.setenv("NYCTR_CONNECTOR_HOSTS", "pihole.example")
    app, _data = _app(tmp_path, request, "sqlite")
    address = "https://pihole.example"
    with TestClient(app) as client:
        headers = live_signin(client)
        # The stored address is the typed one plus /api, so an equal check on the stored value misses it.
        same = client.post("/api/integrations", headers=headers, json={
            "provider": "pihole", "name": "DNS", "config": {"base_url": address}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": address})
        # The typed address does not contain this key. Only the stored address, with /api added, does.
        inside = client.post("/api/integrations", headers=headers, json={
            "provider": "pihole", "name": "DNS", "config": {"base_url": address}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": "pihole.example/api"})
        # The trailing slash is dropped when the address is stored, so only the typed value contains the key.
        typed = client.post("/api/integrations", headers=headers, json={
            "provider": "pihole", "name": "DNS", "config": {"base_url": f"{address}/api/"}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": f"{address}/api/"})
        listed = client.get("/api/integrations").text
        for refused in (same, inside, typed):
            assert refused.status_code == 422 and refused.json()["detail"] == COPIED
            assert address not in refused.text
        assert address not in listed and _secrets(app) == []
        kept = client.post("/api/integrations", headers=headers, json={
            "provider": "pihole", "name": "DNS", "config": {"base_url": address}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": KEY})
        assert kept.status_code == 201, kept.text
        assert kept.json()["config"]["base_url"] == f"{address}/api"
        saved = kept.json()
        replaced = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
            "name": "DNS", "config": {"base_url": address}, "secret_ref": "",
            "credential": "stored", "key_action": "replace", "api_key": address,
            "expected_secret_revision": saved["credential"]["revision"]})
        assert replaced.status_code == 422 and replaced.json()["detail"] == COPIED
        assert address not in replaced.text
        assert _secrets(app, saved["id"])[0].revision == saved["credential"]["revision"]
        assert KEY not in client.get("/api/integrations").text


def test_length_and_character_bounds(tmp_path, request):
    """A key is one to 4096 visible characters. Anything else is refused and not repeated."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        accepted = _create(client, headers, api_key="a" * 4096)
        assert accepted.status_code == 201, accepted.text[:200]
        for bad in ("a" * 4097, "", "ab\tc", "ab\nc", "ab c", "abé", "ab\x7f", "*****", "[stored]", f"{CANARY} "):
            refused = _create(client, headers, api_key=bad)
            assert refused.status_code == 422, (bad[:12], refused.status_code)
            if len(bad.strip()) >= 6:
                assert bad.strip() not in refused.text
        for bad in (None, 5, ["x"], {"v": CANARY}, True):
            refused = _create(client, headers, api_key=bad)
            assert refused.status_code == 422 and CANARY not in refused.text
        assert len(_rows(app)) == 1


def test_canary_sweep_over_failure_paths(tmp_path, request, caplog):
    """A refused save, a bad body, and a member's request never repeat the typed key."""
    caplog.set_level(logging.DEBUG)
    app, _data = _app(tmp_path, request, "sqlite")
    texts = []
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = live_signin(client)
        cases = [
            {"api_key": CANARY, "name": CANARY},
            {"api_key": CANARY, "config": {"profile_id": CANARY}},
            {"api_key": CANARY, "key_action": "keep"},
            {"api_key": CANARY, "credential": "server", "secret_ref": REFERENCE},
            {"api_key": CANARY, "secret_ref": REFERENCE},
            {"api_key": CANARY, "extra": CANARY},
            {"api_key": CANARY, "key_action": "bogus"},
            {"api_key": CANARY, "credential": CANARY},
            {"api_key": CANARY, "expected_secret_revision": 5},
            {"api_key": CANARY, "provider": "nope"},
            {"api_key": CANARY, "config": {"profile_id": "bad id!!"}},
            {"api_key": CANARY, "config": "x"},
        ]
        for extra in cases:
            refused = _create(client, headers, **extra)
            assert refused.status_code in (409, 422), (refused.status_code, refused.text)
            texts.append(refused.text)
        raws = [
            b'{"api_key":"' + CANARY.encode() + b'"',
            b'{"api_key":"' + CANARY.encode() + b'","x":NaN}',
            b'[{"api_key":"' + CANARY.encode() + b'"}]',
            b'{"a":' * 20 + b'"' + CANARY.encode() + b'"' + b'}' * 20,
            b'{"api_key":"' + CANARY.encode() + b'","pad":"' + b"x" * 40000 + b'"}',
            b'{"api_key":"' + CANARY.encode() + b'\xff"}',
        ]
        for raw in raws:
            refused = client.post("/api/integrations", headers={**headers, "Content-Type": "application/json"},
                                  content=raw)
            assert refused.status_code in (413, 422), (refused.status_code, refused.text[:200])
            texts.append(refused.text)
        saved = _create(client, headers, api_key=KEY).json()
        for raw in raws:
            refused = client.put(f"/api/integrations/{saved['id']}",
                                 headers={**headers, "Content-Type": "application/json"}, content=raw)
            assert refused.status_code in (413, 422)
            texts.append(refused.text)
        texts.append(client.put(f"/api/integrations/{saved['id']}", json=_replace(headers, None, api_key=CANARY)).text)
        texts.append(client.request("DELETE", f"/api/integrations/{saved['id']}", json={"name": "Office DNS"}).text)
        texts += [client.get("/api/integrations").text, client.get("/api/audit").text, client.get("/api/attention").text]
        from nyctr.assistant import evidence_pack

        with app.state.session_factory() as db:
            pack, _refs = evidence_pack(db, app.state.settings)
            texts.append(str(pack))
            texts.append(str([item.details for item in db.scalars(select(Audit))]))
    texts.append(caplog.text)
    for text in texts:
        assert CANARY not in text
    assert [owner for owner, _revision in _rows(app)] == [saved["id"]]


def test_a_revision_from_another_source_and_a_member_change_nothing(tmp_path, request):
    """Another source's revision, a missing source, and a member cannot write or read the key."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        first = _create(client, headers).json()
        second = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Two", "config": {"profile_id": "abc999"},
            "secret_ref": REFERENCE}).json()
        stolen = client.put(f"/api/integrations/{second['id']}", headers=headers, json=_replace(
            headers, first["credential"]["revision"], name="Two", config={"profile_id": "abc999"}, api_key=OTHER))
        assert stolen.status_code == 409
        assert _rows(app) == [(first["id"], first["credential"]["revision"])]
        missing = client.request("DELETE", "/api/integrations/missing-id", headers=headers, json={"name": "x"})
        assert missing.status_code == 404 and len(_rows(app)) == 1
        with app.state.session_factory() as db:
            db.scalar(select(User)).role = "member"
            db.commit()
        assert client.put(f"/api/integrations/{first['id']}", headers=headers, json=_replace(
            headers, first["credential"]["revision"])).status_code == 403
        assert client.request("DELETE", f"/api/integrations/{first['id']}", headers=headers,
                              json={"name": "Office DNS"}).status_code == 403
        assert client.get("/api/integrations").status_code == 403
        assert _rows(app) == [(first["id"], first["credential"]["revision"])]


def test_a_failed_write_leaves_no_rows(tmp_path, request, monkeypatch):
    """A save that fails after the key is staged leaves neither the source nor the secret row."""
    app, _data = _app(tmp_path, request, "sqlite")
    import nyctr.main as main

    def boom(*_args, **_kwargs):
        raise RuntimeError("audit down")

    monkeypatch.setattr(main, "audit", boom)
    with TestClient(app, raise_server_exceptions=False) as client:
        refused = _create(client, live_signin(client), api_key=CANARY)
        assert refused.status_code == 500 and CANARY not in refused.text
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Integration)) == 0
    assert _rows(app) == []


def _secret_check(report):
    return next(item for item in report["checks"] if item["id"] == "secret")


def test_a_locked_key_file_still_lets_the_source_and_the_key_be_removed(tmp_path, request, monkeypatch):
    """Deleting ciphertext does not open it. Diagnostics calls that ciphertext a saved key."""
    app, data = _app(tmp_path, request, "sqlite")
    monkeypatch.setenv(REFERENCE, ENV_VALUE)

    async def collect(*_args, **_kwargs):
        return Snapshot()

    monkeypatch.setattr("nyctr.integrations.collect", collect)
    with TestClient(app) as client:
        headers = live_signin(client)
        first = _create(client, headers).json()
        second = _create(client, headers, name="Second DNS", config={"profile_id": "abc124"}).json()
        server = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Server DNS", "config": {"profile_id": "abc125"},
            "secret_ref": REFERENCE}).json()
        passed = _secret_check(client.post(f"/api/integrations/{first['id']}/diagnostics", headers=headers).json())
        assert passed["label"] == "Saved key" and passed["status"] == "passed"
        assert "saved key" in passed["summary"] and "server-side" not in passed["summary"]
        server_check = _secret_check(client.post(
            f"/api/integrations/{server['id']}/diagnostics", headers=headers).json())
        assert server_check["label"] == "Server credential" and "server-side" in server_check["summary"]
        (data / "keys" / "secrets.key").write_bytes(b"not a key file\n")
        locked = client.post(f"/api/integrations/{first['id']}/diagnostics", headers=headers)
        assert locked.status_code == 200 and KEY not in locked.text
        failed = _secret_check(locked.json())
        assert failed["label"] == "Saved key" and failed["status"] == "failed"
        removed = client.put(f"/api/integrations/{first['id']}", headers=headers, json={
            "name": "Office DNS", "config": {"profile_id": "abc123"}, "secret_ref": REFERENCE,
            "credential": "server", "key_action": "remove",
            "expected_secret_revision": first["credential"]["revision"]})
        assert removed.status_code == 200, removed.text
        assert KEY not in removed.text and removed.json()["credential"]["saved"] is False
        assert _rows(app) == [(second["id"], second["credential"]["revision"])]
        deleted = client.request("DELETE", f"/api/integrations/{second['id']}", headers=headers,
                                 json={"name": "Second DNS"})
        assert deleted.status_code == 200 and KEY not in deleted.text
        assert _rows(app) == []
        assert {row["id"] for row in client.get("/api/integrations").json()} == {first["id"], server["id"]}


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


def test_a_padded_provider_and_secret_name_are_accepted_and_a_padded_key_is_not(tmp_path, request):
    """Spaces around the provider and the server secret name are ignored. Spaces around a key are not."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        created = client.post("/api/integrations", headers=headers, json={
            "provider": " nextdns ", "name": "Office DNS", "config": {"profile_id": "abc123"},
            "secret_ref": f" {REFERENCE} "})
        assert created.status_code == 201, created.text
        saved = created.json()
        assert saved["provider"] == "nextdns" and saved["secret_ref"] == REFERENCE
        padded = _create(client, headers, name="Second DNS", config={"profile_id": "abc124"}, api_key=f" {KEY}")
        assert padded.status_code == 422 and padded.json()["detail"] == SPACED_KEY
        blank = _create(client, headers, name="Third DNS", config={"profile_id": "abc125"}, secret_ref="   ")
        assert blank.status_code == 422 and blank.json()["detail"] == NEED_NAME
        assert KEY not in padded.text and _secrets(app) == []


def test_a_credential_choice_that_is_not_text_is_refused(tmp_path, request):
    """A list or an object where the choice or the action belongs is refused, and nothing is saved."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = live_signin(client)
        listed = _create(client, headers, credential=[])
        acted = _create(client, headers, name="Second DNS", config={"profile_id": "abc124"}, key_action={})
        assert listed.status_code == 422 and acted.status_code == 422
        assert KEY not in listed.text and KEY not in acted.text
        assert _secrets(app) == []


def test_a_deeply_nested_body_is_refused_without_a_server_error(tmp_path, request):
    """A body that is nested past what the parser can walk is the same refusal as other bad text."""
    app, _data = _app(tmp_path, request, "sqlite")
    nested = b"[" * 12000 + b"]" * 12000
    assert len(nested) < 32768
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = live_signin(client)
        refused = client.post("/api/integrations", headers=headers, content=nested)
        assert refused.status_code == 422 and refused.json()["detail"] == UNREADABLE
        assert _secrets(app) == []


def test_a_non_ascii_revision_is_a_conflict_and_writes_nothing(tmp_path, request):
    """A revision of the right length that is not hex is a conflict, not a server error."""
    app, _data = _app(tmp_path, request, "sqlite")
    lookalike = "é" + "a" * 31
    assert len(lookalike) == 32 and not lookalike.isascii()
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        refused = client.put(f"/api/integrations/{saved['id']}", headers=headers, json=_replace(headers, lookalike))
        assert refused.status_code == 409 and refused.json()["detail"] == CONFLICT
        assert OTHER not in refused.text
        kept = _secrets(app, saved["id"])
        assert len(kept) == 1 and kept[0].revision == saved["credential"]["revision"]


def test_keeping_a_stored_key_that_was_removed_asks_for_the_key(tmp_path, request, monkeypatch):
    """After the saved key is gone, keeping a stored key asks for a new one. An unchanged server secret stays."""
    app, _data = _app(tmp_path, request, "sqlite")
    monkeypatch.setenv(REFERENCE, ENV_VALUE)
    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        removed = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
            "name": "Office DNS", "config": {"profile_id": "abc123"}, "secret_ref": "",
            "credential": "stored", "key_action": "remove",
            "expected_secret_revision": saved["credential"]["revision"]})
        assert removed.status_code == 200, removed.text
        again = client.put(f"/api/integrations/{saved['id']}", headers=headers, json={
            "name": "Office DNS", "config": {"profile_id": "abc123"}, "secret_ref": "",
            "credential": "stored", "key_action": "keep"})
        assert again.status_code == 422 and again.json()["detail"] == NEED_KEY
        assert _secrets(app, saved["id"]) == []
        server = client.post("/api/integrations", headers=headers, json={
            "provider": "nextdns", "name": "Server DNS", "config": {"profile_id": "abc124"},
            "secret_ref": REFERENCE})
        assert server.status_code == 201, server.text
        kept = client.put(f"/api/integrations/{server.json()['id']}", headers=headers, json={
            "name": "Server DNS", "config": {"profile_id": "abc124"}, "secret_ref": REFERENCE,
            "credential": "server", "key_action": "keep"})
        assert kept.status_code == 200, kept.text
        assert kept.json()["secret_ref"] == REFERENCE and _secrets(app) == []


def test_saving_a_source_does_the_database_work_off_the_request(tmp_path, request, monkeypatch):
    """The body is read on the request. Preparing the save runs on another thread."""
    import nyctr.source_credential as source_credential

    app, _data = _app(tmp_path, request, "sqlite")
    seen = {"read": [], "prepare": []}
    real_read, real_prepare = source_credential.read_object, source_credential.prepare

    def read_object(raw):
        seen["read"].append(threading.get_ident())
        return real_read(raw)

    def prepare(body, *, creating):
        seen["prepare"].append(threading.get_ident())
        return real_prepare(body, creating=creating)

    monkeypatch.setattr(source_credential, "read_object", read_object)
    monkeypatch.setattr(source_credential, "prepare", prepare)
    with TestClient(app) as client:
        headers = live_signin(client)
        created = _create(client, headers)
        assert created.status_code == 201, created.text
        renamed = client.put(f"/api/integrations/{created.json()['id']}", headers=headers, json={
            "name": "Renamed DNS", "config": {"profile_id": "abc123"}, "secret_ref": "",
            "credential": "stored", "key_action": "keep"})
        assert renamed.status_code == 200, renamed.text
    assert len(seen["read"]) == 2 and len(seen["prepare"]) == 2
    assert seen["read"][0] != seen["prepare"][0] and seen["read"][1] != seen["prepare"][1]


@BOTH
def test_a_lease_taken_over_before_the_check_is_left_in_place(tmp_path, request, kind, monkeypatch):
    """A replace noticed after the lease was taken does not clear a claim that now belongs to someone else."""
    from datetime import UTC, datetime

    app, _data = _app(tmp_path, request, kind)
    import nyctr.collection as collection

    with TestClient(app) as client:
        headers = live_signin(client)
        saved = _create(client, headers).json()
        used, calls = [], []
        real = collection._saved_revision

        def steal_on_the_check(db, integration_id):
            calls.append(1)
            if len(calls) < 2:
                return real(db, integration_id)
            with app.state.session_factory() as other:
                row = other.get(Integration, saved["id"])
                row.status = "syncing"
                row.sync_holder = "intruder"
                row.sync_started_at = datetime(2001, 1, 1, tzinfo=UTC)
                row.sync_heartbeat = row.sync_started_at
                other.commit()
            return "not-the-revision-read-before-the-lease"

        async def collect(provider, integration_id, config, api_key, **_kwargs):
            used.append(api_key)
            return Snapshot()

        monkeypatch.setattr(collection, "_saved_revision", steal_on_the_check)
        monkeypatch.setattr("nyctr.integrations.collect", collect)
        snapshot, error = asyncio.run(collect_integration(
            app.state.session_factory, app.state.settings, saved["id"], "person"))
        with app.state.session_factory() as db:
            row = db.get(Integration, saved["id"])
            holder, started, status = row.sync_holder, row.sync_started_at, row.status
        assert used == [] and snapshot is None and error == "replaced"
        assert holder == "intruder" and started.year == 2001 and status == "syncing"
        assert KEY not in used


def test_an_empty_key_and_a_key_with_a_space_are_refused_in_their_own_words():
    """Each refusal says what is wrong, and never repeats the value."""
    from fastapi import HTTPException

    from nyctr import model_credential, source_credential

    for module in (source_credential, model_credential):
        for value, expected in (("", module.EMPTY_KEY), ("two words", module.SPACED_KEY),
                                ("tab\there", module.SPACED_KEY), ("\u00e9clair", module.NOT_A_KEY),
                                (7, module.NOT_A_KEY)):
            with pytest.raises(HTTPException) as refused:
                module._typed_key(value)
            assert refused.value.status_code == 422 and refused.value.detail == expected
            assert "two words" not in refused.value.detail
    assert source_credential.EMPTY_KEY == "Not saved. Type the key."
    assert source_credential.SPACED_KEY == "Not saved. A key has no spaces in it."


def test_a_source_refuses_an_empty_key_and_a_key_with_a_space_in_their_own_words(tmp_path, request):
    """Both are refused over HTTP with their own sentence, nothing is echoed and nothing is saved."""
    app, _data = _app(tmp_path, request, "sqlite")
    with TestClient(app) as client:
        headers = live_signin(client)
        empty = _create(client, headers, api_key="")
        assert empty.status_code == 422 and empty.json()["detail"] == EMPTY_KEY
        spaced = _create(client, headers, api_key="two words")
        assert spaced.status_code == 422 and spaced.json()["detail"] == SPACED_KEY
        assert "two words" not in spaced.text and _secrets(app) == []
        assert client.get("/api/integrations", headers=headers).json() == []
