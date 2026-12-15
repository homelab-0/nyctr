"""A saved connector key is read through the store. Nothing here can type one in."""

import asyncio
import logging
from pathlib import Path

import pytest
from conftest import live_app, live_signin, seed_live_member
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from nyctr.access import _secret, end_lease
from nyctr.assistant import evidence_pack
from nyctr.guests import _target
from nyctr.integrations import IntegrationError, Snapshot
from nyctr.models import Integration, Lease, Resource, Secret, Setting, utcnow
from nyctr.presence import _holders
from nyctr.secret_store import LOCKED, UNUSABLE, key_path, put
from nyctr.source_credential import binding_for

CANARY = "fabricated-canary-SOURCE-KEY-7c2e"
ENV_VALUE = "fabricated-server-secret-value"
DNS = {"profile_id": "abc123"}
UNIFI = {"base_url": "https://unifi.example/proxy/network/integration"}


def _save(app, integration_id, provider, config, value):
    with app.state.session_factory() as db:
        put(db, app.state.settings, owner_kind="integration", owner_id=integration_id, field="api_key",
            binding=binding_for(provider, config), value=value, actor="person")
        db.commit()


def _stub(monkeypatch):
    seen = []

    async def collect(_provider, _integration_id, _config, api_key, **_extra):
        seen.append(api_key)
        return Snapshot()

    monkeypatch.setattr("nyctr.integrations.collect", collect)
    return seen


def _lock(app):
    Path(key_path(app.state.settings)).write_bytes(b"not a key file\n")


def _office(client, headers):
    rows = client.get("/api/integrations", headers=headers).json()
    return next(row for row in rows if row["name"] == "Office DNS")


def test_a_saved_key_is_what_gets_sent_and_it_is_nowhere_else(tmp_path, monkeypatch, caplog):
    """Collection is given the saved key, not the server secret, and no answer repeats the key."""
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_DNS", ENV_VALUE)
    app = live_app(tmp_path)
    seen = _stub(monkeypatch)
    with TestClient(app) as client:
        seed_live_member(app)
        _save(app, "dns", "nextdns", DNS, CANARY)
        headers = live_signin(client)
        synced = client.post("/api/integrations/dns/sync", headers=headers)
        assert synced.status_code == 200, synced.text
        assert seen == [CANARY]
        office = _office(client, headers)
        assert set(office["credential"]) == {"source", "saved", "saved_at", "saved_by", "revision", "problem"}
        assert office["credential"]["source"] == "stored"
        assert office["credential"]["saved"] is True
        assert office["credential"]["saved_by"] == "person"
        assert office["credential"]["problem"] is None
        assert office["secret_ref"] == "NYCTR_CONNECTOR_SECRET_DNS"
        diagnosed = client.post("/api/integrations/dns/diagnostics", headers=headers)
        assert diagnosed.status_code == 200, diagnosed.text
        with app.state.session_factory() as db:
            pack, _refs = evidence_pack(db, app.state.settings)
            token = db.scalar(select(Secret)).token
        dns = next(item for item in pack["sources"] if item["name"] == "Office DNS")
        assert dns["has_a_working_credential"] == "yes"
        listed = client.get("/api/integrations", headers=headers).text
        leaked = (synced.text, listed, diagnosed.text, client.get("/api/audit", headers=headers).text,
                  client.get("/api/attention", headers=headers).text, str(pack), caplog.text, token)
        assert all(CANARY not in text and ENV_VALUE not in text for text in leaked)


def test_a_locked_store_refuses_every_reader_and_does_not_fall_back(tmp_path, monkeypatch):
    """A locked key is refused in plain words. The server secret is not used in its place."""
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_DNS", ENV_VALUE)
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_UNIFI", ENV_VALUE)
    app = live_app(tmp_path)
    seen = _stub(monkeypatch)
    called = []

    def run(*_args, **_kwargs):
        called.append(_args)
        return []

    monkeypatch.setattr("nyctr.presence.from_thread.run", run)
    with TestClient(app) as client:
        seed_live_member(app)
        _save(app, "dns", "nextdns", DNS, CANARY)
        _save(app, "unifi", "unifi_network", UNIFI, CANARY)
        with app.state.session_factory() as db:
            db.add(Resource(id="dns:site:office", integration_id="dns", name="Office", kind="site",
                            provider="nextdns", source_id="office", site_id=None, observed_at=utcnow(),
                            evidence_kind="configured", attributes={}))
            db.commit()
        _lock(app)
        headers = live_signin(client)
        assert _office(client, headers)["credential"]["problem"] == LOCKED
        synced = client.post("/api/integrations/dns/sync", headers=headers)
        assert synced.status_code == 409 and synced.json()["detail"] == LOCKED
        assert seen == [] and ENV_VALUE not in synced.text and CANARY not in synced.text
        with app.state.session_factory() as db:
            dns = db.get(Integration, "dns")
            unifi = db.get(Integration, "unifi")
            with pytest.raises(IntegrationError) as refused:
                _secret(dns, db)
            assert str(refused.value) == LOCKED and refused.value.category == "secret"
            with pytest.raises(HTTPException) as guest:
                _target(db, dns)
            assert guest.value.status_code == 409 and guest.value.detail == LOCKED
            _holders(db, unifi, None, "10.0.0.9", utcnow())
        assert called == []


def test_changing_where_the_source_reads_leaves_the_saved_key_unusable(tmp_path, monkeypatch):
    """A key bound to one address is not sent after that address changes, and it works again when put back."""
    app = live_app(tmp_path)
    seen = _stub(monkeypatch)
    with TestClient(app) as client:
        seed_live_member(app)
        _save(app, "dns", "nextdns", DNS, CANARY)
        with app.state.session_factory() as db:
            db.get(Integration, "dns").config = {"profile_id": "def456"}
            db.commit()
        headers = live_signin(client)
        assert _office(client, headers)["credential"]["problem"] == UNUSABLE
        synced = client.post("/api/integrations/dns/sync", headers=headers)
        assert synced.status_code == 409 and synced.json()["detail"] == UNUSABLE
        assert seen == [] and CANARY not in synced.text
        with app.state.session_factory() as db:
            db.get(Integration, "dns").config = dict(DNS)
            db.commit()
        assert _office(client, headers)["credential"]["problem"] is None
        again = client.post("/api/integrations/dns/sync", headers=headers)
        assert again.status_code == 200, again.text
        assert seen == [CANARY] and CANARY not in again.text


def test_a_server_secret_still_collects_when_nothing_is_saved(tmp_path, monkeypatch):
    """No saved key means the server secret, including when the key file cannot be opened."""
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_DNS", ENV_VALUE)
    app = live_app(tmp_path)
    seen = _stub(monkeypatch)
    with TestClient(app) as client:
        seed_live_member(app)
        _lock(app)
        headers = live_signin(client)
        office = _office(client, headers)
        assert office["credential"] == {"source": "server", "saved": False, "saved_at": None, "saved_by": None,
                                        "revision": None, "problem": None}
        synced = client.post("/api/integrations/dns/sync", headers=headers)
        assert synced.status_code == 200, synced.text
        assert seen == [ENV_VALUE] and ENV_VALUE not in synced.text
        with app.state.session_factory() as db:
            pack, _refs = evidence_pack(db, app.state.settings)
        dns = next(item for item in pack["sources"] if item["name"] == "Office DNS")
        assert dns["has_a_working_credential"] == "yes" and ENV_VALUE not in str(pack)


def test_ending_a_lease_records_a_locked_key_and_releases_the_claim(tmp_path, monkeypatch):
    """A locked saved key refuses the ending, records that sentence, and does not leave the claim held."""
    app = live_app(tmp_path)
    calls = []
    monkeypatch.setattr("nyctr.integrations.core.make_http_client", lambda key: calls.append(key))
    with TestClient(app):
        seed_live_member(app)
        _save(app, "dns", "nextdns", DNS, CANARY)
        with app.state.session_factory() as db:
            lease = Lease(integration_id="dns", domain="gallery.example", execution="applied", owned=True)
            db.add(lease)
            db.commit()
            lease_id = lease.id
        _lock(app)

        async def scenario():
            with app.state.session_factory() as db:
                result = await end_lease(db, app.state.settings, db.get(Lease, lease_id), "expired")
                db.commit()
                return result

        assert asyncio.run(scenario()) is False
        with app.state.session_factory() as db:
            row = db.get(Lease, lease_id)
            assert row.status == "active" and row.last_error == LOCKED
            assert list(db.scalars(select(Setting.key).where(Setting.key.startswith("ending:")))) == []
        assert calls == []
