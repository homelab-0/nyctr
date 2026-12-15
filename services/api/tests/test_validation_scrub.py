"""A request that cannot be read returns one sentence and never its body."""

import logging

CANARY = "fabricated-canary-SECRET-STORE-9f3a"
UNREADABLE = "That request could not be read."
THREAT = "A threat-feed block cannot be opened for longer than an advertising or tracker block"
BLOCK = "That block id is not valid."
UNIQUE = "Provide unique user identifiers"


def _hidden(response):
    assert response.status_code == 422
    assert CANARY not in response.text
    assert "input" not in response.text
    assert "ctx" not in response.text
    assert "\x00" not in response.text
    return response.json()


def test_a_request_that_cannot_be_read_never_echoes_or_logs_its_body(client, member_headers, caplog):
    caplog.set_level(logging.DEBUG)
    login = client.post("/api/auth/login", json={"email": "a@example.com", "password": CANARY, "extra": CANARY})
    asked = client.post("/api/requests", headers=member_headers, json={
        "block_id": "block-gallery", "reason": CANARY, "duration_minutes": 10000})
    raw = client.post("/api/requests", headers={**member_headers, "content-type": "application/json"},
                      content=CANARY.encode())
    for response in (login, asked, raw):
        assert _hidden(response) == {"detail": UNREADABLE}
    assert CANARY not in caplog.text


def test_query_path_and_header_failures_stay_hidden(client, admin_headers, caplog):
    """A value in the query, the path, a header or the body is not repeated when the request fails."""
    caplog.set_level(logging.DEBUG)
    query = client.get("/api/graph", headers={**admin_headers, "X-Canary": CANARY}, params={"depth": CANARY})
    path = client.post(f"/api/requests/{CANARY}/review", headers=admin_headers,
                       json={"decision": "nope", "note": CANARY})
    header = client.post("/api/auth/login", headers={"content-type": f"text/plain; note={CANARY}", "X-Canary": CANARY},
                         content=CANARY.encode())
    body = client.post("/api/requests", headers={**admin_headers, "X-Canary": CANARY},
                       json={"block_id": CANARY, "reason": "no", "duration_minutes": 1})
    for response in (query, path, header, body):
        assert _hidden(response) == {"detail": UNREADABLE}
    server = "\n".join(record.getMessage() for record in caplog.records if record.name != "httpx")
    assert CANARY not in server


def test_our_own_fixed_sentences_are_shown_without_the_value(client, admin_headers, caplog):
    """A check we wrote is shown again. A value carried with it, or beside it, is not."""
    caplog.set_level(logging.DEBUG)
    threat = client.put("/api/rules/access", headers=admin_headers, json={
        "enabled": True, "ad_tracker": {"mode": "off", "max_minutes": 30},
        "threat_feed": {"mode": "off", "max_minutes": 60}})
    block = client.post("/api/analyses", headers=admin_headers,
                        json={"name": "example.test", "block_id": "bad\x00" + CANARY})
    unique = client.put("/api/devices/laptop-jamie/assignment", headers=admin_headers,
                        json={"classification": "shared", "user_ids": [CANARY, CANARY]})
    mixed = client.put("/api/rules/access", headers=admin_headers, json={
        "enabled": True, "ad_tracker": {"max_minutes": 30}, "threat_feed": {"max_minutes": 60}, "note": CANARY})
    assert _hidden(threat) == {"detail": THREAT}
    assert _hidden(block) == {"detail": BLOCK}
    assert _hidden(unique) == {"detail": UNIQUE}
    assert _hidden(mixed) == {"detail": UNREADABLE}
    assert CANARY not in caplog.text
