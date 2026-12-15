"""A request that cannot be read returns one sentence and never its body."""

import logging

CANARY = "fabricated-canary-SECRET-STORE-9f3a"


def test_a_request_that_cannot_be_read_never_echoes_or_logs_its_body(client, member_headers, caplog):
    caplog.set_level(logging.DEBUG)
    login = client.post("/api/auth/login", json={"email": "a@example.com", "password": CANARY, "extra": CANARY})
    asked = client.post("/api/requests", headers=member_headers, json={
        "block_id": "block-gallery", "reason": CANARY, "duration_minutes": 10000})
    for response in (login, asked):
        assert response.status_code == 422
        assert response.json() == {"detail": "That request could not be read."}
        assert CANARY not in response.text
        assert "input" not in response.text
        assert "ctx" not in response.text
    assert CANARY not in caplog.text
