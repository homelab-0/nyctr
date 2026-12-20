"""Sentences an administrator reads: refusals in the form's own words, every audit action worded, gaps that agree."""

import ast
import ipaddress
import re
import ssl
from pathlib import Path

import httpx
import pytest
from test_collection import live_client

from nyctr import diagnostics, worker
from nyctr.integrations import IntegrationError, core, registry, validate_config
from nyctr.integrations.core import GAP_CAUSES, describe_gaps

API = Path(__file__).resolve().parents[1] / "nyctr"
ACTIVITY = Path(__file__).resolve().parents[3] / "apps" / "web" / "src" / "pages" / "Activity.tsx"
ALLOWED = "allowed.example.net,second.example.net"
# What a setting is called in storage or in the server's environment, never on the form.
RAW = re.compile(r"NYCTR|allowlist|\b[a-z]+_[a-z_]+\b")
WRONG = {
    "nextdns": [{"profile_id": "not-hex"}, {"profile_id": "abc123", "lookback_hours": 500},
                {"profile_id": "abc123", "api_key": "x"}],
    "pihole": [{"base_url": "https://elsewhere.example.org"}, {"base_url": "http://allowed.example.net"},
               {"base_url": "https://allowed.example.net/admin"}, {"base_url": "https://localhost"},
               {"base_url": "https://allowed.example.net", "lookback_hours": 0}, {"base_url": "https://127.0.0.1"},
               {"base_url": "https://allowed.example.net", "api_key": "x"}, {"base_url": 7}],
    "proxmox": [{"base_url": "https://elsewhere.example.org:8006"}, {"base_url": "https://allowed.example.net/x"},
                {"base_url": "https://allowed.example.net", "node": "x"}],
    "unifi_network": [{"base_url": "https://elsewhere.example.org/proxy/network/integration"},
                      {"base_url": "https://allowed.example.net/wrong"},
                      {"base_url": "https://allowed.example.net/proxy/network/integration", "site_id": "a b"},
                      {"base_url": "https://allowed.example.net/proxy/network/integration", "zone": "x"}],
}


@pytest.mark.parametrize("provider, config", [(name, config) for name, rows in WRONG.items() for config in rows])
def test_a_refused_setting_is_named_by_its_label_on_the_form(monkeypatch, provider, config):
    """No storage key, variable name, address or allowed host is repeated; a label from the form is."""
    monkeypatch.setenv("NYCTR_CONNECTOR_HOSTS", ALLOWED)
    with pytest.raises(IntegrationError) as refused:
        validate_config(provider, config)
    text = str(refused.value)
    assert not RAW.search(text), text
    assert any(field.label in text for field in registry.get(provider).fields), text
    for value in ("elsewhere.example.org", "allowed.example.net", "second.example.net"):
        assert value not in text


@pytest.mark.parametrize("address, said", [
    ("https:///proxy/network/integration", "is not an address Nyctr can read"),
    ("https://allowed.example.net:0/proxy/network/integration", "is not an address Nyctr can read"),
    ("https://allowed.example.net/" + "x" * 2048, "is too long"),
    ("https://allowed.example.net/v1/connector/consoles/abc/proxy/network/integration", "reached through the cloud"),
    ("http://allowed.example.net/proxy/network/integration", "must start with https://"),
])
def test_a_refused_address_is_told_what_is_wrong_with_it(monkeypatch, address, said):
    """No sentence asks for something the address already does, or lists mistakes it does not hold."""
    monkeypatch.setenv("NYCTR_CONNECTOR_HOSTS", ALLOWED)
    with pytest.raises(IntegrationError) as refused:
        validate_config("unifi_network", {"base_url": address})
    assert said in str(refused.value) and not RAW.search(str(refused.value))


def test_a_new_source_is_refused_in_the_same_words_as_an_edit(tmp_path, monkeypatch):
    """Saving answers with the integration's sentence and repeats no address, secret name or server setting."""
    monkeypatch.setenv("NYCTR_CONNECTOR_HOSTS", ALLOWED)
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_RESOLVER", "CREATE_SECRET_SENTINEL")
    with live_client(tmp_path) as client:
        logged = client.post("/api/auth/login", json={"email": "owner@example.net",
                                                      "password": "secure password for tests"})
        headers = {"X-CSRF-Token": logged.json()["csrf_token"]}
        body = {"provider": "pihole", "name": "Resolver", "secret_ref": "NYCTR_CONNECTOR_SECRET_RESOLVER",
                "config": {"base_url": "https://elsewhere.example.org"}}
        response = client.post("/api/integrations", headers=headers, json=body)
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert detail.startswith("Not saved. Pi-hole address names a server Nyctr is not yet allowed to connect to.")
        assert "Check it for a typing mistake first. Only whoever runs the Nyctr server can change which" in detail
        assert not RAW.search(detail)
        for value in ("elsewhere.example.org", *ALLOWED.split(","), body["secret_ref"], "CREATE_SECRET_SENTINEL"):
            assert value not in response.text
        hours = client.post("/api/integrations", headers=headers, json={
            **body, "config": {"base_url": "https://allowed.example.net", "lookback_hours": 500}})
        assert hours.json()["detail"] == ("Not saved. Hours of blocked lookups to read must be a whole number "
                                          "between 1 and 72.")
        assert client.get("/api/integrations").json() == []


def test_every_audit_action_the_server_writes_has_a_sentence_on_the_activity_page():
    """Walk every `audit(...)` call in the server; a new action without wording on the page fails here."""
    source = "\n".join(path.read_text() for path in sorted(API.rglob("*.py")))
    calls = re.findall(r"\baudit\(\s*db,[^,]+,\s*([^,)]+)", source)
    written = {call.strip('"') for call in calls if re.fullmatch(r'"[a-z_.]+"', call)}
    # Saved-key changes stage their rows through `_record`, so those are walked as well.
    written |= set(re.findall(r'\b_record\(\s*db,[^,]+,\s*"([a-z_.]+)"', source))
    built = sorted(call for call in calls if not re.fullmatch(r'"[a-z_.]+"', call) and call != "action: str")
    # The two names built at run time, spelled out here; a third fails until it is added.
    assert built == ['"access." + body.decision', 'f"guest.{action}"', 'f"guest.{action}"']
    written |= {f"access.{decision}" for decision in ("reviewed", "denied", "approved")}
    written |= {f"guest.{action}" for action in ("cut", "restore", "lock", "admit")}
    assert len(written) > 30
    worded = set(re.findall(r"^  '([a-z_]+\.[a-z_]+)':", ACTIVITY.read_text(), re.M))
    assert written - worded == set()


def test_every_reason_code_the_server_records_has_a_sentence_on_the_activity_page():
    """Walk every place a reason is given as a code; one with no wording on the page fails here."""
    source = "\n".join(path.read_text() for path in sorted(API.rglob("*.py")))
    given = re.findall(r"\bend_lease\(\s*db,[^,]+,[^,]+,\s*([^,)]+)", source)
    given += re.findall(r"\b_stop_retries\(\s*db,[^,]+,\s*([^,)]+)", source)
    given += re.findall(r"""\breason=("[^"]*"|[^,)\s]+)""", source)
    codes = {text.strip('"') for text in given if re.fullmatch(r'"[a-z_]+"', text)}
    # Anything else is a sentence a person or a rule wrote, or, for `error`, a code in worker.ENDED.
    names = sorted({text for text in given if not text.startswith('"')})
    assert names == ["body.reason", "error", "reason", "reason: str", "reason[:200]", "reason[:500]"]
    codes |= worker.ENDED
    assert {"expired", "revoked", "removed_by_hand", "schedule_off", "secret", "secret_ref"} <= codes
    reasons = re.search(r"^const REASONS: [^=]+= \{\n(.*?)^\};", ACTIVITY.read_text(), re.M | re.S).group(1)
    assert codes - set(re.findall(r"^  ([a-z_]+): '", reasons, re.M)) == set()


def test_a_gap_text_never_states_a_cause_the_sentence_beside_it_may_contradict():
    """Why a read was not made is said once, by the cause sentence; the integration says only what is missing."""
    for provider in registry.providers().values():
        for code, (_title, text) in provider.gap_notes.items():
            assert not re.search(r"refused|not available|unusable|failed|this key|error", text, re.I), (code, text)
            for cause, sentence in GAP_CAUSES.items():
                assert describe_gaps(provider.gap_notes, {code: [cause]})[0][2] == f"{text} {sentence}"


def _texts(node):
    """The fixed words of an expression: a string, each side of a join or a choice, an f-string without its values."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return ["{}".join(part.value for part in node.values if isinstance(part, ast.Constant))]
    if isinstance(node, ast.BinOp):
        return _texts(node.left) + _texts(node.right)
    if isinstance(node, ast.IfExp):
        return _texts(node.body) + _texts(node.orelse)
    if isinstance(node, (ast.Tuple, ast.List)):
        return [text for item in node.elts for text in _texts(item)]
    return []


def _answers():
    """Every sentence a refusal or failure is raised with, and every line a connection test can show.

    Read from the parsed server, so a sentence's second line, one raised through a subclass of the
    integration error and a summary first held in a variable are all found.
    """
    trees = {path: ast.parse(path.read_text()) for path in sorted(API.rglob("*.py"))}
    classes = [node for tree in trees.values() for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]
    raised = {"IntegrationError", "HTTPException"}
    while True:  # Subclasses, and theirs.
        more = {node.name for node in classes if {getattr(base, "id", "") for base in node.bases} & raised}
        if more <= raised:
            break
        raised |= more
    said = []
    for path, tree in trees.items():
        checks = path.name == "diagnostics.py"  # Summaries and what to do, however they reach the answer.
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                # A subclass that words its own sentence hands it to `super().__init__`.
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                if checks or name in raised or name == "__init__":
                    said += [text for part in (*node.args, *(key.value for key in node.keywords))
                             for text in _texts(part)]
            elif checks and isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                said += _texts(node.value)
    # Picked by what went wrong, so no call names them: no answer in time, a failed connection, a certificate.
    return said + list(core.TRANSPORT_FAILURES.values())


def test_only_a_certificate_failure_points_at_the_certificate():
    """No answer in time and a connection that failed or dropped have sentences of their own."""
    slow, dropped = httpx.ReadTimeout("slow"), httpx.RemoteProtocolError("dropped")
    refused, untrusted = httpx.ConnectError("down"), httpx.ConnectError("tls")
    untrusted.__cause__ = ssl.SSLCertVerificationError("fabricated")
    said = {name: core.TRANSPORT_FAILURES[core._transport_category(error)]
            for name, error in {"slow": slow, "dropped": dropped, "refused": refused, "untrusted": untrusted}.items()}
    assert said["slow"] == "The source did not answer in time. Check that it is running and can be reached."
    assert said["dropped"] == said["refused"] == ("The connection to the source failed or was dropped before it "
                                                  "answered. Check its address and that it can be reached.")
    assert "certificate" in said["untrusted"] and said["untrusted"].startswith("Could not securely connect")
    assert not any("certificate" in said[name] or "securely" in said[name] for name in ("slow", "dropped", "refused"))


def test_no_sentence_the_server_answers_with_says_provider_or_sync():
    """Refusals, failures and connection-test lines say source and collect. Sign-in keeps "identity provider"."""
    said = [text for text in _answers() if " " in text]
    said += [text for pair in diagnostics._FAILURES.values() for text in pair] + list(diagnostics._CHECK_LABELS.values())
    assert len(set(said)) > 190
    assert sorted({text for text in said if re.search(
        r"\bprovider|\bsync", re.sub(r"identity.provider", "", text, flags=re.I), re.I)}) == []


def test_a_request_limit_is_told_in_the_pages_own_words():
    """Whether Nyctr held a request back or the source turned one away, the sentence says source and collect."""
    core = (API / "integrations" / "core.py").read_text()
    raised = re.findall(r'IntegrationError\("([^"]+)",\s*category="rate_limit"', core)
    assert raised == ["The source's request limit is in use. Try again shortly.",
                      "The source's request limit was reached. Try collecting again later."]
    for text in (*raised, *diagnostics._FAILURES["rate_limit"]):
        assert "request limit" in text or text.startswith("Try again shortly.")
        assert not re.search(r"provider|sync|rate.limit|integration scope|frequency", text, re.I), text


HOUSEHOLD = re.compile(
    r"\b(home|house(hold)?|famil(y|ies)|kids?|child(ren)?|parents?|mum|dad|movie|laundry|kitchen|bedroom|basement"
    r"|upstairs|downstairs|garage|garden|weekend|part(y|ies)|front door|recipes?|photos?|media)\b|milkyway", re.I)
# The DNS product's own name for one of its categories, kept as the product writes it.
PRODUCT_WORDS = ("Parental Control: streaming",)
SHOWN = ("/api/integrations", "/api/resources", "/api/blocks", "/api/requests", "/api/leases", "/api/suggestions",
         "/api/guests", "/api/findings", "/api/users", "/api/devices", "/api/attention", "/api/overview")


def _words(value, key="", keyed=False):
    """Every text a page could show from a response: values only, and never an id or a reference to one."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _words(item, name, keyed)
    elif isinstance(value, list):
        for item in value:
            yield from _words(item, key, keyed)
    elif isinstance(value, str) and not re.search(r"(^|_)ids?$|^(uplink|source|target|email|href|link)$", key):
        yield (key, value) if keyed else value


def test_the_demo_names_no_real_installation_and_uses_no_home_wording(client, admin_headers):
    """Nothing the demo shows reads as a household: names, reasons, passes, findings and what needs attention."""
    names = {row["name"] for row in client.get("/api/integrations").json()}
    assert {"Northgate UniFi Network", "Office DNS on NextDNS"} <= names
    shown = [text for path in SHOWN for text in _words(client.get(path).json())]
    assert len(shown) > 400
    for word in PRODUCT_WORDS:
        shown = [text.replace(word, "") for text in shown]
    assert sorted({text for text in shown if HOUSEHOLD.search(text)}) == []
    surnames = [row["name"].split()[-1] for row in client.get("/api/users").json()]
    assert len(set(surnames)) == len(surnames), "people who share a surname read as one family"


# Names nobody can register: the endings kept for examples and tests.
RESERVED = (".example", ".test", ".invalid", ".localhost")
HOST = re.compile(r"(?<![\w@.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w-])")
# The address ranges kept for documentation, and the hardware addresses kept for it.
DOCUMENTED = [ipaddress.ip_network(block) for block in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ADDRESS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HARDWARE = re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)


def test_the_demo_shows_no_real_host_name_address_or_hardware_address(client, admin_headers):
    """Every host name ends in a reserved name, and every address is from a block kept for documentation."""
    seeded = [node.value for node in ast.walk(ast.parse((API / "seed.py").read_text()))
              if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    # An audit action and a capability are codes with a dot, worded by the page and never shown as stored.
    shown = [text for path in (*SHOWN, "/api/graph", "/api/audit")
             for key, text in _words(client.get(path).json(), keyed=True) if key not in {"action", "provides"}]
    assert len(seeded) > 400 and len(shown) > 800
    products = [provider.name for provider in registry.providers().values()]
    hosts, addresses, hardware = set(), set(), set()
    for text in (*seeded, *shown):
        for product in products:  # an integration's own product may be written with a dot
            text = text.replace(product, "")
        hosts |= {host for host in HOST.findall(text) if not host.endswith(RESERVED)}
        addresses |= {found for found in ADDRESS.findall(text)
                      if not any(ipaddress.ip_address(found) in block for block in DOCUMENTED)}
        hardware |= {found for found in HARDWARE.findall(text) if not found.lower().startswith("00:00:5e:00:53:")}
    assert (sorted(hosts), sorted(addresses), sorted(hardware)) == ([], [], [])
    assert any(HOST.search(text) for text in shown) and any(ADDRESS.search(text) for text in shown)
