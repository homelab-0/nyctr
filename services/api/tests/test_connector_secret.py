"""One reader for a connector's server credential, and nowhere else."""

import ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from nyctr import access
from nyctr.connector_secret import connector_secret

ROOT = Path(__file__).resolve().parents[1] / "nyctr"
RESOLVER = "connector_secret.py"
PREFIX = "NYCTR_CONNECTOR_SECRET_"
# These read a different prefix. The field on their record is also called secret_ref.
OTHER_PREFIXES = {"model.py", "notices.py"}
READERS = ("access.py", "collection.py", "diagnostics.py", "guests.py", "presence.py")
ENV_READ = re.compile(r"\bos\.environ\b|\bos\.getenv\b|(?<![\w.])getenv\s*\(")


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def _env_key(node: ast.AST) -> str | None:
    """The key expression of one environment read, when this node is one."""
    if (
        isinstance(node, ast.Call)
        and _dotted(node.func)
        in {
            "os.environ.get",
            "os.getenv",
            "environ.get",
            "getenv",
        }
        and node.args
    ):
        return ast.unparse(node.args[0])
    if isinstance(node, ast.Subscript) and _dotted(node.value) in {"os.environ", "environ"}:
        return ast.unparse(node.slice)
    return None


def test_connector_secret_returns_only_a_matching_name(monkeypatch):
    """The value under a connector secret name comes back as the environment holds it.

    An empty value stays empty, so a caller can still treat empty as missing.
    A newline stays in the value, so the connection test can still refuse it.
    A name that does not match, or a name that is unset, is None, and the
    other variable is not read.
    """
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "fabricated-key")
    monkeypatch.setenv("OTHER_SECRET", "fabricated-other")
    source = SimpleNamespace(secret_ref="NYCTR_CONNECTOR_SECRET_OFFICE")
    assert connector_secret(source) == "fabricated-key"
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "")
    assert connector_secret(source) == ""
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "bad\r\ncredential")
    assert connector_secret(source) == "bad\r\ncredential"
    monkeypatch.delenv("NYCTR_CONNECTOR_SECRET_OFFICE")
    assert connector_secret(source) is None
    refused = (
        "OTHER_SECRET",
        "",
        "NYCTR_CONNECTOR_SECRET_",
        "NYCTR_CONNECTOR_SECRET_office",
        "NYCTR_CONNECTOR_SECRET_" + "A" * 101,
        None,
    )
    for name in refused:
        if isinstance(name, str) and name:
            monkeypatch.setenv(name, "fabricated-key")
        assert connector_secret(SimpleNamespace(secret_ref=name)) is None
    long_name = "NYCTR_CONNECTOR_SECRET_" + "A" * 100
    monkeypatch.setenv(long_name, "fabricated-key")
    assert connector_secret(SimpleNamespace(secret_ref=long_name)) == "fabricated-key"


def test_access_treats_an_empty_connector_secret_as_missing(monkeypatch):
    """Opening access still sees an empty server value as no credential."""
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "")
    assert access._secret(SimpleNamespace(secret_ref="NYCTR_CONNECTOR_SECRET_OFFICE")) is None
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "fabricated-key")
    assert access._secret(SimpleNamespace(secret_ref="NYCTR_CONNECTOR_SECRET_OFFICE")) == "fabricated-key"


@pytest.mark.parametrize("name", READERS)
def test_the_five_readers_ask_the_resolver(name):
    assert "connector_secret(" in (ROOT / name).read_text()


def test_only_the_resolver_reads_a_connector_secret_from_the_environment():
    """Any other module that reads NYCTR_CONNECTOR_SECRET_ from the environment fails here.

    Mentioning the name, in a validation pattern or in a sentence, is fine.
    Reading the value is not. Model and notice credentials use other prefixes
    and stay in their own modules. This is a tripwire, not a proof: a name
    built from pieces, or an environment read under an unusual alias, can
    get past it.
    """
    offenders = []
    for path in sorted(ROOT.rglob("*.py")):
        relative = path.relative_to(ROOT).as_posix()
        if path.name == RESOLVER:
            continue
        text = path.read_text()
        reads = False
        for node in ast.walk(ast.parse(text)):
            key = _env_key(node)
            if key is None:
                continue
            reads = True
            if PREFIX in key or ("secret_ref" in key and path.name not in OTHER_PREFIXES):
                offenders.append(f"{relative}:{node.lineno}: {key}")
        if PREFIX in text and (reads or ENV_READ.search(text)):
            offenders.append(f"{relative}: mentions {PREFIX} and reads the environment")
    assert offenders == []
    resolver = (ROOT / RESOLVER).read_text()
    assert PREFIX in resolver and ENV_READ.search(resolver)
