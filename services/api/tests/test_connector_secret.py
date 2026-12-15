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


# Each module here reads the process environment. A new reader has to be named, with a reason.
ENVIRONMENT_READERS = {
    "config.py": "Settings loads NYCTR_ names through its env_prefix.",
    "connector_secret.py": "The one reader for a connector credential.",
    "integrations/core.py": "Connector host names and the CA bundle come from the environment.",
    "main.py": "Starting the app with Settings() and no arguments reads the environment.",
    "model.py": "A model credential is the environment value named by the connection.",
    "notices.py": "A notice signing secret is the environment value named on the record.",
}
_ENV_ATTRS = frozenset({"environ", "environb", "getenv", "getenvb"})


def _text(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _imports_config_settings(node):
    """True for `from nyctr.config import Settings`, including `from .config` inside the package."""
    return isinstance(node, ast.ImportFrom) and (
        node.module == "nyctr.config" or (node.level >= 1 and node.module == "config")
    )


def _imports_config_module(node):
    """True for `from nyctr import config` and `from . import config`."""
    if not isinstance(node, ast.ImportFrom):
        return False
    return node.module == "nyctr" or (node.level >= 1 and node.module is None)


def _reads_environment(source):
    """True when source reads the process environment, including through an alias."""
    tree = ast.parse(source)
    modules, importlib_names, importer_names = set(), set(), set()
    settings_names, config_modules = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "os":
                    modules.add(bound)
                elif alias.name == "importlib":
                    importlib_names.add(bound)
                elif alias.name == "nyctr.config":
                    config_modules.add(bound)
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            if any(alias.name == "*" for alias in node.names):
                return True
            for alias in node.names:
                if alias.name in _ENV_ATTRS:
                    return True
        elif isinstance(node, ast.ImportFrom) and node.module == "importlib":
            for alias in node.names:
                if alias.name == "import_module":
                    importer_names.add(alias.asname or alias.name)
        elif _imports_config_settings(node):
            for alias in node.names:
                if alias.name == "Settings":
                    settings_names.add(alias.asname or alias.name)
        elif _imports_config_module(node):
            for alias in node.names:
                if alias.name == "config":
                    config_modules.add(alias.asname or alias.name)

    def os_module(node):
        if isinstance(node, ast.Name) and node.id in modules:
            return True
        if not isinstance(node, ast.Call) or not node.args or _text(node.args[0]) != "os":
            return False
        func = node.func
        if isinstance(func, ast.Name) and (func.id == "__import__" or func.id in importer_names):
            return True
        return isinstance(func, ast.Attribute) and func.attr == "import_module" and isinstance(func.value, ast.Name) \
            and func.value.id in importlib_names

    assignments = []
    for node in ast.walk(tree):
        targets, value = [], None
        if isinstance(node, ast.Assign):
            targets = [item for item in node.targets if isinstance(item, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets, value = [node.target], node.value
        if targets and value is not None:
            assignments.append((targets, value))
    # ast.walk is breadth-first, so a copy can be visited before the name it copies.
    changed = True
    while changed:
        changed = False
        for targets, value in assignments:
            groups = []
            if os_module(value) or (isinstance(value, ast.Name) and value.id in modules):
                groups.append(modules)
            if isinstance(value, ast.Name) and value.id in settings_names:
                groups.append(settings_names)
            if isinstance(value, ast.Name) and value.id in config_modules:
                groups.append(config_modules)
            for group in groups:
                for item in targets:
                    if item.id not in group:
                        group.add(item.id)
                        changed = True

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in _ENV_ATTRS and os_module(node.value):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" \
                and len(node.args) >= 2 and os_module(node.args[0]) and _text(node.args[1]) in _ENV_ATTRS:
            return True
        if isinstance(node, ast.keyword) and node.arg == "env_prefix":
            return True
        # A field passed to Settings does not stop the other fields loading from the environment.
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in settings_names:
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "Settings" \
                and isinstance(node.func.value, ast.Name) and node.func.value.id in config_modules:
            return True
    return False


def test_environment_reads_stay_on_the_named_list():
    """os.environ and getenv stay in the named modules, whatever they are called in the file."""
    found = sorted(
        path.relative_to(ROOT).as_posix()
        for path in ROOT.rglob("*.py")
        if _reads_environment(path.read_text())
    )
    assert found == sorted(ENVIRONMENT_READERS), found
    assert all(ENVIRONMENT_READERS.values())
    aliases = (
        'from os import environ as E\nE["NYCTR_CONNECTOR_SECRET_" + n]\n',
        'import os as o\no.environ.get("NYCTR_CONNECTOR_SECRET_X")\n',
        'import os as o\no.getenv("NYCTR_MODEL_SECRET_X")\n',
        'from os import *\ngetenv("NYCTR_MODEL_SECRET_X")\n',
        '__import__("os").environ["NYCTR_CONNECTOR_SECRET_X"]\n',
        'import importlib\nimportlib.import_module("os").getenv("NYCTR_MODEL_SECRET_X")\n',
        'from importlib import import_module as load\nload("os").environb["NYCTR_CONNECTOR_SECRET_X"]\n',
        'import os as o\ngetattr(o, "environ")\n',
        'mod = __import__("os")\nmod.getenvb("NYCTR_MODEL_SECRET_X")\n',
        'import os\n\ndef read(flag):\n    if flag:\n        b = os\n    c = b\n    return c.getenv("NYCTR_X")\n',
        'import os\nc = b\nb = os\nc.getenv("NYCTR_X")\n',
        'from nyctr.config import Settings\nSettings(mode="demo")\n',
        'from .config import Settings\nSettings()\n',
        'from nyctr.config import Settings as S\nApp = S\nApp(mode="demo")\n',
        'import nyctr.config as cfg\ncfg.Settings(mode="demo")\n',
    )
    assert all(_reads_environment(source) for source in aliases)
    ordinary = (
        "import os\nos.open('/tmp/fabricated')\n",
        "import os as o\no.path.join('a', 'b')\n",
        "from os.path import join\njoin('a', 'b')\n",
        'def Settings(mode):\n    return mode\nSettings(mode="demo")\n',
    )
    assert not any(_reads_environment(source) for source in ordinary)
