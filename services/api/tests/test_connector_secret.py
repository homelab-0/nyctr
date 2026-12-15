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
    assert connector_secret(None, source) == "fabricated-key"
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "")
    assert connector_secret(None, source) == ""
    monkeypatch.setenv("NYCTR_CONNECTOR_SECRET_OFFICE", "bad\r\ncredential")
    assert connector_secret(None, source) == "bad\r\ncredential"
    monkeypatch.delenv("NYCTR_CONNECTOR_SECRET_OFFICE")
    assert connector_secret(None, source) is None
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
        assert connector_secret(None, SimpleNamespace(secret_ref=name)) is None
    long_name = "NYCTR_CONNECTOR_SECRET_" + "A" * 100
    monkeypatch.setenv(long_name, "fabricated-key")
    assert connector_secret(None, SimpleNamespace(secret_ref=long_name)) == "fabricated-key"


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
    and stay in their own modules. This scan looks for the connector prefix.
    An alias, or another way of naming the environment, is covered by
    test_environment_reads_stay_on_the_named_list.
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
_ENV_NAMES = frozenset({"environ", "environb", "getenv", "getenvb"})
_ENV_MODULES = frozenset({"posix", "nt", "pydantic_settings"})


def _settings_names(tree):
    """Local names that point at Settings, including a rename and a later assignment."""
    names = set()
    copies = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "Settings":
                    names.add(alias.asname or alias.name)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Name)):
            copies.append((node.targets[0].id, node.value.id))
    changed = True
    while changed:
        changed = False
        for dest, src in copies:
            if src in names and dest not in names:
                names.add(dest)
                changed = True
    return names


def _annotation_nodes(tree):
    """Nodes that are only a type annotation, including a name written inside one."""
    roots = []
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and node.annotation is not None:
            roots.append(node.annotation)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if not isinstance(node, ast.Lambda) and node.returns is not None:
                roots.append(node.returns)
            args = node.args
            for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
                if arg.annotation is not None:
                    roots.append(arg.annotation)
            if args.vararg is not None and args.vararg.annotation is not None:
                roots.append(args.vararg.annotation)
            if args.kwarg is not None and args.kwarg.annotation is not None:
                roots.append(args.kwarg.annotation)
    found = set()
    for root in roots:
        for child in ast.walk(root):
            found.add(id(child))
    return found


def _reads_environment(source):
    """True when source names an environment read, an environment module, or Settings.

    A Settings name used only as an annotation is not a read. A string that ends
    in /environ is, because that file is the process environment.
    """
    tree = ast.parse(source)
    settings = _settings_names(tree)
    annotations = _annotation_nodes(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _ENV_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr in _ENV_NAMES:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and (
                node.value in _ENV_NAMES | {"Settings"} or node.value.endswith("/environ")):
            return True
        if id(node) not in annotations:
            if isinstance(node, ast.Name) and node.id in settings | {"Settings"}:
                return True
            if isinstance(node, ast.Attribute) and node.attr == "Settings":
                return True
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".", 1)[0] in _ENV_MODULES:
                    return True
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.split(".", 1)[0] in _ENV_MODULES:
                return True
            if module == "os" and any(alias.name == "*" or alias.name in _ENV_NAMES for alias in node.names):
                return True
            if any(alias.name == "*" for alias in node.names) and (module == "config" or module.endswith(".config")):
                return True
        elif isinstance(node, ast.Subscript):
            value = node.value
            if (isinstance(value, ast.Attribute) and value.attr == "modules"
                    and isinstance(value.value, ast.Name) and value.value.id == "sys"):
                return True
        elif isinstance(node, ast.keyword) and node.arg == "env_prefix":
            return True
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and (func.id == "Settings" or func.id in settings):
                return True
            if isinstance(func, ast.Attribute) and func.attr == "Settings":
                return True
    return False


def test_environment_reads_stay_on_the_named_list():
    """os.environ and getenv stay in the named modules.

    A name built while the program runs, or a read through another process, is
    not seen; review catches those.
    """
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
        'import os.path\ndef f():\n    return os.getenv("NYCTR_MODEL_SECRET_X")\n',
        'import sys\nsys.modules["os"].environ\n',
        'import posix\nposix.environ\n',
        'from os import path\npath.os.environ\n',
        'import subprocess\nsubprocess.os.getenv("NYCTR_MODEL_SECRET_X")\n',
        'import os\nvars(os)["environ"]\n',
        'import os\nm = (m := os)\nm.environ\n',
        'import os\nm, _ = os, 1\nm.getenv("NYCTR_X")\n',
        'import os\ndef f(m=os):\n    return m.environ\n',
        'from .config import *\nSettings()\n',
        'import nyctr.config as config\ngetattr(config, "Settings")()\n',
        'from pydantic_settings import BaseSettings\nclass Extra(BaseSettings):\n    pass\n',
        'import nt\nnt.environ\n',
        'from .config import Settings\ndef build(make=Settings):\n    return make()\n',
        'from . import config\nmake = config.Settings\nmake()\n',
        'from .config import Settings\n[Settings][0]()\n',
        'from .config import Settings\nimport functools\nfunctools.partial(Settings)()\n',
        'from .config import Settings as S\ndef build(make=S):\n    return make()\n',
        'from .config import Settings as S\n[S][0]()\n',
        'from .config import Settings as S\nimport functools\nfunctools.partial(S)()\n',
        'open("/proc/self/environ", "rb").read()\n',
    )
    assert all(_reads_environment(source) for source in aliases)
    ordinary = (
        "import os\nos.open('/tmp/fabricated')\n",
        "import os as o\no.path.join('a', 'b')\n",
        "from os.path import join\njoin('a', 'b')\n",
        "import os.path\nos.path.join('a', 'b')\n",
        'from nyctr.config import Settings\ndef start(settings: Settings) -> None:\n    return None\n',
        'from nyctr.config import Settings\nheld: Settings | None = None\n',
        'from nyctr.config import Settings as S\ndef start(settings: S) -> S:\n    return settings\n',
        'open("/tmp/fabricated", "rb").read()\n',
    )
    assert not any(_reads_environment(source) for source in ordinary)
