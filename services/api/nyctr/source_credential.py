"""A typed connector key, saved with the source and never returned.

The integration routes parse the body here, after the administrator and CSRF
checks. The value is checked, then handed to the secret store in the same
transaction as the source. What a response, an audit record or the evidence
pack may say about it is decided here too.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .connector_secret import SECRET_REF
from .models import utc
from .secret_store import (
    CONFLICT,
    LOCKED,
    UNUSABLE,
    VISIBLE,
    Locked,
    Unusable,
    describe,
    drop,
    open,
    put,
    retype,
)

UNREADABLE = "That request could not be read."
NOT_A_KEY = "Not saved. That value is not a key that can be saved."
EMPTY_KEY = "Not saved. Type the key."
SPACED_KEY = "Not saved. A key has no spaces in it."
LOOKS_LIKE = "Not saved. That value looks like the name of a server secret. Paste the key itself."
KEY_WITH_KEEP = "Not saved. A key is only accepted when replacing the saved one."
NEED_KEY = "Not saved. Type the key to replace the saved one."
NEED_NAME = "Not saved. The secret name has to be a connector secret on the server."
NEED_REMOVE = "Not saved. Remove the saved key before using a server secret."
NOTHING_TO_REMOVE = "Not saved. There is no saved key to remove."
STORED_NAME = "Not saved. A saved key does not use a server secret name."
COPIED = "Not saved. The key was also written in another field."
CHOICE = "Not saved. Choose a saved key or a server secret."
FIELD = "api_key"
OWNER = "integration"
DEPTH = 8
_PROVIDER = re.compile(r"^[a-z][a-z0-9_]+$")
_REFERENCE = re.compile(r"^NYCTR_[A-Z0-9_]{0,40}SECRET_[A-Z0-9_]{1,100}$")
_MASK = re.compile(r"^[*•●]+$")
_ACTIONS = {"keep": "kept", "replace": "replaced", "remove": "removed"}
_TOUCHED = ("credential", "key_action", "api_key", "expected_secret_revision")
_KEPT = {"name", "config", "secret_ref", *_TOUCHED}


class Unreadable(Exception):
    """The body is not a small JSON object. The response uses a fixed sentence."""


@dataclass(frozen=True)
class Plan:
    """What this save does with the credential. `api_key` is set only when replacing."""

    credential: str
    action: str
    secret_ref: str
    api_key: str | None
    expected: str | None


@dataclass(frozen=True)
class Prepared:
    """The source fields and the credential plan, before the integration's own checks."""

    provider: str
    name: str
    config: dict
    plan: Plan


def _pairs(pairs):
    found = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in found:
            raise Unreadable()
        found[key] = value
    return found


def _walk(value, level: int) -> None:
    if level > DEPTH:
        raise Unreadable()
    if isinstance(value, dict):
        for item in value.values():
            _walk(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _walk(item, level + 1)
    elif not isinstance(value, (str, int, float, bool)) and value is not None:
        raise Unreadable()


def _reject_constant(_name: str) -> None:
    raise Unreadable()


def read_object(raw: bytes) -> dict:
    """Read one JSON object. Duplicate keys, deep nesting and bad text are refused."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 32768:
        raise Unreadable()
    try:
        loaded = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, ValueError, Unreadable, RecursionError):
        raise Unreadable() from None
    if not isinstance(loaded, dict):
        raise Unreadable()
    _walk(loaded, 1)
    return loaded


def _name(value) -> str:
    if not isinstance(value, str):
        raise HTTPException(422, UNREADABLE)
    name = value.strip()
    if not name or len(name) > 160:
        raise HTTPException(422, UNREADABLE)
    return name


def _expected(body: dict) -> str | None:
    if "expected_secret_revision" not in body or body["expected_secret_revision"] is None:
        return None
    value = body["expected_secret_revision"]
    if not isinstance(value, str):
        raise HTTPException(422, UNREADABLE)
    return value


def _typed_key(value) -> str:
    """Accept one visible key. Do not trim it, and do not repeat it in the refusal."""
    if not isinstance(value, str) or value == "[stored]" or _MASK.fullmatch(value):
        raise HTTPException(422, NOT_A_KEY)
    if value == "":
        raise HTTPException(422, EMPTY_KEY)
    if _REFERENCE.fullmatch(value):
        raise HTTPException(422, LOOKS_LIKE)
    if VISIBLE.fullmatch(value) is None:
        raise HTTPException(422, SPACED_KEY if re.search(r"\s", value) else NOT_A_KEY)
    return value


def prepare(body: dict, *, creating: bool) -> Prepared:
    """Turn a parsed object into a plan. A body with no credential fields keeps today's server name."""
    allowed = _KEPT | {"provider"} if creating else _KEPT
    if set(body) - allowed or "name" not in body or "config" not in body or "secret_ref" not in body:
        raise HTTPException(422, UNREADABLE)
    name = _name(body["name"])
    config = body["config"]
    if not isinstance(config, dict):
        raise HTTPException(422, UNREADABLE)
    provider = ""
    if creating:
        provider = body.get("provider")
        if isinstance(provider, str):
            provider = provider.strip()
        if not isinstance(provider, str) or len(provider) > 32 or _PROVIDER.fullmatch(provider) is None:
            raise HTTPException(422, "This release has no integration with that name")
    reference = body["secret_ref"]
    if not isinstance(reference, str):
        raise HTTPException(422, UNREADABLE)
    stripped = reference.strip()
    # A name that was only spaces is not a choice to save the key on the source.
    if reference and not stripped:
        raise HTTPException(422, NEED_NAME)
    reference = stripped
    if not any(key in body for key in _TOUCHED):
        if SECRET_REF.fullmatch(reference) is None:
            raise HTTPException(422, NEED_NAME)
        return Prepared(provider, name, config, Plan("server", "kept", reference, None, None))
    credential = body.get("credential")
    if not isinstance(credential, str) or credential not in {"stored", "server"}:
        raise HTTPException(422, CHOICE)
    action_name = body.get("key_action")
    if not isinstance(action_name, str):
        raise HTTPException(422, UNREADABLE)
    action = _ACTIONS.get(action_name)
    if action is None:
        raise HTTPException(422, UNREADABLE)
    expected = _expected(body)
    has_key = "api_key" in body
    if body["credential"] == "stored":
        if reference:
            raise HTTPException(422, STORED_NAME)
        if action == "replaced":
            if not has_key:
                raise HTTPException(422, NEED_KEY)
            return Prepared(provider, name, config, Plan("stored", action, "", _typed_key(body["api_key"]), expected))
        if has_key:
            raise HTTPException(422, KEY_WITH_KEEP)
        return Prepared(provider, name, config, Plan("stored", action, "", None, expected))
    if has_key:
        raise HTTPException(422, KEY_WITH_KEEP)
    if action == "replaced":
        raise HTTPException(422, CHOICE)
    if SECRET_REF.fullmatch(reference) is None:
        raise HTTPException(422, NEED_NAME)
    return Prepared(provider, name, config, Plan("server", action, reference, None, expected))


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def refuse_copied(plan: Plan, name: str, config: dict, submitted: dict) -> None:
    """Refuse a key that was also typed into the name or a setting, whole or inside a longer value.

    The refusal does not repeat it.

    `config` is what would be stored and `submitted` is what was typed. A source may rewrite an
    address, so the key is refused when either one contains it.
    """
    key = plan.api_key
    if key is None:
        return
    copied = any(key in item for item in _strings(config)) or any(key in item for item in _strings(submitted))
    if key in name or key in plan.secret_ref or copied:
        raise HTTPException(422, COPIED)


def binding_for(provider: str, config) -> str:
    """Bind the key to the provider and every setting that says where the source reads.

    A number, such as how many hours of lookups to read, is not part of where it reads.
    The secret name is not part of the binding either.
    """
    from .integrations import registry

    found = registry.find(provider) if isinstance(provider, str) else None
    numbers = {field.key for field in found.fields if field.kind == "number"} if found else set()
    where = {}
    if isinstance(config, dict):
        where = {key: value for key, value in config.items() if key not in numbers}
    try:
        raw = json.dumps({"provider": provider, "where": where}, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        raise Unusable() from None
    return hashlib.sha256(raw.encode()).hexdigest()


def _saved(db: Session | None, owner_id: str) -> dict | None:
    if db is None or not isinstance(owner_id, str) or not owner_id:
        return None
    return describe(db, owner_kind=OWNER, owner_id=owner_id, field=FIELD)


def has_secret(db: Session | None, owner_id: str) -> bool:
    """Say whether this source has a saved key, without opening it."""
    return _saved(db, owner_id) is not None


def accept_revision(db: Session, owner_id: str, plan: Plan) -> None:
    """Check the revision after the source row is locked. A mismatch writes nothing."""
    row = _saved(db, owner_id)
    exists = row is not None
    if plan.credential == "stored" and plan.action == "kept" and not exists:
        raise HTTPException(422, NEED_KEY)
    if plan.credential == "server" and plan.action == "kept" and exists:
        raise HTTPException(422, NEED_REMOVE)
    if plan.action == "removed" and not exists:
        raise HTTPException(422, NOTHING_TO_REMOVE)
    if plan.action == "kept":
        return
    current = None if row is None else row["revision"]
    if current is None:
        if plan.expected is None:
            return
        raise HTTPException(409, CONFLICT)
    given = plan.expected
    # compare_digest rejects a non-ASCII string. A revision is hex, so anything else is a mismatch.
    if (not isinstance(given, str) or len(given) != len(current) or not given.isascii()
            or not hmac.compare_digest(given, current)):
        raise HTTPException(409, CONFLICT)


def write(db: Session, settings, integration, plan: Plan, actor: str) -> None:
    """Save or remove the key for the source as it stands now. Keeping one does not open it."""
    if plan.action == "kept":
        return
    if plan.action == "removed":
        drop(db, settings, owner_kind=OWNER, owner_id=integration.id, field=FIELD)
        return
    put(db, settings, owner_kind=OWNER, owner_id=integration.id, field=FIELD,
        binding=binding_for(integration.provider, integration.config), value=plan.api_key or "", actor=actor)


def forget(db: Session, settings, owner_id: str) -> tuple[str, str]:
    """Remove the saved key with the source. A source with no saved key is left as it is.

    The saved row is deleted without opening it, so a locked key file does not block removal.
    """
    if _saved(db, owner_id) is None:
        return "server", "kept"
    drop(db, settings, owner_kind=OWNER, owner_id=owner_id, field=FIELD)
    return "stored", "removed"


def recorded(credential: str, action: str, had_key: bool = True) -> dict[str, str]:
    """The audit fields. They name the choice, the action and the field, never the value.

    A first save is recorded as saved, and replaced only when a key was there before.
    """
    if action == "replaced" and not had_key:
        action = "saved"
    return {"credential": credential, "key_action": action, "field": FIELD}


def view(db: Session, integration) -> dict:
    """The credential metadata for one source. The value, its length and any fingerprint stay out."""
    row = _saved(db, integration.id)
    if row is None:
        settings = db.info.get("settings")
        # An empty name is how a typed key is stored. Once that row is gone, the source asks for it again.
        if settings is not None and settings.mode != "demo" and integration.secret_ref == "":
            return {"source": "stored", "saved": False, "saved_at": None, "saved_by": None,
                    "revision": None, "problem": retype(db, settings)}
        return {"source": "server", "saved": False, "saved_at": None, "saved_by": None,
                "revision": None, "problem": None}
    settings = db.info.get("settings")
    problem = LOCKED if settings is None else None
    if settings is not None:
        try:
            open(db, settings, owner_kind=OWNER, owner_id=integration.id, field=FIELD,
                 binding=binding_for(integration.provider, integration.config))
        except Locked as error:
            problem = str(error)
        except Unusable:
            problem = UNUSABLE
    return {"source": "stored", "saved": True, "saved_at": utc(row["updated_at"]), "saved_by": row["updated_by"],
            "revision": row["revision"], "problem": problem}
