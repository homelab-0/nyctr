"""A typed model key, saved with the connection and never returned.

The model route parses the body here, after the administrator and CSRF checks.
The value is checked, then handed to the secret store in the same transaction
as the setting. What a response or an audit record may say about it is decided
here too. The ciphertext stays in the store, bound to the endpoint.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .models import utc
from .secret_store import CONFLICT, UNUSABLE, VISIBLE, Locked, Unusable, describe, drop, open, put, retype

NOT_A_KEY = "Not saved. That value is not a key that can be saved."
EMPTY_KEY = "Not saved. Type the key."
SPACED_KEY = "Not saved. A key has no spaces in it."
LOOKS_LIKE = "Not saved. That value looks like the name of a server secret. Paste the key itself."
KEY_WITH_KEEP = "Not saved. A key is only accepted when replacing the saved one."
NEED_KEY = "Not saved. Type the key to replace the saved one."
NEED_NAME = "Not saved. Name the server secret that holds the model's key."
NEED_REMOVE = "Not saved. Remove the saved key before choosing another way to sign in."
NOTHING_TO_REMOVE = "Not saved. There is no saved key to remove."
STORED_NAME = "Not saved. A saved key does not use a server secret name."
EMPTY_NAME = "Not saved. That choice does not take a server secret name."
COPIED = "Not saved. The key was also written in another field."
CHOICE = "Not saved. Choose a saved key, a named server secret, the server's own key, or no key."
CHOOSE_OTHER = "Not saved. Choose what to use instead of the saved key."
REPLACE_ONLY = "Not saved. A typed key is the only choice that takes a new key."
BOUND = ("Not saved. The saved key is for this endpoint. Replace the key, or remove it, "
         "to use a different address or path.")
RELOAD = ("Not saved. This model connection was saved with a credential choice. "
          "Reload it and send that choice again.")
FIELD = "api_key"
OWNER = "model"
OWNER_ID = "connection"
KINDS = frozenset({"stored", "reference", "none", "server"})
DEPTH = 8
_REFERENCE = re.compile(r"^NYCTR_[A-Z0-9_]{0,40}SECRET_[A-Z0-9_]{1,100}$")
_MASK = re.compile(r"^[*•●]+$")
_ACTIONS = {"keep": "kept", "replace": "replaced", "remove": "removed"}
_CONFIG = ("endpoint", "model", "secret_ref", "trace", "timeout_seconds")
_TOUCHED = ("credential", "key_action", "api_key", "expected_secret_revision")


class Unreadable(Exception):
    """The body is not a small JSON object. The response uses a fixed sentence."""


class Shape(Exception):
    """A readable object that is not a model connection. The response uses the fixed shape sentence."""


@dataclass(frozen=True)
class Plan:
    """What this save does with the credential. `api_key` is set only when replacing."""

    credential: str
    action: str
    secret_ref: str
    api_key: str | None
    expected: str | None
    explicit: bool
    fields: dict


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
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError, Unreadable):
        raise Unreadable() from None
    if not isinstance(loaded, dict):
        raise Unreadable()
    _walk(loaded, 1)
    return loaded


def _expected(body: dict) -> str | None:
    if "expected_secret_revision" not in body or body["expected_secret_revision"] is None:
        return None
    value = body["expected_secret_revision"]
    if not isinstance(value, str):
        raise Shape()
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


def prepare(body: dict) -> Plan:
    """Turn a parsed object into a plan. A body with no credential fields keeps today's save."""
    if set(body) - set(_CONFIG) - set(_TOUCHED) or "endpoint" not in body or "model" not in body:
        raise Shape()
    fields = {key: body[key] for key in _CONFIG if key in body}
    reference = fields.get("secret_ref", "")
    if "secret_ref" in fields and not isinstance(reference, str):
        raise Shape()
    if not any(key in body for key in _TOUCHED):
        kind = "reference" if reference else "server"
        return Plan(kind, "kept", reference if isinstance(reference, str) else "", None, None, False, fields)
    if "credential" not in body or "key_action" not in body:
        raise Shape()
    kind = body["credential"]
    if kind not in KINDS:
        raise HTTPException(422, CHOICE)
    action = _ACTIONS.get(body["key_action"])
    if action is None:
        raise Shape()
    expected = _expected(body)
    has_key = "api_key" in body
    if kind == "stored":
        if reference:
            raise HTTPException(422, STORED_NAME)
        fields = {**fields, "secret_ref": ""}
        if action == "removed":
            raise HTTPException(422, CHOOSE_OTHER)
        if action == "replaced":
            if not has_key:
                raise HTTPException(422, NEED_KEY)
            return Plan(kind, action, "", _typed_key(body["api_key"]), expected, True, fields)
        if has_key:
            raise HTTPException(422, KEY_WITH_KEEP)
        return Plan(kind, action, "", None, expected, True, fields)
    if has_key:
        raise HTTPException(422, KEY_WITH_KEEP)
    if action == "replaced":
        raise HTTPException(422, REPLACE_ONLY)
    if kind == "reference":
        if not isinstance(reference, str) or not reference.strip():
            raise HTTPException(422, NEED_NAME)
        return Plan(kind, action, reference, None, expected, True, fields)
    if reference:
        raise HTTPException(422, EMPTY_NAME)
    return Plan(kind, action, "", None, expected, True, {**fields, "secret_ref": ""})


def refuse_copied(plan: Plan, address: str, model_name: str, reference: str, typed: str | None = None) -> None:
    """Refuse a key contained in the address, as typed or normalised, the model name or the secret name."""
    key = plan.api_key
    fields = (address, typed, model_name, reference)
    if key is not None and any(isinstance(field, str) and key in field for field in fields):
        raise HTTPException(422, COPIED)


def binding_for(address: str) -> str:
    """Bind the key to the normalized endpoint, path included. A different address does not open it."""
    if not isinstance(address, str) or not address:
        raise Unusable()
    return hashlib.sha256(address.encode()).hexdigest()


def _saved(db: Session) -> dict | None:
    return describe(db, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD)


def has_key(db: Session) -> bool:
    """Say whether the model has a saved key, without opening it."""
    return _saved(db) is not None


def _current_kind(current) -> str:
    if not isinstance(current, dict):
        return "server"
    named = current.get("credential")
    if isinstance(named, str) and named in KINDS:
        return named
    reference = current.get("secret_ref")
    return "reference" if isinstance(reference, str) and reference else "server"


def _match(row: dict | None, expected: str | None) -> None:
    """A replace or remove must name the revision just read. Anything else writes nothing."""
    current = None if row is None else row["revision"]
    if current is None:
        if expected is None:
            return
        raise HTTPException(409, CONFLICT)
    if (not isinstance(expected, str) or not expected.isascii() or len(expected) != len(current)
            or not hmac.compare_digest(expected, current)):
        raise HTTPException(409, CONFLICT)


def accept(db: Session, plan: Plan, *, current, address: str) -> None:
    """Check the revision after the setting row is locked. A mismatch writes nothing."""
    explicit = isinstance(current, dict) and "credential" in current
    if explicit and not plan.explicit:
        raise HTTPException(422, RELOAD)
    saved = _saved(db)
    exists = saved is not None
    if plan.credential == "stored" and plan.action == "kept":
        if not exists or not isinstance(current, dict):
            raise HTTPException(422, NEED_KEY)
        previous = current.get("endpoint")
        previous = previous.rstrip("/") if isinstance(previous, str) else ""
        if address != previous:
            raise HTTPException(422, BOUND)
        return
    if plan.action == "kept" and _current_kind(current) == "stored":
        raise HTTPException(422, NEED_REMOVE)
    if plan.action == "removed":
        if not exists:
            raise HTTPException(422, NOTHING_TO_REMOVE)
        _match(saved, plan.expected)
        return
    if plan.action == "replaced":
        _match(saved, plan.expected)


def write(db: Session, settings, plan: Plan, address: str, actor: str) -> None:
    """Save or remove the key. Keeping one does not open it, and removal deletes the row without opening it."""
    if plan.action == "kept":
        return
    if plan.action == "removed":
        drop(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD)
        return
    put(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD, binding=binding_for(address),
        value=plan.api_key or "", actor=actor)


def open_key(db: Session, settings, address: str) -> str:
    """Open the key for this endpoint. The caller discards it after the request is built."""
    return open(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD, binding=binding_for(address))


def key_status(db: Session, settings, address: str) -> str | None:
    """Why the saved key cannot be used, or None when it opens. The value is not returned."""
    if _saved(db) is None:
        return retype(db, settings)
    try:
        open_key(db, settings, address)
    except Locked as error:
        return str(error)
    except Unusable:
        return UNUSABLE
    return None


def metadata(db: Session, kind: str, key_problem: str | None) -> dict:
    """The credential metadata for one connection. The value, its length and any fingerprint stay out."""
    if kind != "stored":
        return {"source": kind, "saved": False, "saved_at": None, "saved_by": None,
                "revision": None, "problem": None}
    row = _saved(db)
    if row is None:
        return {"source": "stored", "saved": False, "saved_at": None, "saved_by": None,
                "revision": None, "problem": key_problem or UNUSABLE}
    return {"source": "stored", "saved": True, "saved_at": utc(row["updated_at"]), "saved_by": row["updated_by"],
            "revision": row["revision"], "problem": key_problem}


def recorded(credential: str, action: str, had_key: bool = True) -> dict[str, str]:
    """The audit fields. They name the choice, the action and the field, never the value.

    A first save is recorded as saved, and replaced only when a key was there before.
    """
    if action == "replaced" and not had_key:
        action = "saved"
    return {"credential": credential, "key_action": action, "field": FIELD}
