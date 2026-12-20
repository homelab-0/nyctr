"""A typed signing secret for notices. The value is never returned.

The notice route reads the body after the administrator and CSRF checks. The
value is checked, then handed to the secret store in the same transaction as
the notice setting. A response or an audit record names the choice only.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .models import User, utc
from .secret_store import CONFLICT, LOCKED, UNUSABLE, VISIBLE, Locked, Unusable, describe, drop, open, put
from .source_credential import (
    COPIED,
    KEY_WITH_KEEP,
    LOOKS_LIKE,
    NEED_KEY,
    NOT_A_KEY,
    NOTHING_TO_REMOVE,
    STORED_NAME,
    UNREADABLE,
)

CHOICE = "Not saved. Choose a saved key, a server secret, or no signature."
NEED_REMOVE = "Not saved. Remove the saved key before signing another way."
PASTE = "Not saved. Paste a signing secret."
NEED_NAME = "Not saved. The secret name has to start with NYCTR_NOTICE_SECRET_."
FIELD = "signing_secret"
EMPTY_KEY = "Not saved. Type the key."
SPACED_KEY = "Not saved. A key has no spaces in it."
OWNER = "notices"
OWNER_ID = "signing"
# The secret only computes a signature, so a new address keeps it. The column stores the hash.
BINDING = hashlib.sha256(b"notices").hexdigest()
TOUCHED = ("credential", "key_action", "api_key", "expected_secret_revision")
_ACTIONS = {"keep": "kept", "replace": "replaced", "remove": "removed"}
_ALLOWED = {"target", "secret_ref", *TOUCHED}
_SECRET_REF = re.compile(r"NYCTR_NOTICE_SECRET_[A-Z0-9_]{1,100}")
_REFERENCE = re.compile(r"^NYCTR_[A-Z0-9_]{0,40}SECRET_[A-Z0-9_]{1,100}$")
_MASK = re.compile(r"^[*•●]+$")


@dataclass(frozen=True)
class Plan:
    """What this save does with the signing secret. `api_key` is set only when replacing."""

    credential: str
    action: str
    secret_ref: str
    api_key: str | None
    expected: str | None
    target: str


def _saved(db: Session) -> dict | None:
    return describe(db, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD)


def present(db: Session) -> bool:
    """Say whether a signing secret is saved, without opening it."""
    return _saved(db) is not None


def mode(credential: str, secret_ref: str, has_row: bool) -> str:
    """How notices are signed. A saved row stays in use until the administrator removes it."""
    if has_row or credential == "stored":
        return "stored"
    if credential == "server" or (not credential and bool(secret_ref)):
        return "server"
    return "none"


def _expected(body: dict) -> str | None:
    if "expected_secret_revision" not in body or body["expected_secret_revision"] is None:
        return None
    value = body["expected_secret_revision"]
    if not isinstance(value, str):
        raise HTTPException(422, UNREADABLE)
    return value


def _appears(key: str, *fields) -> bool:
    """True when the key sits inside another setting. Equality is not enough: a longer value can hold it."""
    if not key:
        return False
    return any(isinstance(field, str) and key in field for field in fields)


def _typed_key(value) -> str:
    """Accept one visible key. Do not trim it, and do not repeat it in the refusal."""
    if isinstance(value, str) and value == "":
        raise HTTPException(422, EMPTY_KEY)
    if not isinstance(value, str) or value == "[stored]" or _MASK.fullmatch(value):
        raise HTTPException(422, NOT_A_KEY)
    if _REFERENCE.fullmatch(value):
        raise HTTPException(422, LOOKS_LIKE)
    if VISIBLE.fullmatch(value) is None:
        raise HTTPException(422, SPACED_KEY if re.search(r"\s", value) else NOT_A_KEY)
    return value


def prepare(body: dict) -> Plan:
    """Turn a parsed object into a plan. The secret is present only when replacing it."""
    if set(body) - _ALLOWED:
        raise HTTPException(422, UNREADABLE)
    target = body.get("target", "")
    if not isinstance(target, str) or len(target) > 500:
        raise HTTPException(422, UNREADABLE)
    reference = body.get("secret_ref", "")
    if not isinstance(reference, str):
        raise HTTPException(422, UNREADABLE)
    if reference and not reference.strip():
        raise HTTPException(422, NEED_NAME)
    reference = reference.strip()
    credential = body.get("credential")
    if not isinstance(credential, str) or credential not in {"stored", "server", "none"}:
        raise HTTPException(422, CHOICE)
    action_name = body.get("key_action")
    if not isinstance(action_name, str):
        raise HTTPException(422, UNREADABLE)
    action = _ACTIONS.get(action_name)
    if action is None:
        raise HTTPException(422, UNREADABLE)
    expected = _expected(body)
    has_key = "api_key" in body
    if credential == "stored":
        if action == "removed":
            raise HTTPException(422, CHOICE)
        if action == "replaced":
            if not has_key:
                raise HTTPException(422, NEED_KEY)
            key = _typed_key(body["api_key"])
            if _appears(key, target, reference):
                raise HTTPException(422, COPIED)
            if reference:
                raise HTTPException(422, STORED_NAME)
            return Plan(credential, action, "", key, expected, target)
        if has_key:
            raise HTTPException(422, KEY_WITH_KEEP)
        return Plan(credential, action, "", None, expected, target)
    if has_key:
        if isinstance(body.get("api_key"), str) and _appears(body["api_key"], target, reference):
            raise HTTPException(422, COPIED)
        raise HTTPException(422, KEY_WITH_KEEP)
    if action == "replaced":
        raise HTTPException(422, CHOICE)
    if credential == "none":
        if reference:
            raise HTTPException(422, STORED_NAME)
        return Plan(credential, action, "", None, expected, target)
    if _SECRET_REF.fullmatch(reference) is None:
        raise HTTPException(422, NEED_NAME)
    return Plan(credential, action, reference, None, expected, target)


def refuse_copied(plan: Plan, submitted: str, stored: str, name: str = "") -> None:
    """Refuse a key that appears inside the address or the secret's name.

    `stored` is the address that would be kept. Saving the address again can keep a path the card
    does not show, so the key is refused when that path, the typed address, or the name contains it.
    """
    key = plan.api_key
    if key is None:
        return
    if _appears(key, submitted, stored, name, plan.secret_ref):
        raise HTTPException(422, COPIED)


def accept(db: Session, plan: Plan) -> None:
    """Check the revision once the setting is in this transaction. A mismatch writes nothing."""
    row = _saved(db)
    exists = row is not None
    if plan.credential == "stored" and plan.action == "kept" and not exists:
        raise HTTPException(422, PASTE)
    if plan.credential != "stored" and plan.action == "kept" and exists:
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
    if not isinstance(given, str) or len(given) != len(current) or not given.isascii() or not hmac.compare_digest(given, current):
        raise HTTPException(409, CONFLICT)


def write(db: Session, settings, plan: Plan, actor: str) -> None:
    """Save or remove the signing secret. Keeping one does not open it."""
    if plan.action == "kept":
        return
    if plan.action == "removed":
        drop(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD)
        return
    put(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD, binding=BINDING,
        value=plan.api_key or "", actor=actor)


def recorded(credential: str, action: str, had_key: bool = True) -> dict[str, str]:
    """The audit fields. They name the choice, the action and the field, never the value.

    A first save is recorded as saved, and replaced only when a key was there before.
    """
    if action == "replaced" and not had_key:
        action = "saved"
    return {"credential": credential, "key_action": action, "field": FIELD}


def value(db: Session) -> str:
    """Open the signing secret for one send. The caller does not keep it."""
    settings = db.info.get("settings")
    if settings is None:
        raise Locked()
    return open(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD, binding=BINDING)


def metadata(db: Session, *, credential: str, secret_ref: str) -> dict:
    """What Setup may show. The value, its length and any fingerprint stay out."""
    row = _saved(db)
    source = mode(credential, secret_ref, row is not None)
    if row is None:
        problem = "The signing key is not saved, so nothing is sent." if source == "stored" else None
        return {"source": source, "saved": False, "saved_at": None, "saved_by": None,
                "revision": None, "problem": problem}
    settings = db.info.get("settings")
    problem = LOCKED if settings is None else None
    if settings is not None:
        try:
            open(db, settings, owner_kind=OWNER, owner_id=OWNER_ID, field=FIELD, binding=BINDING)
        except Locked as error:
            problem = str(error)
        except Unusable:
            problem = UNUSABLE
    return {"source": "stored", "saved": True, "saved_at": utc(row["updated_at"]),
            "saved_by": _named(db, row["updated_by"]), "revision": row["revision"], "problem": problem}


def saved_revision(db: Session) -> str | None:
    """The saved key's revision, or None when notices have no saved key."""
    row = _saved(db)
    return None if row is None else row["revision"]


def _named(db: Session, actor: str | None) -> str | None:
    """Who saved the key, in words. The account id stays out."""
    if not actor:
        return None
    person = db.get(User, actor)
    if person is None:
        return "an administrator"
    name = person.name.strip() if isinstance(person.name, str) else ""
    # An identity provider that sends no name leaves the email in its place. It is not shown.
    return "an administrator" if not name or "@" in name else name


def refuse_locked_move(db: Session, previous: str, target: str, *, replacing: bool = False) -> None:
    """Refuse a different address while the saved key cannot be opened.

    A keep cannot be checked, so it is not written into another path. Replacing the key
    may move the address, because the new key is checked on its own. The same address
    is left as it is. Removing the key does not call this.
    """
    if target == previous or not present(db):
        return
    try:
        value(db)
    except Locked as error:
        raise HTTPException(409, str(error)) from None
    except Unusable:
        if replacing:
            return
        raise HTTPException(409, UNUSABLE) from None


def refuse_kept_copy(db: Session, address: str) -> None:
    """Refuse an address that already holds the saved key.

    A keep does not type the key again, so this opens the saved one. A locked key is not
    read here, and an empty value does not match every address.
    """
    if not address or not present(db):
        return
    try:
        key = value(db)
    except (Locked, Unusable):
        return
    if _appears(key, address):
        raise HTTPException(422, COPIED)
