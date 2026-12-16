"""Saved keys, bound to their owner. The value is never a column or a log line."""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import secret_key
from .config import Settings
from .models import Secret, Setting, utcnow

CHECK_KEY = "secret_key_check"
CHECK_PLAIN = b"nyctr-key-check/1"
PURPOSE = "nyctr-secret/1"
CONFLICT = "Someone else saved this first. Reload and try again."
LOCKED = "Saved keys are locked. Ask whoever runs Nyctr to restore the key file."
UNUSABLE = "This saved key can't be used. Type it again."
VISIBLE = re.compile(r"^[\x21-\x7e]{1,4096}$")
BINDING = re.compile(r"^[0-9a-f]{64}$")
ACTOR = re.compile(r"^[\x21-\x7e]{1,128}$")
OWNER = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
FIELDS = {
    "integration": ("api_key", OWNER),
    "model": ("api_key", re.compile("^connection$")),
    "notices": ("signing_secret", re.compile("^signing$")),
}
PLAIN_KEYS = ("binding", "field", "owner_id", "owner_kind", "purpose", "v", "value")


class Locked(Exception):
    def __init__(self):
        super().__init__(LOCKED)


class Unusable(Exception):
    def __init__(self):
        super().__init__(UNUSABLE)


class Refused(Exception):
    """A fixed refusal for a change an administrator asked for. It carries no key material."""


def key_path(settings: Settings) -> str:
    if settings.secret_key_file:
        return settings.secret_key_file
    return str(Path(settings.data_dir) / "keys" / "secrets.key") if settings.data_dir else ""


def _pairs(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("duplicate")
        found[key] = value
    return found


def _owner(owner_kind: str, owner_id: str, field: str) -> None:
    expected = FIELDS.get(owner_kind)
    if expected is None or field != expected[0] or expected[1].fullmatch(owner_id or "") is None:
        raise Unusable()


def _check(value: str, pattern: re.Pattern[str]) -> None:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise Unusable()


def _facts(db: Session, path: str) -> tuple[int, str, bool]:
    rows = list(db.scalars(select(Secret)))
    setting = db.get(Setting, CHECK_KEY)
    token = setting.value.get("token") if setting is not None and isinstance(setting.value, dict) else None
    if setting is None:
        check = "none"
    elif not isinstance(token, str) or not path:
        check = "mismatch"
    else:
        try:
            check = "matches" if secret_key.unseal(token.encode(), path) == CHECK_PLAIN else "mismatch"
        except secret_key.KeyUnavailable:
            check = "mismatch"
    if check != "none":
        return len(rows), check, check == "matches"
    # No check token yet. One row that opens proves the key. A row that does not is unusable on its own.
    if not path:
        return len(rows), check, not rows
    for row in rows:
        if not isinstance(row.token, str):
            continue
        try:
            secret_key.unseal(row.token.encode(), path)
        except secret_key.KeyUnavailable:
            continue
        return len(rows), check, True
    return len(rows), check, not rows


def _live(settings, count, check, opened, *, inspect=False):
    return secret_key.startup(
        demo=False, operator_file=settings.secret_key_file, data_dir=settings.data_dir,
        require_mount=settings.data_dir_mounted, secret_count=count, check=check, secrets_open=opened,
        create=not inspect, inspect=inspect)


def start(db: Session, settings: Settings) -> secret_key.Decision:
    if settings.mode == "demo":
        return secret_key.startup(demo=True, operator_file="", data_dir="", require_mount=False,
                                  secret_count=0, check="none", secrets_open=True)
    path = key_path(settings)
    count, check, opened = _facts(db, path)
    decision = _live(settings, count, check, opened)
    # A key this start created, with nothing saved, replaces the stored check token.
    # So does a generated key whose token opens nothing when no row is saved: the file was
    # published and the commit did not finish. An operator file never does, and a saved row never does.
    fresh = decision.attention == secret_key.MADE and count == 0
    reseal = (decision.action == "reseal" and decision.source == "generated" and not settings.secret_key_file
              and count == 0 and check == "mismatch" and bool(decision.location))
    if not reseal and (decision.state != "ready" or not decision.location or (check != "none" and not fresh)):
        return decision
    finished = decision
    if reseal:
        # Sync before replacing the token. A key that cannot be synced stays locked, and the
        # old token remains so a later start can still replace it.
        finished = secret_key.confirm_published(
            secret_key.Decision(state="ready", message=decision.location, source="generated",
                                location=decision.location),
            secret_count=count)
        if finished.state != "ready":
            return finished
    try:
        token = secret_key.seal(CHECK_PLAIN, finished.location).decode()
    except secret_key.KeyUnavailable:
        return secret_key.Decision(state="locked", message=secret_key.UNSYNCED, source=decision.source,
                                   location=decision.location)
    # A row saved after the snapshot still blocks the replacement. This is the last look.
    if reseal and db.scalar(select(Secret.id).limit(1)) is not None:
        return secret_key.Decision(state="locked", message=secret_key.DIFFERENT_KEY, source=decision.source,
                                   location=decision.location)
    current = db.get(Setting, CHECK_KEY)
    if current is not None:
        current.value = {"token": token}
        current.updated_by = "nyctr"
        current.updated_at = utcnow()
        return finished
    # The insert has its own session, as the trace key does. A second start finds the row taken and
    # keeps that token when this key opens it. The caller's uncommitted work stays uncommitted.
    with Session(db.get_bind()) as own:
        own.add(Setting(key=CHECK_KEY, value={"token": token}, updated_by="nyctr"))
        try:
            own.commit()
        except IntegrityError:
            own.rollback()
            winner = own.get(Setting, CHECK_KEY)
            raw = winner.value.get("token") if winner is not None and isinstance(winner.value, dict) else None
            try:
                if isinstance(raw, str) and secret_key.unseal(raw.encode(), finished.location) == CHECK_PLAIN:
                    return finished
            except secret_key.KeyUnavailable:
                pass
            return secret_key.Decision(state="locked", message=secret_key.DIFFERENT_KEY, source=decision.source,
                                       location=decision.location)
    return finished


def report(db: Session, settings: Settings, attention: str = "") -> dict[str, str | int]:
    if settings.mode == "demo":
        decision = secret_key.startup(demo=True, operator_file="", data_dir="", require_mount=False,
                                      secret_count=0, check="none", secrets_open=True)
        count = 0
    else:
        path = key_path(settings)
        count, check, opened = _facts(db, path)
        # Reading the key takes no directory lock. Syncing the generated file does not need one either.
        decision = secret_key.confirm_published(
            _live(settings, count, check, opened, inspect=True), secret_count=count)
    shown = attention if decision.state == "ready" and attention == secret_key.MADE else ""
    return {"state": decision.state, "message": decision.message, "source": decision.source,
            "location": decision.location, "count": count, "attention": shown}


def _path_or_locked(db: Session, settings: Settings) -> str:
    if settings.mode == "demo":
        raise Unusable()
    path = key_path(settings)
    if not path:
        raise Locked()
    count, check, opened = _facts(db, path)
    if _live(settings, count, check, opened, inspect=True).state != "ready":
        raise Locked()
    return path


def _release_save(session: Session, transaction) -> None:
    """Release a save's hold when its transaction ends. A savepoint is not that transaction."""
    # A nested transaction still has a parent. Leave the flag set so the hold lasts until the commit.
    if getattr(transaction, "parent", None) is not None or not session.info.pop("save_held", False):
        return
    secret_key.release_rotation()


def _hold_save(db: Session, path: str) -> None:
    """Hold the rotation lock until this session commits or rolls back."""
    if db.info.get("save_held"):
        return
    try:
        secret_key.hold_for_rotation(path)
    except secret_key.KeyBusy:
        raise Refused(secret_key.BUSY) from None
    except secret_key.KeyRefused:
        raise Refused(secret_key.LOCK_REFUSED) from None
    except secret_key.KeyUnavailable:
        raise Locked() from None
    db.info["save_held"] = True
    if db.info.get("save_hook"):
        return
    db.info["save_hook"] = True
    event.listen(db, "after_transaction_end", _release_save)


def hold_save(db: Session, settings: Settings) -> None:
    """Take the rotation hold before this transaction writes. ``put`` does this itself when the caller has not."""
    _hold_save(db, _synced_or_locked(db, settings))


def _synced_or_locked(db: Session, settings: Settings) -> str:
    """A save under a generated key waits for the file to sync. ``put`` then holds the rotation lock."""
    path = _path_or_locked(db, settings)
    if settings.secret_key_file:
        return path
    count = len(list(db.scalars(select(Secret))))
    decision = secret_key.confirm_published(
        secret_key.Decision(state="ready", message=path, source="generated", location=path),
        secret_count=count)
    if decision.state != "ready":
        raise Locked()
    return path


def _body(owner_kind: str, owner_id: str, field: str, binding: str, value: str) -> bytes:
    raw = json.dumps({"v": 1, "purpose": PURPOSE, "owner_kind": owner_kind, "owner_id": owner_id,
                      "field": field, "binding": binding, "value": value},
                     sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > secret_key.PAYLOAD_LIMIT:
        raise Unusable()
    return raw


def _read(token: str, path: str, owner_kind: str, owner_id: str, field: str, binding: str) -> str:
    try:
        loaded = json.loads(secret_key.unseal(token.encode(), path), object_pairs_hook=_pairs)
    except (secret_key.KeyUnavailable, ValueError, UnicodeError, json.JSONDecodeError):
        raise Unusable() from None
    if (not isinstance(loaded, dict) or tuple(sorted(loaded)) != PLAIN_KEYS
            or type(loaded["v"]) is not int or loaded["v"] != 1 or loaded["purpose"] != PURPOSE
            or (loaded["owner_kind"], loaded["owner_id"], loaded["field"], loaded["binding"]) != (
                owner_kind, owner_id, field, binding)
            or not isinstance(loaded["value"], str) or VISIBLE.fullmatch(loaded["value"]) is None):
        raise Unusable()
    return loaded["value"]


def _row(db: Session, owner_kind: str, owner_id: str, field: str) -> Secret | None:
    return db.scalar(select(Secret).where(
        Secret.owner_kind == owner_kind, Secret.owner_id == owner_id, Secret.field == field))


def describe(db: Session, *, owner_kind: str, owner_id: str, field: str) -> dict | None:
    """Revision and who last saved this key. None when no row could be there. Never the value."""
    try:
        _owner(owner_kind, owner_id, field)
    except Unusable:
        return None
    row = _row(db, owner_kind, owner_id, field)
    if row is None:
        return None
    return {"revision": row.revision, "updated_at": row.updated_at, "updated_by": row.updated_by}


def put(db: Session, settings: Settings, *, owner_kind: str, owner_id: str, field: str, binding: str,
        value: str, actor: str) -> str:
    _owner(owner_kind, owner_id, field)
    _check(binding, BINDING)
    _check(value, VISIBLE)
    _check(actor, ACTOR)
    path = _synced_or_locked(db, settings)
    # Seen before the hold. A row that appears while this save waits belongs to the other save.
    existed = _row(db, owner_kind, owner_id, field) is not None
    _hold_save(db, path)
    try:
        token = secret_key.seal(_body(owner_kind, owner_id, field, binding, value), path).decode()
    except secret_key.KeyUnavailable:
        raise Locked() from None
    # The hold is already taken. A test stops here, before the row is written and before the caller commits.
    secret_key._checkpoint("sealed")
    revision = secrets.token_hex(16)
    current = _row(db, owner_kind, owner_id, field)
    if (current is not None) != existed:
        raise HTTPException(409, CONFLICT)
    if current is not None:
        current.token = token
        current.binding = binding
        current.revision = revision
        current.updated_by = actor
        current.updated_at = utcnow()
        return revision
    added = Secret(owner_kind=owner_kind, owner_id=owner_id, field=field, binding=binding, token=token,
                   revision=revision, created_by=actor, updated_by=actor)
    # PostgreSQL aborts on a unique violation, so the insert uses a savepoint. SQLite would commit it.
    try:
        if db.get_bind().dialect.name == "postgresql":
            with db.begin_nested():
                db.add(added)
                db.flush()
        else:
            db.add(added)
            db.flush()
    except IntegrityError:
        if added in db:
            db.expunge(added)
        raise HTTPException(409, CONFLICT) from None
    return revision


def open(db: Session, settings: Settings, *, owner_kind: str, owner_id: str, field: str, binding: str) -> str:
    _owner(owner_kind, owner_id, field)
    _check(binding, BINDING)
    path = _path_or_locked(db, settings)
    row = _row(db, owner_kind, owner_id, field)
    if row is None or row.binding != binding:
        raise Unusable()
    return _read(row.token, path, owner_kind, owner_id, field, binding)


def drop(db: Session, settings: Settings, *, owner_kind: str, owner_id: str, field: str) -> None:
    """Delete the saved row. The ciphertext goes without opening it, so a locked key file does not block this."""
    _owner(owner_kind, owner_id, field)
    row = _row(db, owner_kind, owner_id, field)
    if row is not None:
        db.delete(row)
