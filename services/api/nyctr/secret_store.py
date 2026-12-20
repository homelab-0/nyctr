"""Saved keys, bound to their owner. The value is never a column or a log line."""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import delete, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from . import secret_key
from .config import Settings
from .models import Audit, Secret, Setting, uid, utcnow

CHECK_KEY = "secret_key_check"
CHECK_PLAIN = b"nyctr-key-check/1"
PURPOSE = "nyctr-secret/1"
CONFLICT = "Someone else saved this first. Reload and try again."
LOCKED = "Saved keys are locked. Ask whoever runs Nyctr to restore the key file."
NO_KEY = "Nyctr has no key to lock saved keys with right now. Restart Nyctr and it will make one."
NEW_FILE = secret_key.SERVER_NEW
PRIVATE_FOLDER = ("Saved keys are removed, but Nyctr's keys folder is not private. "
                  "Set it to mode 0700 owned by Nyctr, then restart Nyctr.")
RENEW_NOTE = "Saved keys are removed, but Nyctr could not make its new key yet. Restart Nyctr and it will make one."
RESTORE_OR_FORGET = ("Restore the key file Nyctr used before, or use Forget saved keys before "
                     "giving Nyctr a new one.")
LOCKED_TEXTS = frozenset({LOCKED, NO_KEY, NEW_FILE, RESTORE_OR_FORGET, secret_key.NOWHERE})
UNUSABLE = "This saved key can't be used. Type it again."
SERVER_ROTATE = ("This key comes from the server. Put the new key and the current one in the key file, "
                 "then re-encrypt.")
OWN_KEY = "Nyctr made this key. Make a new key here."
NEED_BOTH = "Put the new key on the first line and the current key on the second, then re-encrypt."
NEED_WORD = "Type the word forget to remove every saved key."
UNREADABLE_BODY = "That request could not be read."
FORGOTTEN = "secrets_forgotten"
ROTATE_NOTE = "Saved keys use the new key. The old key is still in the file; try again to remove it."
FORGET_NOTE = "Saved keys are removed. The key file is still in place; try again to set it aside."
OWNERS = ("integration", "model", "notices")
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
    def __init__(self, message: str = LOCKED):
        super().__init__(message if message in LOCKED_TEXTS else LOCKED)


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


def _owners(db: Session) -> dict[str, int]:
    """How many saved keys each owner has. The ciphertext is not loaded."""
    counts = {kind: 0 for kind in OWNERS}
    for kind in db.scalars(select(Secret.owner_kind)):
        if kind in counts:
            counts[kind] += 1
    return counts


def report(db: Session, settings: Settings, attention: str = "") -> dict[str, str | int | dict[str, int]]:
    if settings.mode == "demo":
        decision = secret_key.startup(demo=True, operator_file="", data_dir="", require_mount=False,
                                      secret_count=0, check="none", secrets_open=True)
        count, owners = 0, {kind: 0 for kind in OWNERS}
    else:
        path = key_path(settings)
        count, check, opened = _facts(db, path)
        # Reading the key takes no directory lock. Syncing the generated file does not need one either.
        decision = secret_key.confirm_published(
            _live(settings, count, check, opened, inspect=True), secret_count=count)
        owners = _owners(db)
    shown = attention if decision.state == "ready" and attention == secret_key.MADE else ""
    message = decision.message
    # With nothing saved, an unreadable key file the operator named has nothing to restore.
    # A check token that is still stored belongs to the old file, so a new file cannot open it.
    if decision.state == "locked" and decision.source == "server" and not count:
        message = NEW_FILE if check == "none" else RESTORE_OR_FORGET
    return {"state": decision.state, "message": message, "source": decision.source,
            "location": decision.location, "count": count, "attention": shown, "owners": owners}


def _path_or_locked(db: Session, settings: Settings) -> str:
    if settings.mode == "demo":
        raise Unusable()
    path = key_path(settings)
    if not path:
        raise Locked()
    count, check, opened = _facts(db, path)
    decision = _live(settings, count, check, opened, inspect=True)
    if decision.state != "ready":
        raise Locked(_why_locked(settings, count, check, path, decision))
    return path


def retype(db: Session, settings: Settings | None = None) -> str:
    """The sentence for a typed key that is gone. It says to type it again only when typing would work.

    Where typing is refused, this is the sentence the status read and the refusal already give.
    """
    settings = settings if settings is not None else db.info.get("settings")
    if settings is None:
        return UNUSABLE
    try:
        _path_or_locked(db, settings)
    except Locked as error:
        return str(error)
    except Unusable:
        pass
    return UNUSABLE


def _why_locked(settings: Settings, count: int, check: str, path: str, decision: secret_key.Decision) -> str:
    """The sentence for a key that cannot be used. With nothing saved there is no file to restore."""
    if count:
        return LOCKED
    if settings.secret_key_file:
        return NEW_FILE if check == "none" else RESTORE_OR_FORGET
    # A restart makes a key only where startup would. Without a lasting folder it stays unavailable.
    if decision.message == secret_key.NOWHERE:
        return secret_key.NOWHERE
    return NO_KEY if secret_key.file_state(path) == "missing" else LOCKED


def _nowhere(db: Session, settings: Settings, path: str) -> bool:
    """Whether the status read says Nyctr has nowhere lasting to keep its key."""
    count, check, opened = _facts(db, path)
    return _live(settings, count, check, opened, inspect=True).message == secret_key.NOWHERE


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


def _refused(error: Exception) -> Refused:
    if isinstance(error, secret_key.KeyBusy):
        return Refused(secret_key.BUSY)
    if isinstance(error, secret_key.KeyRefused):
        return Refused(secret_key.LOCK_REFUSED)
    return Refused(LOCKED)


def _open_key(db: Session, settings: Settings) -> str:
    """The key file when a save would be allowed. Locked and demo become the same fixed refusal."""
    try:
        return _synced_or_locked(db, settings)
    except (Locked, Unusable) as error:
        raise Refused(str(error)) from None


def _reencrypt(db: Session, path: str) -> None:
    """Re-encrypt every saved key and the check token. The caller commits this, or rolls it back."""
    rows = db.scalars(select(Secret).order_by(Secret.owner_kind, Secret.owner_id, Secret.field))
    for row in rows:
        if not isinstance(row.token, str):
            raise Refused(LOCKED)
        try:
            row.token = secret_key.rotate_token(row.token.encode(), path).decode()
        except secret_key.KeyUnavailable as error:
            raise Refused(LOCKED) from error
    secret_key._checkpoint("rows")
    setting = db.get(Setting, CHECK_KEY)
    if setting is not None:
        token = setting.value.get("token") if isinstance(setting.value, dict) else None
        if not isinstance(token, str):
            raise Refused(LOCKED)
        try:
            sealed = secret_key.rotate_token(token.encode(), path).decode()
        except secret_key.KeyUnavailable as error:
            raise Refused(LOCKED) from error
        setting.value = {"token": sealed}
        setting.updated_by = "nyctr"
        setting.updated_at = utcnow()
    secret_key._checkpoint("resealed")


def _record(db: Session, actor: str, action: str, **details) -> str:
    """Stage an audit row in this transaction. The details are counts and a source name, never a key.

    The id is assigned here. A flush would take the row out of the pending set before the caller commits.
    """
    row = Audit(id=uid(), actor_id=actor, action=action, details=details)
    db.add(row)
    return row.id


def make_new_key(db: Session, settings: Settings, actor: str) -> bytes:
    """Publish ``[new, old]`` for a generated key and re-encrypt. The caller commits, then finishes.

    The returned key is the one the rows were re-encrypted under. Finishing publishes it only while
    it is still the file's first key.
    """
    if settings.mode == "demo":
        raise Refused(secret_key.DEMO)
    if settings.secret_key_file:
        raise Refused(SERVER_ROTATE)
    path = key_path(settings)
    if not path:
        raise Refused(secret_key.NOWHERE)
    state = secret_key.file_state(path)
    if state == "damaged":
        raise Refused(secret_key.DAMAGED)
    if state != "ready":
        raise Refused(secret_key.MISSING_KEY if state == "missing" else LOCKED)
    path = _open_key(db, settings)
    try:
        secret_key.hold_for_rotation(path)
        try:
            secret_key.begin_rotation(path)
            current = secret_key.key_lines(path)[0]
        except secret_key.KeyUnavailable as error:
            raise _refused(error) from None
        _reencrypt(db, path)
        _record(db, actor, "secrets.key_created", source="generated")
        return current
    except secret_key.KeyUnavailable as error:
        secret_key.release_rotation()
        raise _refused(error) from None
    except BaseException:
        secret_key.release_rotation()
        raise


def finish_new_key(settings: Settings, expected: bytes) -> None:
    """Publish ``[new]`` after the re-encrypted rows have been committed. An operator file is not written.

    ``expected`` is the first key this rotation committed under. A file whose first key is newer stays.
    The hold taken by ``make_new_key`` ends here, including when this returns without shrinking.
    """
    try:
        if settings.mode == "demo" or settings.secret_key_file or not settings.data_dir:
            return
        if not isinstance(expected, bytes):
            return
        path = key_path(settings)
        if not path:
            return
        try:
            secret_key.finish_rotation(path, expected)
        except secret_key.KeyUnavailable as error:
            raise _refused(error) from None
    finally:
        secret_key.release_rotation()


def end_rotation() -> None:
    """Drop a rotation hold on this thread when finish did not run. A thread without one returns."""
    secret_key.release_rotation()


def reencrypt(db: Session, settings: Settings, actor: str) -> None:
    """Re-encrypt under an operator file that already holds ``[new, old]``. The file is not written."""
    if settings.mode == "demo":
        raise Refused(secret_key.DEMO)
    if not settings.secret_key_file:
        raise Refused(OWN_KEY)
    path = settings.secret_key_file
    state = secret_key.file_state(path)
    if state == "damaged":
        raise Refused(secret_key.DAMAGED)
    if state not in {"ready", "link"}:
        raise Refused(secret_key.SERVER_UNREADABLE)
    try:
        lines = secret_key.key_lines(path)
    except secret_key.KeyUnavailable as error:
        raise Refused(secret_key.SERVER_UNREADABLE) from error
    if len(lines) < 2:
        raise Refused(NEED_BOTH)
    # Before the rows are read. A save that already sealed under the old key has to finish
    # first, or its token is still the old one when that key is removed.
    try:
        _hold_save(db, path)
    except (Locked, Unusable) as error:
        raise Refused(str(error)) from None
    path = _open_key(db, settings)
    _reencrypt(db, path)
    _record(db, actor, "secrets.reencrypted", source="server")


def read_forget(raw: bytes) -> None:
    """Accept only the word forget. Anything else uses a fixed sentence, and the body is not repeated."""
    if not isinstance(raw, bytes) or len(raw) > 256:
        raise Refused(UNREADABLE_BODY)
    try:
        loaded = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError):
        raise Refused(UNREADABLE_BODY) from None
    if type(loaded) is not dict or set(loaded) != {"confirm"} or loaded.get("confirm") != "forget":
        raise Refused(NEED_WORD)


def _notice_uses_server(db: Session) -> bool:
    row = db.get(Setting, "notices")
    if row is None or not isinstance(row.value, dict):
        return False
    name = row.value.get("secret_ref")
    return isinstance(name, str) and bool(name)


def forget(db: Session, settings: Settings, actor: str) -> str:
    """Delete every saved key and the check token. A damaged key file stops this before anything is deleted.

    The rotation hold stays until ``end_rotation``. The route calls that after the key file is retired,
    so a save cannot commit ciphertext once this has started. The returned id is this forget's audit row.
    """
    if settings.mode == "demo":
        raise Refused(secret_key.DEMO)
    path = key_path(settings)
    if path and secret_key.file_state(path) == "damaged":
        raise Refused(secret_key.DAMAGED)
    # Only the generated file's folder is made again. An operator-named file keeps its refusal.
    absent = False
    if path:
        # Where startup would not make a key, Forget does not make a keys folder either. It says what the
        # status says. This is the same decision the status read uses, and it is made before anything is created.
        if not settings.secret_key_file and _nowhere(db, settings, path):
            raise Refused(secret_key.NOWHERE)
        try:
            secret_key.hold_for_rotation(path, create=not settings.secret_key_file)
        except secret_key.KeyUnavailable as error:
            # With nowhere lasting to keep a key there is no file to restore. Say what the status says.
            if not isinstance(error, (secret_key.KeyBusy, secret_key.KeyRefused)) and _nowhere(db, settings, path):
                raise Refused(secret_key.NOWHERE) from None
            raise _refused(error) from None
        # The hold is taken and nothing has been deleted yet. A test stops here, before the write.
        secret_key._checkpoint("forget-held")
        # Looked at under the hold, so a key file published a moment earlier is not recorded as absent.
        absent = not settings.secret_key_file and secret_key.file_state(path) == "missing"
    try:
        return _forget_rows(db, settings, actor, absent)
    except BaseException:
        secret_key.release_rotation()
        raise


def _forget_rows(db: Session, settings: Settings, actor: str, absent: bool = False) -> str:
    """Stage the deletion. The caller commits, then retires a generated key file."""
    counts = _owners(db)
    db.execute(delete(Secret))
    check = db.get(Setting, CHECK_KEY)
    if check is not None:
        db.delete(check)
    if counts["notices"] and not _notice_uses_server(db):
        flag = db.get(Setting, FORGOTTEN)
        if flag is None:
            db.add(Setting(key=FORGOTTEN, value={"notices": True}, updated_by=actor))
        else:
            flag.value = {"notices": True}
            flag.updated_by = actor
            flag.updated_at = utcnow()
    # A generated key file that was already gone is recorded, the way a set-aside file is.
    return _record(db, actor, "secrets.forgotten", **counts, **({"file": "none to set aside"} if absent else {}))


def renew_key(db: Session, settings: Settings) -> bool:
    """Make the generated key again once Forget has set the old one aside, under Forget's own hold.

    An operator file is never written. A missing file is made with startup's folder and file checks,
    only on a lasting mount when one is required, and the check token is sealed under it. True means
    a key was made.
    """
    if settings.mode == "demo" or settings.secret_key_file or not settings.data_dir:
        return False
    path = key_path(settings)
    if not path or secret_key.file_state(path) != "missing":
        return False
    # The same two refusals startup makes before it writes a key.
    if settings.data_dir_mounted and not secret_key.on_separate_mount(settings.data_dir):
        return False
    if not secret_key.can_keep(settings.data_dir):
        return False
    try:
        secret_key.make_under_hold(path)
        token = secret_key.seal(CHECK_PLAIN, path).decode()
    except secret_key.KeyUnavailable:
        # A half-written file would read as damaged and block the next start. The path was missing
        # when this hold began, so what is there now is this attempt's own.
        if secret_key.file_state(path) != "missing" and not secret_key.discard_unfinished(path):
            raise Refused(secret_key.DAMAGED) from None
        # A restart cannot fix a folder startup would also refuse to put a key in.
        if not secret_key.folder_is_private(path):
            raise Refused(PRIVATE_FOLDER) from None
        raise Refused(RENEW_NOTE) from None
    current = db.get(Setting, CHECK_KEY)
    if current is None:
        db.add(Setting(key=CHECK_KEY, value={"token": token}, updated_by="nyctr"))
    else:
        current.value = {"token": token}
        current.updated_by = "nyctr"
        current.updated_at = utcnow()
    db.commit()
    return True


def retire_generated(settings: Settings) -> bool:
    """Set a valid generated key file aside after the saved keys are gone. A damaged file stays.

    An operator file is never opened here. True means the generated file was moved aside.
    """
    if settings.mode == "demo" or settings.secret_key_file or not settings.data_dir:
        return False
    path = key_path(settings)
    if not path:
        return False
    state = secret_key.file_state(path)
    if state == "missing":
        return False
    if state != "ready":
        raise Refused(secret_key.DAMAGED)
    try:
        secret_key.retire_key_file(path)
    except secret_key.KeyUnavailable as error:
        raise _refused(error) from None
    return True


def note_key_set_aside(db: Session, audit_id: str) -> None:
    """Record that this forget's audit row had its key file set aside. A newer row is left alone."""
    row = db.get(Audit, audit_id)
    if row is None or row.action != "secrets.forgotten" or not isinstance(row.details, dict):
        return
    row.details = {**row.details, "file": "set aside"}
    flag_modified(row, "details")
