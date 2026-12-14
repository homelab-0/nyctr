"""Protected file key for saved secrets.

The ``init`` command creates a key file when an operator names a path.
``startup`` is the only other creator, and only for ``<data_dir>/keys/secrets.key``
when the caller says there are no saved secrets, the directory can keep a file,
and no operator file is set. A partial or existing file is never repaired.
Reads are not cached. This module does not open the database: the caller passes
the secret count, the check token result and whether saved secrets open.
"""

from __future__ import annotations

import base64
import fcntl
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

FILE_LIMIT = 4096
PAYLOAD_LIMIT = 8192
TOKEN_LIMIT = 12000
DEMO = "Saved keys are off in the demo."
FROM_SERVER = "Key from the server"
SERVER_UNREADABLE = ("The key file the server provides can't be read. "
                     "Ask whoever runs Nyctr to restore it.")
DIFFERENT_KEY = ("These saved keys were locked with a different key. "
                 "Restore the matching key file, or remove the saved keys and type them again.")
MISSING_KEY = ("The key that unlocks saved keys is missing. "
               "Restore it from your backup. Nothing was sent.")
NOWHERE = ("Nyctr has nowhere lasting to keep its key. "
           "Mount a volume at /var/lib/nyctr, or provide a key file.")
MADE = "Nyctr made its key. Back it up with the database."


class KeyUnavailable(ValueError):
    """A fixed refusal that discloses neither the path nor key material."""

    def __init__(self):
        super().__init__("The encryption key is unavailable. Restore a protected key file and try again.")


def _path(path: str | Path) -> Path:
    name = Path(path)
    if not name.is_absolute() or "\x00" in str(name):
        raise KeyUnavailable()
    return name


def _owned(info: os.stat_result) -> bool:
    return info.st_uid in {0, os.geteuid()}


def read_keyring(path: str | Path) -> MultiFernet:
    """Read 1 to 3 canonical Fernet keys from a protected regular file, without caching.

    Operator-controlled projected symlinks are supported. Check the opened target
    descriptor; nonblocking open prevents a FIFO from waiting for a writer.
    """
    try:
        with os.fdopen(os.open(_path(path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or not _owned(info) or info.st_mode & 0o027:
                raise KeyUnavailable()
            if info.st_mode & stat.S_IRGRP and info.st_gid not in {os.getegid(), *os.getgroups()}:
                raise KeyUnavailable()
            if info.st_size > FILE_LIMIT:
                raise KeyUnavailable()
            raw = source.read(FILE_LIMIT + 1)
        keys = raw.removesuffix(b"\n").split(b"\n")
        if len(raw) > FILE_LIMIT or not 1 <= len(keys) <= 3 or len(set(keys)) != len(keys):
            raise KeyUnavailable()
        for key in keys:
            if not re.fullmatch(rb"[A-Za-z0-9_-]{43}=", key):
                raise KeyUnavailable()
            if base64.urlsafe_b64encode(base64.urlsafe_b64decode(key)) != key:
                raise KeyUnavailable()
        return MultiFernet([Fernet(key) for key in keys])
    except (OSError, ValueError, TypeError):
        raise KeyUnavailable() from None


def seal(payload: bytes, path: str | Path) -> bytes:
    """Encrypt bounded bytes with the file's first key. No file is changed."""
    try:
        if not isinstance(payload, bytes) or not 1 <= len(payload) <= PAYLOAD_LIMIT:
            raise KeyUnavailable()
        return read_keyring(path).encrypt(payload)
    except (OSError, TypeError, ValueError):
        raise KeyUnavailable() from None


def unseal(token: bytes, path: str | Path) -> bytes:
    """Authenticate and decrypt bounded bytes, with no token age limit or fallback."""
    try:
        if not isinstance(token, bytes) or not 1 <= len(token) <= TOKEN_LIMIT:
            raise KeyUnavailable()
        payload = read_keyring(path).decrypt(token)
        if not 1 <= len(payload) <= PAYLOAD_LIMIT:
            raise KeyUnavailable()
        return payload
    except (OSError, InvalidToken, TypeError, ValueError):
        raise KeyUnavailable() from None


def initialize(path: str | Path) -> None:
    """Create one key once in an existing private directory and sync it durably.

    Directory-relative exclusive creation refuses symlinks and concurrent losers.
    A partial file after interruption stays in place for explicit operator recovery.
    """
    try:
        name = _path(path)
        directory = os.open(name.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            info = os.fstat(directory)
            if not _owned(info) or info.st_mode & 0o077:
                raise KeyUnavailable()
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            descriptor = os.open(name.name, flags, 0o600, dir_fd=directory)
            with os.fdopen(descriptor, "wb") as target:
                os.fchmod(target.fileno(), 0o600)
                target.write(Fernet.generate_key() + b"\n")
                target.flush()
                os.fsync(target.fileno())
            os.fsync(directory)
        finally:
            os.close(directory)
    except (OSError, ValueError, TypeError):
        raise KeyUnavailable() from None


def main(argv: list[str] | None = None) -> int:
    """Run the explicit initializer, printing only fixed messages even on bad input."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "init":
        print("Usage: python -m nyctr.secret_key init ABSOLUTE_PATH", file=sys.stderr)
        return 2
    try:
        initialize(args[1])
    except KeyUnavailable as refusal:
        print(str(refusal), file=sys.stderr)
        return 1
    print("Key file created.")
    return 0


@dataclass(frozen=True)
class Decision:
    """The startup condition and the sentence a console can show.

    ``action`` is ``create`` only from ``decide``, before anything is written.
    ``startup`` does not return that action.
    """

    state: str
    message: str = ""
    source: str = ""
    location: str = ""
    attention: str = ""
    action: str = ""


def decide(*, demo: bool, operator_file: str, operator_usable: bool | None, generated_file: str,
           generated_present: bool, generated_usable: bool, check: str, secrets_open: bool,
           secret_count: int, data_dir: str, require_mount: bool, mounted: bool, writable: bool) -> Decision:
    """Choose the startup condition from facts the caller already gathered.

    No file, directory or database is opened here. ``check`` is ``none``,
    ``matches`` or ``mismatch``. ``secret_count`` is how many saved secrets the
    caller counted. ``secrets_open`` is whether those secrets open with the key
    the caller already tried; it is true when there were none to try.
    """
    if demo:
        return Decision(state="demo", message=DEMO)
    if check not in {"none", "matches", "mismatch"}:
        raise ValueError("check must be none, matches or mismatch")
    if operator_file:
        # The operator file wins. A missing check token is not a disagreement.
        if operator_usable and secrets_open and check != "mismatch":
            return Decision(state="ready", message=FROM_SERVER, source="server", location=operator_file)
        return Decision(state="locked", message=SERVER_UNREADABLE, source="server", location=operator_file)
    if generated_present:
        if generated_usable and secrets_open and check != "mismatch":
            return Decision(state="ready", message=generated_file, source="generated", location=generated_file)
        return Decision(state="locked", message=DIFFERENT_KEY, source="generated", location=generated_file)
    # No file. Saved secrets mean the key is missing; never invent a replacement.
    if secret_count != 0:
        return Decision(state="locked", message=MISSING_KEY, source="generated", location=generated_file)
    if not data_dir or (require_mount and not mounted) or not writable:
        return Decision(state="unavailable", message=NOWHERE, location=generated_file)
    return Decision(state="create", source="generated", location=generated_file, action="create")


def _separate_mount(data_dir: str) -> bool:
    """Report whether the directory, or the ancestor that would hold it, is not on ``/``."""
    current = Path(data_dir)
    while not current.exists():
        if current.parent == current:
            return False
        current = current.parent
    return os.stat(current).st_dev != os.stat("/").st_dev


def _can_keep(data_dir: str) -> bool:
    """Report whether a private keys directory can be created or already accepts a file."""
    data = Path(data_dir)
    keys = data / "keys"
    try:
        if keys.is_symlink():
            return False
        if keys.exists():
            return keys.is_dir() and os.access(keys, os.W_OK | os.X_OK)
        if data.is_symlink():
            return False
        if data.exists():
            return data.is_dir() and os.access(data, os.W_OK | os.X_OK)
        anchor = data.parent
        while not anchor.exists():
            if anchor.parent == anchor:
                return False
            anchor = anchor.parent
        return anchor.is_dir() and not anchor.is_symlink() and os.access(anchor, os.W_OK | os.X_OK)
    except OSError:
        return False


def _generated_facts(path: Path) -> tuple[bool, bool]:
    """Return whether the generated path is present and whether it is a usable key file.

    Symlinks and other non-regular files count as present so creation will not
    replace them. Their contents are not followed from this check.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return False, False
    if not stat.S_ISREG(info.st_mode):
        return True, False
    try:
        read_keyring(path)
    except KeyUnavailable:
        return True, False
    return True, True


def _mkdir_private(parent_fd: int, name: str) -> None:
    """Create one private directory under ``parent_fd``, or accept one that is already there.

    A directory created as mode 000 cannot be opened again to correct it, so the
    umask is cleared for the mkdir itself. An existing directory is left as it is.
    """
    try:
        previous = os.umask(0)
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        finally:
            os.umask(previous)
    except FileExistsError:
        info = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise KeyUnavailable() from None
        return
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        os.fchmod(descriptor, 0o700)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.fsync(parent_fd)


def _finish_create(keys_fd: int, path: Path) -> bool:
    """Write the key or read the one exclusive create already published. True if this call wrote it."""
    try:
        info = os.lstat(path.name, dir_fd=keys_fd)
    except FileNotFoundError:
        info = None
    if info is None:
        initialize(path)
        read_keyring(path)
        return True
    if not stat.S_ISREG(info.st_mode):
        raise KeyUnavailable()
    read_keyring(path)
    return False


def _create_exclusive(path: Path) -> bool:
    """Create the generated key, or read the winner's file if another process created it.

    The parent directory is locked for the whole attempt, so the loser waits until
    the winner has synced a finished file. A partial file is left in place.
    """
    keys = path.parent
    data = keys.parent
    anchor = data.parent
    if not anchor.is_dir():
        raise KeyUnavailable()
    anchor_fd = os.open(anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fcntl.flock(anchor_fd, fcntl.LOCK_EX)
        _mkdir_private(anchor_fd, data.name)
        data_fd = os.open(data.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=anchor_fd)
        try:
            _mkdir_private(data_fd, keys.name)
            keys_fd = os.open(keys.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=data_fd)
            try:
                return _finish_create(keys_fd, path)
            finally:
                os.close(keys_fd)
        finally:
            os.close(data_fd)
    finally:
        fcntl.flock(anchor_fd, fcntl.LOCK_UN)
        os.close(anchor_fd)


def startup(*, demo: bool, operator_file: str, data_dir: str, require_mount: bool, secret_count: int,
            check: str = "none", secrets_open: bool = True) -> Decision:
    """Apply the startup rules. Creation happens only here, and never on an operator file.

    ``secret_count``, ``check`` and ``secrets_open`` come from the caller. Demo mode
    returns without reading or creating a file. Nothing here is wired into process
    start; the caller decides when to ask.
    """
    if demo:
        return decide(demo=True, operator_file=operator_file, operator_usable=None, generated_file="",
                      generated_present=False, generated_usable=False, check="none", secrets_open=True,
                      secret_count=secret_count, data_dir="", require_mount=False, mounted=False, writable=False)
    operator_usable = None
    if operator_file:
        try:
            read_keyring(operator_file)
            operator_usable = True
        except KeyUnavailable:
            operator_usable = False
    generated = str(Path(data_dir) / "keys" / "secrets.key") if data_dir else ""
    generated_present, generated_usable = (False, False)
    if generated and not operator_file:
        generated_present, generated_usable = _generated_facts(Path(generated))
    mounted = bool(data_dir) and not operator_file and _separate_mount(data_dir)
    writable = bool(data_dir) and not operator_file and _can_keep(data_dir)
    decision = decide(demo=False, operator_file=operator_file, operator_usable=operator_usable,
                      generated_file=generated, generated_present=generated_present,
                      generated_usable=generated_usable, check=check, secrets_open=secrets_open,
                      secret_count=secret_count, data_dir=data_dir, require_mount=require_mount,
                      mounted=mounted, writable=writable)
    if decision.action != "create":
        return decision
    if not Path(data_dir).is_absolute():
        return Decision(state="unavailable", message=NOWHERE, location=generated)
    path = Path(generated)
    try:
        _create_exclusive(path)
    except (OSError, KeyUnavailable):
        present, usable = _generated_facts(path)
        if present and not usable:
            return Decision(state="locked", message=DIFFERENT_KEY, source="generated", location=str(path))
        return Decision(state="unavailable", message=NOWHERE, location=str(path))
    return Decision(state="ready", message=str(path), source="generated", location=str(path), attention=MADE)


if __name__ == "__main__":
    raise SystemExit(main())
