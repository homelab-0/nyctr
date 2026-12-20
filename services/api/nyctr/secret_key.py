"""Protected file key for saved secrets. Startup creates one generated key file."""

from __future__ import annotations

import base64
import fcntl
import os
import re
import stat
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

FILE_LIMIT = 4096
PAYLOAD_LIMIT = 8192
TOKEN_LIMIT = 12000
DEMO = "Saved keys are off in the demo."
FROM_SERVER = "Key from the server"
SERVER_UNREADABLE = "The key file the server provides can't be read. Ask whoever runs Nyctr to restore it."
SERVER_NEW = "Give Nyctr a new key file. It is read the next time a key is used."
DIFFERENT_KEY = ("These saved keys were locked with a different key. "
                 "Restore the matching key file, or remove the saved keys and type them again.")
DAMAGED = "Nyctr's key file is damaged. Move it away so Nyctr can make a new one, or restore it from backup."
UNREADABLE = "Nyctr's key file can't be read. Check its owner and permissions, or restore it from backup."
UNSYNCED = ("Nyctr could not finish saving its key. Leave the file in place and check the disk, "
            "or restore it from backup.")
MISSING_KEY = "The key that unlocks saved keys is missing. Restore it from your backup. Nothing was sent."
NOWHERE = "Nyctr has nowhere lasting to keep its key. Mount a volume at /var/lib/nyctr, or provide a key file."
MADE = "Nyctr made its key. Back it up with the database."
BUSY = "Nyctr is still writing its key. Wait a moment and start again. Nothing new was saved."
LOCK_REFUSED = ("Nyctr could not lock its key directory. Check that the filesystem allows locks, "
                "then start again. Nothing new was saved.")
PENDING = "Saved keys are not available until Nyctr starts again."
LOCK_WAIT = 5.0
_rotation_gate = threading.Lock()
_rotation = threading.local()


class KeyUnavailable(ValueError):
    """A fixed refusal that discloses neither the path nor key material."""

    def __init__(self):
        super().__init__("The encryption key is unavailable. Restore a protected key file and try again.")


class KeyBusy(KeyUnavailable):
    def __init__(self):
        ValueError.__init__(self, BUSY)


class KeyRefused(KeyUnavailable):
    def __init__(self):
        ValueError.__init__(self, LOCK_REFUSED)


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


def _initialize_at(dir_fd: int, name: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(name, flags, 0o600, dir_fd=dir_fd)
    with os.fdopen(descriptor, "wb") as target:
        os.fchmod(target.fileno(), 0o600)
        target.write(Fernet.generate_key() + b"\n")
        target.flush()
        os.fsync(target.fileno())
    os.fsync(dir_fd)


def initialize(path: str | Path) -> None:
    """Create one key once in an existing private directory and sync it durably.

    Directory-relative exclusive creation refuses symlinks and concurrent losers.
    A partial file after interruption stays in place for explicit operator recovery.
    """
    lock_fd = None
    opened = None
    try:
        name = _path(path)
        locked = name.parent.parent if name.parent.name == "keys" else name.parent
        lock_fd = os.open(locked, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if not _lock(lock_fd, fcntl.LOCK_EX):
            raise KeyBusy()
        directory = lock_fd
        if locked != name.parent:
            opened = os.open(name.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            directory = opened
        info = os.fstat(directory)
        if not _owned(info) or info.st_mode & 0o077:
            raise KeyUnavailable()
        _initialize_at(directory, name.name)
    except (KeyBusy, KeyRefused):
        raise
    except (OSError, ValueError, TypeError):
        raise KeyUnavailable() from None
    finally:
        if opened is not None:
            _close(opened)
        if lock_fd is not None:
            _close(lock_fd)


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
    state: str
    message: str = ""
    source: str = ""
    location: str = ""
    attention: str = ""
    action: str = ""

def decide(*, demo: bool, operator_file: str, operator_usable: bool | None, generated_file: str,
           generated_present: bool, generated_usable: bool, check: str, secrets_open: bool,
           secret_count: int, data_dir: str, require_mount: bool, mounted: bool, writable: bool) -> Decision:
    """Choose the startup condition from facts already gathered. No file or database is opened."""
    if demo:
        return Decision(state="demo", message=DEMO)
    if check not in {"none", "matches", "mismatch"}:
        raise ValueError("check must be none, matches or mismatch")
    if operator_file:
        if operator_usable and secrets_open and check != "mismatch":
            return Decision(state="ready", message=FROM_SERVER, source="server", location=operator_file)
        return Decision(state="locked", message=SERVER_UNREADABLE, source="server", location=operator_file)
    if generated_present:
        if generated_usable and secrets_open and check != "mismatch":
            return Decision(state="ready", message=generated_file, source="generated", location=generated_file)
        # No saved row is protected by a token that does not open. Start may replace that token.
        # Readers stay locked until the replacement is committed. A saved row never takes this path.
        if generated_usable and check == "mismatch" and secret_count == 0:
            return Decision(state="locked", message=DIFFERENT_KEY, source="generated",
                            location=generated_file, action="reseal")
        if generated_usable:
            message = DIFFERENT_KEY
        elif secret_count == 0:
            message = DAMAGED
        else:
            message = UNREADABLE
        return Decision(state="locked", message=message, source="generated", location=generated_file)
    if secret_count != 0:
        return Decision(state="locked", message=MISSING_KEY, source="generated", location=generated_file)
    if not data_dir or (require_mount and not mounted) or not writable:
        return Decision(state="unavailable", message=NOWHERE, location=generated_file)
    return Decision(state="create", source="generated", location=generated_file, action="create")

def _mount_fstype(info: os.stat_result) -> str | None:
    """Filesystem type for this device. The last matching mountinfo row wins."""
    wanted = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
    try:
        lines = Path("/proc/self/mountinfo").read_bytes().decode("utf-8").splitlines()
    except (OSError, UnicodeError):
        return None
    found = None
    for line in lines:
        if not line:
            continue
        left, separator, right = line.partition(" - ")
        fields, tail = left.split(), right.split()
        if not separator or len(fields) < 3 or not tail:
            return None
        if fields[2] == wanted:
            found = tail[0]
    return found

def _separate_mount(data_dir: str) -> bool:
    try:
        current = Path(data_dir)
        while True:
            try:
                info = os.lstat(current)
            except OSError:
                if current.parent == current:
                    return False
                current = current.parent
                continue
            break
        if stat.S_ISLNK(info.st_mode) or info.st_dev == os.lstat("/").st_dev:
            return False
    except OSError:
        return False
    fstype = _mount_fstype(info)
    return bool(fstype) and fstype not in {"tmpfs", "ramfs"}

def _can_keep(data_dir: str) -> bool:
    data = Path(data_dir)
    keys = data / "keys"
    try:
        if data.is_symlink():
            return False
        if data.exists():
            info = os.lstat(data)
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or (info.st_mode & 0o022 and info.st_uid != os.geteuid())):
                return False
        if keys.is_symlink():
            return False
        if keys.exists():
            return keys.is_dir() and os.access(keys, os.W_OK | os.X_OK)
        if data.exists():
            return os.access(data, os.W_OK | os.X_OK)
        anchor = data.parent
        while not anchor.exists():
            if anchor.parent == anchor:
                return False
            anchor = anchor.parent
        return anchor.is_dir() and not anchor.is_symlink() and os.access(anchor, os.W_OK | os.X_OK)
    except OSError:
        return False

def _generated_facts(path: Path) -> tuple[bool, bool]:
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
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        info = os.lstat(name, dir_fd=parent_fd)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise KeyUnavailable() from None
        os.fsync(parent_fd)
        return
    os.chmod(name, 0o700, dir_fd=parent_fd, follow_symlinks=False)
    info = os.lstat(name, dir_fd=parent_fd)
    if not stat.S_ISDIR(info.st_mode):
        raise KeyUnavailable()
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.fsync(parent_fd)

def _sync_published(path: Path) -> bool:
    try:
        for target, flags in ((path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC),
                              (path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)):
            descriptor = os.open(target, flags)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    except OSError:
        return False
    return True

def _finish_create(keys_fd: int, path: Path) -> bool:
    info = os.fstat(keys_fd)
    if not _owned(info) or info.st_mode & 0o077:
        raise KeyUnavailable()
    for attempt in range(5):
        try:
            found = os.lstat(path.name, dir_fd=keys_fd)
        except FileNotFoundError:
            found = None
        if found is not None and not stat.S_ISREG(found.st_mode):
            raise KeyUnavailable()
        if found is None:
            try:
                _initialize_at(keys_fd, path.name)
            except FileExistsError:
                pass
            else:
                read_keyring(path)
                return True
        else:
            try:
                read_keyring(path)
                return False
            except KeyUnavailable:
                pass
        if attempt == 4:
            raise KeyUnavailable()
        time.sleep(0.2)


def _close(descriptor: int) -> None:
    """Close a descriptor. Closing releases any lock this process holds on it."""
    try:
        os.close(descriptor)
    except OSError:
        pass


def _lock(descriptor: int, operation: int) -> bool:
    """Wait up to LOCK_WAIT for a lock. True means it is held. False means the wait ended.

    Any other error is a refused lock, not a key that is still being written.
    """
    deadline = time.monotonic() + LOCK_WAIT
    while True:
        try:
            fcntl.flock(descriptor, operation | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.05, remaining))
        except OSError:
            raise KeyRefused() from None


def _lock_shared(data_dir: str):
    """Shared lock so a writer can finish. None means no directory. False means the wait ended."""
    try:
        descriptor = os.open(data_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if _lock(descriptor, fcntl.LOCK_SH):
            return descriptor
    except KeyUnavailable:
        _close(descriptor)
        raise
    _close(descriptor)
    return False

def _create_exclusive(path: Path) -> bool:
    keys = path.parent
    data = keys.parent
    anchor = data.parent
    if not anchor.is_dir():
        raise KeyUnavailable()
    anchor_fd = os.open(anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if not _lock(anchor_fd, fcntl.LOCK_EX):
            raise KeyBusy()
        _mkdir_private(anchor_fd, data.name)
        data_fd = os.open(data.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=anchor_fd)
    finally:
        _close(anchor_fd)
    try:
        if not _lock(data_fd, fcntl.LOCK_EX):
            raise KeyBusy()
        _mkdir_private(data_fd, keys.name)
        keys_fd = os.open(keys.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=data_fd)
        try:
            return _finish_create(keys_fd, path)
        finally:
            _close(keys_fd)
    finally:
        _close(data_fd)

def confirm_published(decision: Decision, *, secret_count: int) -> Decision:
    """Sync a generated key and its directory. This takes no directory lock."""
    return _durable(decision, secret_count=secret_count)

def _durable(decision: Decision, *, secret_count: int) -> Decision:
    if decision.state != "ready" or decision.source != "generated" or not decision.location:
        return decision
    if _sync_published(Path(decision.location)):
        return decision
    message = DAMAGED if decision.attention == MADE and secret_count == 0 else UNSYNCED
    return Decision(state="locked", message=message, source="generated", location=decision.location)

def startup(*, demo: bool, operator_file: str, data_dir: str, require_mount: bool, secret_count: int,
            check: str, secrets_open: bool, create: bool = True, inspect: bool = False) -> Decision:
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
    held = None
    if not inspect and data_dir and not operator_file and os.path.isabs(data_dir):
        try:
            held = _lock_shared(data_dir)
        except KeyUnavailable:
            return Decision(state="unavailable" if secret_count == 0 else "locked", message=LOCK_REFUSED,
                            source="generated", location=generated)
    if held is False:
        return Decision(state="unavailable" if secret_count == 0 else "locked", message=BUSY,
                        source="generated", location=generated)
    try:
        if generated and not operator_file:
            generated_present, generated_usable = _generated_facts(Path(generated))
        mounted = bool(data_dir) and not operator_file and require_mount and _separate_mount(data_dir)
        writable = bool(data_dir) and not operator_file and _can_keep(data_dir)
    finally:
        if held is not None:
            _close(held)
    if (not inspect and generated and not operator_file and generated_present and not generated_usable
            and secret_count == 0):
        for _attempt in range(5):
            time.sleep(0.2)
            generated_present, generated_usable = _generated_facts(Path(generated))
            if generated_usable or not generated_present:
                break
    decision = decide(demo=False, operator_file=operator_file, operator_usable=operator_usable,
                      generated_file=generated, generated_present=generated_present,
                      generated_usable=generated_usable, check=check, secrets_open=secrets_open,
                      secret_count=secret_count, data_dir=data_dir, require_mount=require_mount,
                      mounted=mounted, writable=writable)
    if decision.action != "create":
        return decision if inspect else _durable(decision, secret_count=secret_count)
    if not create or inspect:
        return Decision(state="unavailable", message=PENDING, location=generated)
    if not Path(data_dir).is_absolute():
        return Decision(state="unavailable", message=NOWHERE, location=generated)
    path = Path(generated)
    try:
        wrote = _create_exclusive(path)
    except KeyBusy:
        return Decision(state="unavailable" if secret_count == 0 else "locked", message=BUSY,
                        source="generated", location=str(path))
    except KeyRefused:
        return Decision(state="unavailable" if secret_count == 0 else "locked", message=LOCK_REFUSED,
                        source="generated", location=str(path))
    except (OSError, KeyUnavailable):
        present, usable = _generated_facts(path)
        if present and usable and _sync_published(path):
            return Decision(state="ready", message=str(path), source="generated", location=str(path))
        if present:
            return Decision(state="locked", message=DAMAGED, source="generated", location=str(path))
        return Decision(state="unavailable", message=NOWHERE, location=str(path))
    return _durable(Decision(state="ready", message=str(path), source="generated", location=str(path),
                             attention=MADE if wrote else ""), secret_count=secret_count)


def _checkpoint(step: str) -> None:
    """One durable rotation step has finished. A test may stop the process here."""
    return None


def file_state(path: str | Path) -> str:
    """Say whether a key file is missing, damaged, a symlink, or a readable regular file.

    A symlink is reported as ``link`` and is never replaced here. Anything else that
    cannot be read as a key is ``damaged`` and is left byte for byte.
    """
    try:
        info = os.lstat(_path(path))
    except FileNotFoundError:
        return "missing"
    except (OSError, KeyUnavailable):
        return "damaged"
    if stat.S_ISLNK(info.st_mode):
        try:
            read_keyring(path)
        except KeyUnavailable:
            return "damaged"
        return "link"
    if not stat.S_ISREG(info.st_mode):
        return "damaged"
    try:
        read_keyring(path)
    except KeyUnavailable:
        return "damaged"
    return "ready"


def key_lines(path: str | Path) -> list[bytes]:
    """Return the keys in a file ``read_keyring`` accepts, first key first. The file is not written."""
    try:
        read_keyring(path)
        with os.fdopen(os.open(_path(path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as source:
            raw = source.read(FILE_LIMIT + 1)
    except OSError:
        raise KeyUnavailable() from None
    lines = raw.removesuffix(b"\n").split(b"\n")
    if len(raw) > FILE_LIMIT or not 1 <= len(lines) <= 3:
        raise KeyUnavailable()
    return lines


def rotate_token(token: bytes, path: str | Path) -> bytes:
    """Re-encrypt a token with the file's first key. Any key in the file may have sealed it."""
    try:
        if not isinstance(token, bytes) or not 1 <= len(token) <= TOKEN_LIMIT:
            raise KeyUnavailable()
        rotated = read_keyring(path).rotate(token)
        if not isinstance(rotated, bytes) or not 1 <= len(rotated) <= TOKEN_LIMIT:
            raise KeyUnavailable()
        return rotated
    except (OSError, InvalidToken, TypeError, ValueError):
        raise KeyUnavailable() from None


def _held(path: Path, create: bool = False) -> tuple[int, int]:
    """Lock the data directory and open ``keys``. Both descriptors belong to the caller.

    ``create`` makes a missing ``keys`` folder first, with the mode startup uses. A symlink or a
    file in its place is still refused.

    A rotation that already holds the directory reuses that hold. Closing the returned copies
    does not release it. A copy that is not returned is closed.
    """
    if getattr(_rotation, "held", False):
        data_fd, keys_fd = _rotation.fds
        first = os.dup(data_fd)
        try:
            return first, os.dup(keys_fd)
        except BaseException:
            _close(first)
            raise
    data_fd = os.open(path.parent.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not _lock(data_fd, fcntl.LOCK_EX):
            raise KeyBusy()
        try:
            keys_fd = os.open(path.parent.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=data_fd)
        except FileNotFoundError:
            if not create:
                raise
            _mkdir_private(data_fd, path.parent.name)
            keys_fd = os.open(path.parent.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=data_fd)
    except BaseException:
        _close(data_fd)
        raise
    return data_fd, keys_fd


def make_under_hold(path: str | Path) -> bool:
    """Make the generated key inside the hold this thread already has, with startup's checks and modes.

    The hold keeps the data directory locked and ``keys`` open. The folder must be private and owned,
    the file is created exclusively at 0600 and synced, and a symlink in its place is refused.
    True means this call wrote the file.
    """
    name = _path(path)
    if not getattr(_rotation, "held", False):
        raise KeyUnavailable()
    _data_fd, keys_fd = _rotation.fds
    try:
        wrote = _finish_create(keys_fd, name)
        if not _sync_published(name):
            raise KeyUnavailable()
    except OSError:
        raise KeyUnavailable() from None
    return wrote


def discard_unfinished(path: str | Path) -> bool:
    """Remove a regular file this hold's own failed attempt left behind, so the next start can make one.

    Only meant for a path that was missing when the hold began: the hold keeps every other writer out,
    so anything regular there now came from that attempt. Returns True when the name is gone.
    """
    name = _path(path)
    if not getattr(_rotation, "held", False):
        return False
    _data_fd, keys_fd = _rotation.fds
    try:
        found = os.lstat(name.name, dir_fd=keys_fd)
        if not stat.S_ISREG(found.st_mode):
            return False
        os.unlink(name.name, dir_fd=keys_fd)
        os.fsync(keys_fd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def folder_is_private(path: str | Path) -> bool:
    """Whether the folder holding the key is owned by Nyctr with no group or world access."""
    try:
        info = os.lstat(_path(path).parent)
    except (OSError, KeyUnavailable):
        return False
    return stat.S_ISDIR(info.st_mode) and _owned(info) and not info.st_mode & 0o077


def can_keep(data_dir: str) -> bool:
    """Whether the data directory is one startup would keep a key in (owner, mode, no link)."""
    return _can_keep(data_dir)


def on_separate_mount(data_dir: str) -> bool:
    """Whether the data directory is on its own lasting filesystem, the test startup applies."""
    return _separate_mount(data_dir)


def hold_for_rotation(path: str | Path, create: bool = False) -> None:
    """Keep later rotations out until ``release_rotation`` after the caller's commit.

    Two separate opens in this process conflict under the directory lock, the same as another
    process. The in-process gate lets this thread take the lock again without waiting on its own
    descriptor. ``begin_rotation`` and ``finish_rotation`` reuse the held descriptors.
    """
    if getattr(_rotation, "held", False):
        _rotation.depth += 1
        return
    # Before the wait, so a test can see this thread is blocked while another still holds the lock.
    _checkpoint("waiting")
    if not _rotation_gate.acquire(timeout=LOCK_WAIT):
        raise KeyBusy()
    try:
        data_fd, keys_fd = _held(_path(path), create)
    except OSError:
        _rotation_gate.release()
        raise KeyUnavailable() from None
    except BaseException:
        _rotation_gate.release()
        raise
    _rotation.held = True
    _rotation.depth = 1
    _rotation.fds = (data_fd, keys_fd)
    _checkpoint("held")


def release_rotation() -> None:
    """Drop one rotation hold on this thread. A thread that does not hold one returns."""
    depth = getattr(_rotation, "depth", 0)
    if depth > 1:
        _rotation.depth = depth - 1
        return
    if not getattr(_rotation, "held", False):
        return
    data_fd, keys_fd = _rotation.fds
    _rotation.held = False
    _rotation.depth = 0
    _rotation.fds = None
    _close(keys_fd)
    _close(data_fd)
    _rotation_gate.release()


def _lines_at(keys_fd: int, path: Path) -> list[bytes]:
    """Read key lines through the directory descriptor. A symlink is refused."""
    info = os.lstat(path.name, dir_fd=keys_fd)
    if not stat.S_ISREG(info.st_mode):
        raise KeyUnavailable()
    read_keyring(path)
    descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=keys_fd)
    with os.fdopen(descriptor, "rb") as source:
        raw = source.read(FILE_LIMIT + 1)
    lines = raw.removesuffix(b"\n").split(b"\n")
    if len(raw) > FILE_LIMIT or not 1 <= len(lines) <= 3:
        raise KeyUnavailable()
    return lines


def _publish_at(keys_fd: int, path: Path, payload: bytes, step: str) -> None:
    """Write a complete key file beside the current one, sync it, then rename it into place.

    The name that is already in place is not opened for writing. A crash before the rename
    leaves that file as it was.
    """
    if not payload.endswith(b"\n") or len(payload) > FILE_LIMIT:
        raise KeyUnavailable()
    info = os.fstat(keys_fd)
    if not _owned(info) or info.st_mode & 0o077:
        raise KeyUnavailable()
    found = os.lstat(path.name, dir_fd=keys_fd)
    if not stat.S_ISREG(found.st_mode):
        raise KeyUnavailable()
    _lines_at(keys_fd, path)
    temp = "." + path.name + ".new"
    try:
        os.unlink(temp, dir_fd=keys_fd)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(temp, flags, 0o600, dir_fd=keys_fd)
    with os.fdopen(descriptor, "wb") as target:
        os.fchmod(target.fileno(), 0o600)
        target.write(payload)
        target.flush()
        os.fsync(target.fileno())
    os.fsync(keys_fd)
    _checkpoint(step + "-temp")
    os.rename(temp, path.name, src_dir_fd=keys_fd, dst_dir_fd=keys_fd)
    os.fsync(keys_fd)
    _checkpoint(step + "-renamed")


def _turn(path: Path):
    """Lock the key directory. A filesystem error is the same fixed refusal as a key that cannot be read."""
    try:
        return _held(path)
    except OSError:
        raise KeyUnavailable() from None


def begin_rotation(path: str | Path) -> None:
    """Publish ``[new, old]`` when the file holds one key. A pair already in place is kept."""
    name = _path(path)
    data_fd, keys_fd = _turn(name)
    try:
        try:
            lines = _lines_at(keys_fd, name)
            if len(lines) == 1:
                _publish_at(keys_fd, name, Fernet.generate_key() + b"\n" + lines[0] + b"\n", "pair")
            else:
                _checkpoint("pair-kept")
        except OSError:
            raise KeyUnavailable() from None
    finally:
        _close(keys_fd)
        _close(data_fd)


def finish_rotation(path: str | Path, expected: bytes) -> None:
    """Publish ``[new]`` when it is still this rotation's first key. A newer pair is left as it is."""
    name = _path(path)
    data_fd, keys_fd = _turn(name)
    try:
        try:
            lines = _lines_at(keys_fd, name)
            if len(lines) > 1 and isinstance(expected, bytes) and lines[0] == expected:
                _publish_at(keys_fd, name, lines[0] + b"\n", "single")
        except OSError:
            raise KeyUnavailable() from None
    finally:
        _close(keys_fd)
        _close(data_fd)


def retire_key_file(path: str | Path) -> str:
    """Move a valid generated key file aside so the next start can create one.

    The aside name is ``secrets.key.forgotten-<UTC>`` and its mode is 0600. The mode is set
    before the name moves. A mode change that fails leaves the name in place. A damaged file, or
    anything that is not a regular file, stays where it is.
    """
    name = _path(path)
    data_fd, keys_fd = _turn(name)
    try:
        try:
            info = os.lstat(name.name, dir_fd=keys_fd)
            if not stat.S_ISREG(info.st_mode):
                raise KeyUnavailable()
            _lines_at(keys_fd, name)
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            aside = f"{name.name}.forgotten-{stamp}"
            extra = 2
            while True:
                try:
                    os.lstat(aside, dir_fd=keys_fd)
                except FileNotFoundError:
                    break
                aside = f"{name.name}.forgotten-{stamp}-{extra}"
                extra += 1
            descriptor = os.open(name.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=keys_fd)
            try:
                os.fchmod(descriptor, 0o600)
            finally:
                _close(descriptor)
            os.rename(name.name, aside, src_dir_fd=keys_fd, dst_dir_fd=keys_fd)
            os.fsync(keys_fd)
            return aside
        except OSError:
            raise KeyUnavailable() from None
    finally:
        _close(keys_fd)
        _close(data_fd)


if __name__ == "__main__":
    raise SystemExit(main())
