"""Rotation of the key file itself: publish, finish, and set a generated file aside."""

import errno
import os
import threading

from cryptography.fernet import Fernet

from nyctr import secret_key


def _directory(tmp_path):
    data = tmp_path / "data"
    keys = data / "keys"
    keys.mkdir(parents=True)
    os.chmod(data, 0o700)
    os.chmod(keys, 0o700)
    return keys


def _plant(tmp_path, contents):
    path = _directory(tmp_path) / "secrets.key"
    path.write_bytes(contents)
    os.chmod(path, 0o600)
    return path


def test_begin_and_finish_publish_through_the_directory(tmp_path):
    """A held rotation writes the pair, then one line, without opening the live name for writing."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    old = path.read_bytes().splitlines()[0]
    secret_key.hold_for_rotation(path)
    try:
        secret_key.begin_rotation(path)
        lines = path.read_bytes().splitlines()
        assert len(lines) == 2 and lines[1] == old and lines[0] != old
        assert path.stat().st_mode & 0o777 == 0o600
        secret_key.finish_rotation(path, lines[0])
        assert path.read_bytes().splitlines() == [lines[0]]
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        secret_key.release_rotation()


def test_begin_keeps_a_pair_that_is_already_there(tmp_path, monkeypatch):
    """A second begin does not write a third key over a pair that is already in place."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    secret_key.hold_for_rotation(path)
    try:
        secret_key.begin_rotation(path)
        pair = path.read_bytes()

        def refuse():
            raise AssertionError("a third key")

        monkeypatch.setattr(secret_key.Fernet, "generate_key", staticmethod(refuse))
        secret_key.begin_rotation(path)
        assert path.read_bytes() == pair
    finally:
        secret_key.release_rotation()


def test_finish_leaves_a_newer_first_key_in_place(tmp_path):
    """Finishing publishes this rotation's key only when it is still the first line."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    secret_key.hold_for_rotation(path)
    try:
        secret_key.begin_rotation(path)
        current = path.read_bytes().splitlines()[0]
        newer = Fernet.generate_key()
        path.write_bytes(newer + b"\n" + current + b"\n")
        path.chmod(0o600)
        secret_key.finish_rotation(path, current)
        assert path.read_bytes().splitlines() == [newer, current]
    finally:
        secret_key.release_rotation()


def test_a_stop_before_the_rename_leaves_the_previous_file(tmp_path, monkeypatch):
    """A stop after the temporary file is written leaves the name that was already there."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    original = path.read_bytes()

    def stop(step):
        if step == "pair-temp":
            raise RuntimeError(step)

    monkeypatch.setattr(secret_key, "_checkpoint", stop)
    secret_key.hold_for_rotation(path)
    try:
        try:
            secret_key.begin_rotation(path)
        except RuntimeError as error:
            assert str(error) == "pair-temp"
        else:
            raise AssertionError("the write was not stopped")
    finally:
        secret_key.release_rotation()
    assert path.read_bytes() == original


def test_retire_sets_a_readable_file_aside_and_leaves_a_damaged_one(tmp_path):
    """A readable generated file is renamed aside at mode 0600. A damaged file stays byte for byte."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    secret_key.hold_for_rotation(path)
    try:
        aside_name = secret_key.retire_key_file(path)
    finally:
        secret_key.release_rotation()
    aside = path.parent / aside_name
    assert not path.exists()
    assert aside.name.startswith("secrets.key.forgotten-")
    assert aside.is_file() and aside.stat().st_mode & 0o777 == 0o600
    damaged = b"not-a-key\n"
    path.write_bytes(damaged)
    path.chmod(0o600)
    secret_key.hold_for_rotation(path)
    try:
        try:
            secret_key.retire_key_file(path)
        except secret_key.KeyUnavailable:
            pass
        else:
            raise AssertionError("a damaged file was moved")
    finally:
        secret_key.release_rotation()
    assert path.read_bytes() == damaged
    assert list(path.parent.glob("secrets.key.forgotten-*")) == [aside]


def test_retire_sets_the_mode_before_the_name_moves(tmp_path, monkeypatch):
    """The aside is mode 0600 before its name changes."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    path.chmod(0o640)
    order = []
    real_fchmod, real_rename = os.fchmod, os.rename

    def fchmod(*args, **kwargs):
        order.append("mode")
        return real_fchmod(*args, **kwargs)

    def rename(*args, **kwargs):
        order.append("name")
        return real_rename(*args, **kwargs)

    monkeypatch.setattr(os, "fchmod", fchmod)
    monkeypatch.setattr(os, "rename", rename)
    secret_key.hold_for_rotation(path)
    try:
        aside_name = secret_key.retire_key_file(path)
    finally:
        secret_key.release_rotation()
    aside = path.parent / aside_name
    assert order == ["mode", "name"]
    assert not path.exists()
    assert aside.stat().st_mode & 0o777 == 0o600


def test_a_failed_mode_change_leaves_the_live_name(tmp_path, monkeypatch):
    """A mode change that fails does not move the live name, and no aside is created."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    path.chmod(0o640)

    def refuse_mode(*args, **kwargs):
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", refuse_mode)
    secret_key.hold_for_rotation(path)
    try:
        try:
            secret_key.retire_key_file(path)
        except secret_key.KeyUnavailable:
            pass
        else:
            raise AssertionError("the mode change was allowed")
    finally:
        secret_key.release_rotation()
    assert path.is_file() and path.stat().st_mode & 0o777 == 0o640
    assert list(path.parent.glob("*.forgotten-*")) == []


def test_retire_does_not_follow_a_symlink(tmp_path):
    """A link at the generated name is not renamed, and the file it points at is not changed."""
    keys = _directory(tmp_path)
    target = tmp_path / "operator.key"
    target.write_bytes(Fernet.generate_key() + b"\n")
    target.chmod(0o600)
    link = keys / "secrets.key"
    link.symlink_to(target)
    before, inode = target.read_bytes(), target.stat().st_ino
    secret_key.hold_for_rotation(link)
    try:
        try:
            secret_key.retire_key_file(link)
        except secret_key.KeyUnavailable:
            pass
        else:
            raise AssertionError("a symlink was moved")
    finally:
        secret_key.release_rotation()
    assert link.is_symlink() and target.read_bytes() == before and target.stat().st_ino == inode
    assert list(keys.glob("*.forgotten-*")) == []


def test_a_second_thread_waits_until_this_thread_releases_the_hold(tmp_path):
    """The next caller reaches the wait at once and takes the lock only after both depths are released."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    secret_key.hold_for_rotation(path)
    secret_key.hold_for_rotation(path)
    waiting, held = threading.Event(), threading.Event()
    original = secret_key._checkpoint

    def stop(step):
        if step == "waiting":
            waiting.set()
        elif step == "held":
            held.set()

    secret_key._checkpoint = stop
    errors = []

    def second():
        try:
            secret_key.hold_for_rotation(path)
            secret_key.release_rotation()
        except Exception as exc:  # noqa: BLE001 - the main thread reports the worker's failure
            errors.append(exc)

    worker = threading.Thread(target=second)
    worker.start()
    try:
        assert waiting.wait(30)
        assert not held.is_set()
        secret_key.release_rotation()
        assert not held.is_set()
        secret_key.release_rotation()
        assert held.wait(30)
        worker.join(30)
        assert not worker.is_alive()
        assert errors == []
    finally:
        secret_key._checkpoint = original
        secret_key.release_rotation()
        secret_key.release_rotation()


def test_a_failed_second_copy_closes_the_first(tmp_path, monkeypatch):
    """A copy the caller never receives is closed, and the next hold can take the directory."""
    path = _plant(tmp_path, Fernet.generate_key() + b"\n")
    size = path.stat().st_size
    secret_key.hold_for_rotation(path)
    real = os.dup
    copied = []

    def second_copy_fails(descriptor):
        if copied:
            raise OSError(errno.EMFILE, "Too many open files")
        made = real(descriptor)
        copied.append(made)
        return made

    monkeypatch.setattr(os, "dup", second_copy_fails)
    try:
        try:
            secret_key.begin_rotation(path)
        except secret_key.KeyUnavailable:
            pass
        else:
            raise AssertionError("the second copy was made")
        assert copied
        try:
            os.fstat(copied[0])
        except OSError as error:
            assert error.errno == errno.EBADF
        else:
            raise AssertionError("the first copy stayed open")
        assert path.stat().st_size == size
    finally:
        secret_key.release_rotation()
    secret_key.hold_for_rotation(path)
    secret_key.release_rotation()


def test_the_hold_docstring_says_threads_conflict_on_the_directory_lock():
    """The directory lock does apply to two opens in this process. The gate is for re-entry."""
    text = secret_key.hold_for_rotation.__doc__ or ""
    assert "does not keep other threads" not in text
    assert "conflict" in text
