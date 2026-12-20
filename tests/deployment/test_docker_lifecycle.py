"""Opt-in lifecycle of the key Nyctr keeps for typed keys, in real containers.

Run with NYCTR_DOCKER_LIFECYCLE=1 and a working Docker. It builds the image (or uses
NYCTR_LIFECYCLE_IMAGE), starts it as UID 10001 with a read-only root, a key volume and a
separate database volume, and walks the life of the key: made on first start, kept when the
container is replaced, locked when the key volume is lost, ready again when it is restored.
It also kills the process during startup. All values are made up. Nothing is printed from a
key file; the test compares fingerprints inside the helper container and reports only
whether they match.
"""

import http.cookiejar
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.environ.get("NYCTR_DOCKER_LIFECYCLE") != "1",
                                reason="Set NYCTR_DOCKER_LIFECYCLE=1 to run the Docker lifecycle test")
ADMIN = ("keeper@nyctr.test", "lifecycle-only-passphrase")
TYPED = "CANARY-lifecycle-key-3c1d"
SERVER_KEY = "fabricated-server-key-41aa"


def docker(*args, check=True, timeout=120):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False)
    if check and result.returncode:
        raise AssertionError(f"docker {args[0]} failed: {result.stderr.strip()[:300]}")
    return result.stdout.strip()


def logs(name):
    """The last lines a container wrote, for a failure message. Keys are never logged."""
    result = subprocess.run(["docker", "logs", "--tail", "8", name], capture_output=True, text=True, check=False)
    return (result.stdout + result.stderr).strip()[-600:]


class Rig:
    """One image, one database volume, and as many key volumes as the story needs."""

    def __init__(self, image):
        self.image, self.tag = image, uuid.uuid4().hex[:8]
        self.volumes = []
        self.database = self.volume("db")
        self.keys = self.volume("keys")
        self.running = []
        self.chown(self.database, "/var/lib/nyctr-db")

    def volume(self, role):
        name = f"nyctr-lifecycle-{self.tag}-{role}"
        docker("volume", "create", name)
        self.volumes.append(name)
        return name

    def chown(self, volume, path):
        docker("run", "--rm", "-u", "0", "--entrypoint", "chown", "-v", f"{volume}:{path}",
               self.image, "10001:10001", path)

    def start(self, keys, port=None, extra=()):
        port = port or free_port()
        name = f"nyctr-lifecycle-{self.tag}-{len(self.running)}"
        docker("run", "-d", "--name", name, "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp:size=32m,mode=1777",
               "-p", f"127.0.0.1:{port}:8080",
               "-v", f"{keys}:/var/lib/nyctr", "-v", f"{self.database}:/var/lib/nyctr-db",
               "-e", "NYCTR_MODE=live", "-e", "NYCTR_DATABASE_URL=sqlite:////var/lib/nyctr-db/live.db",
               "-e", f"NYCTR_PUBLIC_URL=http://localhost:{port}", "-e", "NYCTR_COOKIE_SECURE=false",
               "-e", f"NYCTR_BOOTSTRAP_ADMIN_EMAIL={ADMIN[0]}", "-e", f"NYCTR_BOOTSTRAP_ADMIN_PASSWORD={ADMIN[1]}",
               "-e", "NYCTR_MODEL_HOSTS=llm.example", "-e", f"NYCTR_MODEL_SECRET_MAIN={SERVER_KEY}",
               *extra, self.image)
        self.running.append(name)
        return Console(name, port)

    def files(self, volume, script):
        """Run a short script as UID 10001 over a key volume and return what it prints."""
        return docker("run", "--rm", "--read-only", "--entrypoint", "python", "-v", f"{volume}:/k:ro",
                      self.image, "-c", script)

    def fingerprint(self, volume):
        """A short digest of the key file, or 'none'. Never the key itself."""
        return self.files(volume, "import hashlib,pathlib;p=pathlib.Path('/k/keys/secrets.key');"
                                  "print(hashlib.sha256(p.read_bytes()).hexdigest()[:16] if p.is_file() else 'none')")

    def listing(self, volume):
        return self.files(volume, "import os;print(sorted(os.listdir('/k/keys')) if os.path.isdir('/k/keys') else 'none');"
                                  "print(oct(os.stat('/k/keys/secrets.key').st_mode & 0o777) if os.path.isfile('/k/keys/secrets.key') else '')")

    def remove(self):
        for name in self.running:
            docker("rm", "-f", name, check=False)
        for name in self.volumes:
            docker("volume", "rm", "-f", name, check=False)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Console:
    """A signed-in administrator talking to one container."""

    def __init__(self, name, port):
        self.name, self.base = name, f"http://127.0.0.1:{port}"
        self.origin = f"http://localhost:{port}"
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = None

    def call(self, path, body=None, method=None):
        headers = {"Accept": "application/json", "Origin": self.origin}
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        data = None if body is None else json.dumps(body).encode()
        if data:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, headers=headers,
                                         method=method or ("POST" if data else "GET"))
        try:
            response = self.http.open(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        payload = response.read()
        return response.status, (json.loads(payload) if payload[:1] in b"{[" else payload.decode())

    def wait(self, seconds=60):
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                if self.call("/api/health")[0] == 200:
                    return self
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(0.5)
        raise AssertionError(f"{self.name} did not become healthy: {logs(self.name)}")

    def sign_in(self):
        assert self.call("/api/auth/login", {"email": ADMIN[0], "password": ADMIN[1]})[0] == 200
        self.csrf = self.call("/api/auth/me")[1]["csrf_token"]
        return self

    def keys(self):
        status, body = self.sign_in().call("/api/secrets/status")
        assert status == 200
        return body

    def model(self, **fields):
        body = {"endpoint": "https://llm.example/v1", "model": "local/reasoner", "secret_ref": "", "trace": "off",
                "timeout_seconds": 30, "credential": "stored", "key_action": "replace",
                "expected_secret_revision": None, **fields}
        return self.call("/api/model", body, "PUT")


@pytest.fixture(scope="module")
def image():
    chosen = os.environ.get("NYCTR_LIFECYCLE_IMAGE")
    if chosen:
        return chosen
    docker("build", "-q", "-t", "nyctr:lifecycle", str(ROOT), timeout=900)
    return "nyctr:lifecycle"


@pytest.fixture
def rig(image):
    made = Rig(image)
    try:
        yield made
    finally:
        made.remove()


def test_the_key_is_made_kept_lost_and_restored(rig):
    first = rig.start(rig.keys).wait()
    status = first.keys()
    assert (status["state"], status["source"], status["count"]) == ("ready", "generated", 0)
    assert status["attention"], "the first start says Nyctr made its key"
    listing = rig.listing(rig.keys)
    assert "['secrets.key']" in listing and "0o600" in listing
    made = rig.fingerprint(rig.keys)
    assert made != "none"

    saved, _ = first.model(api_key=TYPED)
    assert saved == 200
    assert first.keys()["count"] == 1

    # Replace the container: the key and the saved key both survive, and no new key is made.
    docker("rm", "-f", first.name)
    second = rig.start(rig.keys).wait()
    status = second.keys()
    assert (status["state"], status["count"]) == ("ready", 1)
    assert rig.fingerprint(rig.keys) == made

    # Lose the key volume. The saved key cannot be opened, nothing is made to take its place,
    # the console still serves, and the model says why it is off.
    docker("rm", "-f", second.name)
    empty = rig.volume("empty")
    third = rig.start(empty).wait()
    status = third.keys()
    assert (status["state"], status["count"]) == ("locked", 1)
    assert status["message"] == ("The key that unlocks saved keys is missing. "
                                 "Restore it from your backup. Nothing was sent.")
    assert rig.fingerprint(empty) == "none", "a locked store never makes a replacement key"
    shown = third.call("/api/model")
    assert shown[0] == 200 and shown[1]["problem"], "the model says why it is off"
    docker("rm", "-f", third.name)

    # Restore the volume: ready again, same key.
    fourth = rig.start(rig.keys).wait()
    status = fourth.keys()
    assert (status["state"], status["count"]) == ("ready", 1)
    assert rig.fingerprint(rig.keys) == made

    # Lose it again. While the store is locked, a model that names a server secret still
    # works, and choosing it drops the saved key that can no longer be opened.
    docker("rm", "-f", fourth.name)
    fifth = rig.start(rig.volume("empty-again")).wait()
    assert fifth.keys()["state"] == "locked"
    revision = fifth.call("/api/model")[1]["credential"]["revision"]
    switched, body = fifth.model(secret_ref="NYCTR_MODEL_SECRET_MAIN", credential="reference",
                                 key_action="remove", expected_secret_revision=revision)
    assert switched == 200 and body["key"] == "reference" and not body["problem"]


def test_starts_that_are_killed_leave_at_most_one_untouched_key_file(rig):
    """Kills land at fixed delays, so they seldom fall inside the few microseconds of a write.

    This shows that repeated killed starts leave no stray file and never rewrite a file they
    left. It does not show what an interrupted write does; the unit tests stop inside it.
    """
    # Build the database first, with a throwaway key volume, so that what is killed is the
    # making of the key and not the building of a new database.
    scratch = rig.volume("scratch")
    prepared = rig.start(scratch).wait()
    docker("rm", "-f", prepared.name)
    docker("volume", "rm", "-f", scratch, check=False)
    for delay in (0.4, 0.9, 1.4, 2.0, 2.8):
        racer = rig.start(rig.keys)
        time.sleep(delay)
        docker("kill", "-s", "KILL", racer.name, check=False)
        docker("rm", "-f", racer.name, check=False)
    before = rig.fingerprint(rig.keys)
    final = rig.start(rig.keys).wait()
    status = final.keys()
    after = rig.fingerprint(rig.keys)
    names = rig.listing(rig.keys).splitlines()[0]
    assert names in ("none", "['secrets.key']"), f"nothing but the key file belongs here: {names}"
    if before != "none":
        assert after == before, "a file left by an interrupted start is never rewritten"
    if status["state"] == "ready":
        assert after != "none"
        assert final.model(api_key=TYPED)[0] == 200
    else:
        # A damaged key is left for its owner to move aside; the start did not guess.
        assert status["state"] == "locked" and after == before
        docker("rm", "-f", final.name)
        docker("run", "--rm", "-u", "0", "--entrypoint", "mv", "-v", f"{rig.keys}:/k", rig.image,
               "/k/keys/secrets.key", "/k/keys/secrets.key.damaged")
        again = rig.start(rig.keys).wait()
        assert again.keys()["state"] == "ready"


def test_a_key_file_the_operator_provides_wins_and_is_never_written(rig):
    """The file is root:10001 0440 behind a symlink, the way a mounted Secret arrives."""
    provided = rig.volume("provided")
    rig.chown(provided, "/k")
    docker("run", "--rm", "-u", "0", "--entrypoint", "chmod", "-v", f"{provided}:/k", rig.image, "0700", "/k")
    docker("run", "--rm", "--read-only", "--entrypoint", "python", "-v", f"{provided}:/k", rig.image,
           "-m", "nyctr.secret_key", "init", "/k/secrets.key")
    docker("run", "--rm", "-u", "0", "--entrypoint", "sh", "-v", f"{provided}:/k", rig.image, "-c",
           "mkdir /k/..data && mv /k/secrets.key /k/..data/secrets.key && chown 0:10001 /k/..data/secrets.key"
           " && chmod 0440 /k/..data/secrets.key && ln -s ..data/secrets.key /k/secrets.key")
    digest = ("import hashlib,pathlib;print(hashlib.sha256(pathlib.Path('/k/secrets.key').read_bytes())"
              ".hexdigest()[:16])")
    before = rig.files(provided, digest)
    console = rig.start(rig.keys, extra=("-v", f"{provided}:/etc/nyctr/provided:ro",
                                         "-e", "NYCTR_SECRET_KEY_FILE=/etc/nyctr/provided/secrets.key")).wait()
    status = console.keys()
    assert (status["state"], status["source"]) == ("ready", "server")
    assert console.model(api_key=TYPED)[0] == 200
    assert rig.files(provided, digest) == before
    assert rig.fingerprint(rig.keys) == "none", "Nyctr makes no key of its own beside the one it was given"


def as_root(rig, folder, script, check=True):
    """Run a shell script as root over a host folder standing in for a cluster volume."""
    docker("run", "--rm", "-u", "0", "--entrypoint", "sh", "-v", f"{folder}:/v", rig.image, "-c", script,
           check=check)


def test_a_volume_handed_over_with_group_ownership_only_still_holds_the_key(rig, tmp_path):
    """A cluster volume with fsGroup arrives owned by root and writable by the group.

    Nyctr will not keep a key in a directory someone else owns and others can write to, so the
    chart points the data directory at a folder inside the volume that Nyctr makes private.
    A host folder stands in for the volume, because Docker would reset a named volume's owner.
    """
    handed = tmp_path / "handed"
    handed.mkdir()
    data = ("-e", "NYCTR_DATA_DIR=/var/lib/nyctr/data")
    try:
        as_root(rig, handed, "chown 0:10001 /v && chmod 2775 /v")
        # With the data directory at the mount itself, Nyctr refuses to keep a key there.
        bare = rig.start(handed).wait()
        assert bare.keys()["state"] == "unavailable"
        docker("rm", "-f", bare.name)
        console = rig.start(handed, extra=data).wait()
        assert console.keys()["state"] == "ready"
        assert console.model(api_key=TYPED)[0] == 200
        docker("rm", "-f", console.name)
        # A restart on the same folder reads the key and makes no second one.
        again = rig.start(handed, extra=data).wait()
        assert (again.keys()["state"], again.keys()["count"]) == ("ready", 1)
        docker("rm", "-f", again.name)
    finally:
        as_root(rig, handed, f"rm -rf /v/data /v/keys && chown {os.getuid()}:{os.getgid()} /v && chmod 0755 /v", check=False)


def test_a_permission_walk_over_a_restored_volume_locks_the_key_until_it_is_set_back(rig, tmp_path):
    """The chart README says what to do after Kubernetes rewrites permissions on a restored volume."""
    restored = tmp_path / "restored"
    restored.mkdir()
    data = ("-e", "NYCTR_DATA_DIR=/var/lib/nyctr/data")
    try:
        as_root(rig, restored, "chown 0:10001 /v && chmod 2775 /v")
        first = rig.start(restored, extra=data).wait().sign_in()
        assert first.model(api_key=TYPED)[0] == 200
        docker("rm", "-f", first.name)
        # What the kubelet does to every file and folder when the volume's root does not match.
        as_root(rig, restored, "find /v -type d -exec chmod 2770 {} + && find /v -type f -exec chmod 0660 {} +")
        walked = rig.start(restored, extra=data).wait()
        status = walked.keys()
        assert (status["state"], status["count"]) == ("locked", 1)
        docker("rm", "-f", walked.name)
        # The README's cure: folders 0700, the key 0600, all owned by 10001.
        as_root(rig, restored, "chown -R 10001:10001 /v/data && chmod 0700 /v/data /v/data/keys"
                               " && chmod 0600 /v/data/keys/secrets.key")
        cured = rig.start(restored, extra=data).wait()
        status = cured.keys()
        assert (status["state"], status["count"]) == ("ready", 1)
    finally:
        as_root(rig, restored, f"rm -rf /v/data /v/keys && chown {os.getuid()}:{os.getgid()} /v && chmod 0755 /v", check=False)


def test_forget_after_losing_the_key_volume_makes_the_keys_folder(rig):
    """The deploy README says Forget makes the missing keys folder itself for the key Nyctr generates."""
    first = rig.start(rig.keys).wait()
    first.keys()
    assert first.model(api_key=TYPED)[0] == 200
    docker("rm", "-f", first.name)
    empty = rig.volume("empty")
    lost = rig.start(empty).wait().sign_in()
    # Nyctr made a key on this start. Take the folder away, as a replaced volume would leave it.
    as_root(rig, empty, "rm -rf /v/keys")
    status, body = lost.call("/api/secrets/forget", {"confirm": "forget"})
    assert status == 200, body
    assert body["count"] == 0
    docker("rm", "-f", lost.name)
    found = docker("run", "--rm", "-u", "0", "--entrypoint", "sh", "-v", f"{empty}:/v", rig.image, "-c",
                   "stat -c '%F %a %u' /v/keys")
    assert found == "directory 700 10001"
    again = rig.start(empty).wait().sign_in()
    status = again.keys()
    assert (status["state"], status["count"]) == ("ready", 0)
    assert again.model(api_key=TYPED)[0] == 200
    record = [row for row in again.call("/api/audit")[1] if row["action"] == "secrets.forgotten"][0]
    assert record["details"]["file"] == "none to set aside" and TYPED not in json.dumps(record)
