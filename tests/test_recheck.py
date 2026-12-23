import hashlib
import json
import os

import pytest

from tracerecheck import recheck as module
from tracerecheck.recheck import MANIFEST_NAME, MAX_MANIFEST_BYTES, MAX_VERSION_CHARS, Verdict, recheck

GOOD = {"attempt": "a1", "version": "1.4.2"}


@pytest.fixture
def manifest(tmp_path):
    def write(payload):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        (tmp_path / MANIFEST_NAME).write_bytes(body)
        return tmp_path

    return write


def unknown(folder, reason):
    result = recheck(folder, "a1", "1.4.2")
    assert result.verdict is Verdict.UNKNOWN
    assert reason in result.reason
    assert result.observed is None


def test_match_reports_the_hash_of_the_bytes_read(manifest):
    result = recheck(manifest(GOOD), "a1", "1.4.2")
    assert (result.verdict, result.observed) == (Verdict.MATCH, "1.4.2")
    assert result.sha256 == hashlib.sha256(json.dumps(GOOD).encode()).hexdigest()


@pytest.mark.parametrize("written", ["1.3.9", "1.4", "1.4.20", " 1.4.2", "1.4.2 ", "v1.4.2"])
def test_anything_but_the_exact_version_is_a_mismatch(manifest, written):
    result = recheck(manifest(GOOD | {"version": written}), "a1", "1.4.2")
    assert (result.verdict, result.observed) == (Verdict.MISMATCH, written)


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (b"", "not usable JSON"),
        (b"\xff\xfe not json", "not usable JSON"),
        (b"[" * 200_000, "not usable JSON"),
        (b'{"attempt": "a1", "version": "1.3.9", "version": "1.4.2"}', "not usable JSON"),
        ([1, 2], "not a JSON object"),
        (GOOD | {"attempt": "a2"}, "different attempt"),
        ({"version": "1.4.2"}, "different attempt"),
        ({"attempt": "a1"}, "no usable version"),
        (GOOD | {"version": "  "}, "no usable version"),
        (GOOD | {"version": 142}, "no usable version"),
    ],
)
def test_unusable_content(manifest, payload, reason):
    unknown(manifest(payload), reason)


def test_overlong_version_is_not_used_even_if_the_claim_is_the_same(manifest):
    longest = "1" * MAX_VERSION_CHARS
    folder = manifest(GOOD | {"version": longest})
    assert recheck(folder, "a1", longest).verdict is Verdict.MATCH
    folder = manifest(GOOD | {"version": longest + "1"})
    result = recheck(folder, "a1", longest + "1")
    assert (result.verdict, result.observed) == (Verdict.UNKNOWN, None)


def test_missing_file_and_folder(tmp_path):
    unknown(tmp_path, "No such file")
    unknown(tmp_path / "nowhere", "No such file")


def test_folder_that_is_a_file(tmp_path):
    (tmp_path / "file").touch()
    unknown(tmp_path / "file", "Not a directory")


def test_path_too_long(tmp_path):
    unknown(tmp_path / ("x" * 5000), "too long")


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_no_permission_on_file_or_folder(manifest):
    folder = manifest(GOOD)
    (folder / MANIFEST_NAME).chmod(0)
    unknown(folder, "Permission denied")
    folder.chmod(0)
    try:
        unknown(folder, "Permission denied")
    finally:
        folder.chmod(0o700)


def test_symbolic_link(tmp_path):
    (tmp_path / "real.json").write_text(json.dumps(GOOD))
    (tmp_path / MANIFEST_NAME).symlink_to("real.json")
    unknown(tmp_path, "symbolic link")


def test_directory(tmp_path):
    (tmp_path / MANIFEST_NAME).mkdir()
    unknown(tmp_path, "Is a directory")


def test_pipe_does_not_block(tmp_path):
    os.mkfifo(tmp_path / MANIFEST_NAME)
    unknown(tmp_path, "not a regular file")


def test_huge_file_is_not_read_whole(manifest, monkeypatch):
    folder = manifest(GOOD)
    os.truncate(folder / MANIFEST_NAME, 3 << 30)
    hashed = []
    monkeypatch.setattr(module.hashlib, "sha256", lambda body: hashed.append(len(body)))
    unknown(folder, f"larger than {MAX_MANIFEST_BYTES} bytes")
    assert hashed == []


def test_largest_allowed_file(manifest):
    body = json.dumps(GOOD).encode()
    folder = manifest(body + b" " * (MAX_MANIFEST_BYTES - len(body)))
    assert recheck(folder, "a1", "1.4.2").verdict is Verdict.MATCH


def _delete(path):
    path.unlink()


def _replace(path):
    other = path.with_name("other")
    other.write_text(json.dumps(GOOD))
    other.rename(path)


def _replace_by_link(path):
    path.unlink()
    path.symlink_to("other")


def _append(path):
    with path.open("a") as handle:
        handle.write(" ")


@pytest.mark.parametrize("change", [_delete, _replace, _replace_by_link, _append])
def test_change_while_reading(manifest, monkeypatch, change):
    folder = manifest(GOOD)
    real_fdopen = os.fdopen

    def fdopen(fd, *args, **kwargs):
        handle = real_fdopen(fd, *args, **kwargs)

        class Raw:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                handle.close()

            def fileno(self):
                return handle.fileno()

            def read(self, size):
                body = handle.read(size)
                change(folder / MANIFEST_NAME)
                return body

        return Raw()

    monkeypatch.setattr(module.os, "fdopen", fdopen)
    unknown(folder, "No such file" if change is _delete else "changed while")


@pytest.mark.parametrize("swap", [os.mkfifo, lambda path: path.symlink_to("real.json")])
def test_swap_just_before_opening(manifest, monkeypatch, swap):
    """There is no check before the open that a swap could slip behind."""
    folder = manifest(GOOD)
    (folder / "real.json").write_text(json.dumps(GOOD))
    real_open = os.open

    def swapping_open(path, flags, *args):
        path.unlink()
        swap(path)
        return real_open(path, flags, *args)

    monkeypatch.setattr(module.os, "open", swapping_open)
    assert recheck(folder, "a1", "1.4.2").verdict is Verdict.UNKNOWN
