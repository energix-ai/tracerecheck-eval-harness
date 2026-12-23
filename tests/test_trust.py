"""Root runs only what nobody but root can change. Owners are invented, because making real ones needs root."""

import os
import sys
import types
from pathlib import Path

import pytest

from tracerecheck.collector import CollectorError
from tracerecheck.collector import bpftrace as bt
from tracerecheck.collector.record import _require_safe_bpftool
from tracerecheck.collector.trust import only_root_can_change

SOMEBODY = 1000


class Status:
    def __init__(self, mode, uid):
        self.st_mode, self.st_uid = mode, uid


@pytest.fixture
def owners(tmp_path, monkeypatch):
    """Everything belongs to root, except the paths put in this dict. Modes below tmp_path are the real ones."""
    chosen = {}
    real = Path.stat

    def stat(self, **options):
        found = real(self, **options)
        mode = found.st_mode if self.is_relative_to(tmp_path) else found.st_mode & ~0o022
        return Status(mode, chosen.get(self, 0))

    monkeypatch.setattr(Path, "stat", stat)
    return chosen


@pytest.fixture
def install(tmp_path, monkeypatch, owners):
    """venv/ with the package and a python that is a link to a link to usr/python3.99."""
    tmp_path.chmod(0o755)
    files = [
        "home/venv/pyvenv.cfg",
        "home/venv/lib/other.pth",
        "home/venv/lib/tracerecheck/cli.py",
        "home/venv/lib/tracerecheck/__pycache__/cli.pyc",
        "home/venv/lib/tracerecheck/collector/probe.bt",
        "home/venv/lib/tracerecheck/collector/session.py",
        "usr/python3.99",
        "usr/lib/json.py",
        "usr/lib/json.pyc",
        "usr/lib/sitecustomize.py",
    ]
    for name in files:
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch(mode=0o644)
    (tmp_path / "links").mkdir()
    (tmp_path / "links" / "python3").symlink_to("../usr/python3.99")
    (tmp_path / "home" / "venv" / "python").symlink_to(tmp_path / "links" / "python3")
    for directory, _, _ in os.walk(tmp_path):
        Path(directory).chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "home/venv/python"))
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "home/venv"))
    json = types.SimpleNamespace(__file__=f"{tmp_path}/usr/lib/json.py", __cached__=f"{tmp_path}/usr/lib/json.pyc")
    custom = types.SimpleNamespace(__file__=f"{tmp_path}/usr/lib/sitecustomize.py")
    monkeypatch.setattr(sys, "modules", {**sys.modules, "json": json, "sitecustomize": custom})
    return tmp_path


def check(install):
    bt.require_trusted_install(install / "home/venv/lib/tracerecheck/collector/probe.bt")


def test_install_only_root_can_change_is_accepted(install):
    check(install)


EVERY_STEP = [
    ".",
    "home",
    "home/venv",
    "home/venv/pyvenv.cfg",
    "home/venv/lib",
    "home/venv/lib/other.pth",
    "home/venv/lib/tracerecheck",
    "home/venv/lib/tracerecheck/cli.py",
    "home/venv/lib/tracerecheck/__pycache__",
    "home/venv/lib/tracerecheck/__pycache__/cli.pyc",
    "home/venv/lib/tracerecheck/collector",
    "home/venv/lib/tracerecheck/collector/session.py",
    "home/venv/lib/tracerecheck/collector/probe.bt",
    "links",
    "usr",
    "usr/python3.99",
    "usr/lib/json.py",
    "usr/lib/json.pyc",
    "usr/lib/sitecustomize.py",
]


@pytest.mark.parametrize("step", ["/", *EVERY_STEP])
def test_install_another_user_owns_a_part_of_is_refused(install, owners, step):
    owners[install / step] = SOMEBODY
    with pytest.raises(CollectorError, match="can change") as refusal:
        check(install)
    assert f"change {install / step}. " in str(refusal.value)
    assert refusal.value.fix == bt.ROOT_INSTALL


@pytest.mark.parametrize("bits", [0o020, 0o002, 0o1002])
@pytest.mark.parametrize("step", EVERY_STEP)
def test_install_others_can_write_a_part_of_is_refused(install, step, bits):
    """The sticky bit, as on /tmp, makes no exception."""
    path = install / step
    path.chmod(path.stat().st_mode & 0o777 | bits)
    with pytest.raises(CollectorError, match="can change"):
        check(install)


def test_links_that_go_round_in_a_circle_are_refused(install):
    (install / "links" / "python3").unlink()
    (install / "links" / "python3").symlink_to("python3")
    with pytest.raises(CollectorError, match="Too many symbolic links"):
        check(install)


def test_link_that_goes_up(install, owners):
    (install / "links" / "python3").unlink()
    (install / "links" / "python3").symlink_to("../home/../usr/python3.99")
    check(install)
    owners[install / "usr"] = SOMEBODY
    with pytest.raises(CollectorError, match="usr"):
        check(install)


def test_bpftrace_below_a_directory_another_user_owns_is_refused(install, owners):
    owners[install / "usr"] = SOMEBODY
    with pytest.raises(CollectorError, match="can change") as refusal:
        bt.require_bpftrace(install / "usr/python3.99")
    assert "reinstall" in refusal.value.fix


def test_bpftool_somebody_can_change_is_refused_and_a_missing_one_is_not(install, owners):
    def refusal(path):
        try:
            _require_safe_bpftool(path)
        except (CollectorError, OSError) as error:
            return error

    assert refusal(install / "usr/python3.99") is None
    assert refusal(install / "missing") is None
    owners[install / "usr/python3.99"] = SOMEBODY
    assert "can change" in str(refusal(install / "usr/python3.99"))


@pytest.mark.parametrize(
    ("mode", "uid", "expected"),
    [(0o100755, 0, True), (0o100755, SOMEBODY, False), (0o100775, 0, False), (0o100757, 0, False)],
)
def test_rule(mode, uid, expected):
    assert only_root_can_change(Status(mode, uid)) is expected


@pytest.mark.skipif(os.geteuid() == 0, reason="needs an ordinary user")
def test_real_files_of_an_ordinary_user_are_refused(tmp_path):
    probe = tmp_path / "package" / "collector" / "probe.bt"
    probe.parent.mkdir(parents=True)
    probe.touch()
    with pytest.raises(CollectorError, match="can change"):
        bt.require_trusted_install(probe)
