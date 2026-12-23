"""The package's own promises: one version, the probe shipped with it, and a README that tells the truth."""

import os
import re
import subprocess
import sys
import tomllib
from importlib import resources
from pathlib import Path

import pytest

import tracerecheck

ROOT = Path(__file__).parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def console_blocks():
    """(commands, expected output) of every ``console`` block that the README marks as tested."""
    blocks = re.findall(r"<!-- tested -->\n```console\n(.*?)```", README, re.DOTALL)
    for block in blocks:
        commands = [line[2:] for line in block.splitlines() if line.startswith("$ ")]
        yield "\n".join(commands), "".join(f"{x}\n" for x in block.splitlines() if not x.startswith("$ "))


def test_version_is_the_same_in_both_places():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == tracerecheck.__version__


def test_probe_is_part_of_the_package():
    probe = resources.files("tracerecheck.collector") / "probe.bt"
    assert "kfunc:vmlinux:security_file_open" in probe.read_text()


@pytest.mark.parametrize(("commands", "expected"), list(console_blocks()))
def test_readme_output_is_real(tmp_path, commands, expected):
    (tmp_path / "examples").symlink_to(ROOT / "examples")
    path = f"{Path(sys.executable).parent}:{os.environ['PATH']}"
    done = subprocess.run(
        ["bash", "-c", commands], cwd=tmp_path, env={"PATH": path}, capture_output=True, text=True, check=False
    )
    assert done.stdout == expected, done.stderr


def test_nobody_is_told_to_install_a_name_that_is_not_ours_yet():
    """Until the package is on PyPI, "pip install tracerecheck" would run whatever a stranger put there."""
    from tracerecheck.collector.bpftrace import ROOT_INSTALL, SOURCE

    texts = [README, *(path.read_text() for path in (ROOT / "src").rglob("*.py")), ROOT_INSTALL]
    for text in texts:
        assert not re.search(
            r"install (?:-\S+ )*[\"']?tracerecheck\b", text.replace('Not "pip install tracerecheck"', "")
        )
    addresses = re.findall(r"git\+https:[^\s\"'`]*", README)
    assert addresses == [SOURCE, SOURCE]


def test_install_address_is_this_repository_and_needs_no_tag():
    from tracerecheck.collector.bpftrace import SOURCE

    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert f"git+{project['urls']['Homepage']}" == SOURCE
    assert "@" not in SOURCE


def test_actions_are_pinned_to_a_commit():
    used = re.findall(r"uses: (\S+)", (ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert len(used) >= 2
    assert all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action) for action in used)


def test_readme_has_tested_blocks():
    assert len(list(console_blocks())) >= 2


def test_readme_lists_every_exit_code():
    from tracerecheck import cli

    codes = {value for name, value in vars(cli).items() if name.startswith("EXIT_")}
    assert codes == {int(code) for code in re.findall(r"^\| (\d+) \|", README, re.MULTILINE)}
