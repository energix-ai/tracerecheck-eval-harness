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


def test_readme_shows_the_rules_of_the_example():
    rules = (ROOT / "examples" / "audit" / "rules.toml").read_text(encoding="utf-8")
    assert f"```toml\n{rules[rules.index('[[rule]]') :]}```" in README


def test_version_is_the_same_in_both_places():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == tracerecheck.__version__


def test_probe_does_not_make_bpftrace_walk_the_cgroup_tree():
    """bpftrace 0.20.2 aborts when a cgroup disappears during the walk, and the recording breaks off."""
    probe = (resources.files("tracerecheck.collector") / "probe.bt").read_text(encoding="utf-8")
    code = re.sub(r"/\*.*?\*/", "", probe, flags=re.DOTALL)
    assert "cgroup_path" not in code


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


def test_root_is_told_to_install_this_version_and_to_build_nothing():
    """PyPI shows the README of the release. A number forgotten there would make root install an older version."""
    from tracerecheck.collector.bpftrace import ROOT_INSTALL

    install = f"sudo /opt/tracerecheck/bin/pip install --only-binary :all: tracerecheck=={tracerecheck.__version__}"
    assert f"$ {install}\n" in README
    assert ROOT_INSTALL.endswith(f"&& {install}")
    assert set(re.findall(r"tracerecheck==([^\s`'\"]+)", README)) == {tracerecheck.__version__}
    assert "git+" not in README + ROOT_INSTALL


def test_readme_links_work_outside_the_repository():
    """PyPI shows the README without the files next to it, so a relative link leads nowhere there."""
    home = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["urls"]["Homepage"]
    targets = re.findall(r"\]\(([^)]*)\)|^\[[^\]]+\]: (\S+)$", README, re.MULTILINE)
    targets = [inline or reference for inline, reference in targets]
    files = [target.removeprefix(f"{home}/blob/main/") for target in targets if target.startswith(f"{home}/blob/")]
    assert len(files) >= 5
    assert all(target.startswith("https://") for target in targets)
    assert [name for name in files if not (ROOT / name).is_file()] == []


@pytest.mark.parametrize("workflow", ["ci.yml", "release.yml"])
def test_actions_are_pinned_to_a_commit(workflow):
    text = (ROOT / ".github" / "workflows" / workflow).read_text()
    used = re.findall(r"uses: (\S+)", text)
    assert len(used) >= 2
    assert all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action) for action in used)
    assert len(re.findall(r'^ +checksum: "[0-9a-f]{64}"', text, re.MULTILINE)) == text.count("setup-uv@")


def test_readme_has_tested_blocks():
    assert len(list(console_blocks())) >= 2


def test_readme_lists_every_exit_code():
    from tracerecheck import cli

    codes = {value for name, value in vars(cli).items() if name.startswith("EXIT_")}
    assert codes == {int(code) for code in re.findall(r"^\| (\d+) \|", README, re.MULTILINE)}
