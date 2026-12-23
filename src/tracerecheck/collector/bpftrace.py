"""How bpftrace is started, and what is checked before it is."""

from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path

from .model import CollectorError
from .trust import Rule, code_sources, first_untrusted, first_untrusted_source, only_root_can_change

BPFTRACE = Path("/usr/bin/bpftrace")
PROBE = Path(__file__).absolute().with_name("probe.bt")
CGROUP_FS = Path("/sys/fs/cgroup")
UNPRIVILEGED_BPF = Path("/proc/sys/kernel/unprivileged_bpf_disabled")

# The output format and the size of the kernel stack a printf may use differ between bpftrace versions.
EXPECTED_VERSION = "bpftrace v0.20.2"
# Bytes kept of each string and of each argument area. The widest printf of probe.bt has to fit the 512-byte BPF stack.
MAX_STRLEN = 48

# Not "pip install tracerecheck": as long as the package is not on PyPI, anybody could take that name there.
# Without a tag, because there is none yet: this is the newest commit of the default branch.
SOURCE = "git+https://github.com/energix-ai/tracerecheck-eval-harness"
# --clear: an environment that was refused must not live on below the new one.
ROOT_INSTALL = (
    "sudo apt-get install -y git python3-venv && sudo python3 -m venv --clear /opt/tracerecheck"
    f" && sudo /opt/tracerecheck/bin/pip install '{SOURCE}'"
)
START = "sudo /opt/tracerecheck/bin/tracerecheck, without PYTHONPATH; not python -m, which adds the current directory"
APT_INSTALL = "sudo apt-get install -y bpftrace   # Ubuntu 24.04 ships 0.20.2"


def command(bpftrace: Path, probe: Path, cgroup_id: int, level: int, nonce: str) -> list[str]:
    return [str(bpftrace), "-f", "json", str(probe), str(cgroup_id), str(level), str(int(nonce, 16)), str(MAX_STRLEN)]


def environment() -> dict[str, str]:
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "BPFTRACE_MAX_STRLEN": str(MAX_STRLEN)}


def new_nonce() -> str:
    """16 hex digits, the first one 1-7: fits bpftrace's signed 64-bit parameter and prints back unpadded."""
    return f"{(1 << 60) | secrets.randbits(62):016x}"


def cgroup_id_and_level(directory: Path, root: Path = CGROUP_FS) -> tuple[int, int]:
    path, top = Path(os.path.realpath(directory)), Path(os.path.realpath(root))
    if not path.is_dir() or path == top or not path.is_relative_to(top):
        raise CollectorError(f"{directory} is not a cgroup directory below {root}.")
    return path.stat().st_ino, len(path.relative_to(top).parts)


def preflight(
    bpftrace: Path = BPFTRACE,
    probe: Path = PROBE,
    *,
    sysctl: Path = UNPRIVILEGED_BPF,
    trusted: Rule = only_root_can_change,
) -> str:
    """Return the bpftrace version, or raise CollectorError."""
    require_trusted_install(probe, trusted)
    require_unprivileged_bpf_off(sysctl)
    return require_bpftrace(bpftrace, trusted)


def require_trusted_install(probe: Path = PROBE, trusted: Rule = only_root_can_change) -> None:
    """Root runs all of this, so nobody else may be able to change it or replace a directory above it.

    By now root is running this code already: a copy in the wrong place is found, a tampered copy could lie.
    """
    try:
        found = first_untrusted_source(code_sources(probe.parent.parent), trusted)
    except OSError as error:
        raise CollectorError(f"Cannot check who may change this installation: {error}.", ROOT_INSTALL) from None
    if found:
        where, use = found
        raise CollectorError(
            f"Users other than root can change {where}. Python takes code from there: {use}."
            " Recording needs a copy only root can change.",
            f"{ROOT_INSTALL}   # then start {START}",
        )


def require_unprivileged_bpf_off(sysctl: Path = UNPRIVILEGED_BPF) -> None:
    try:
        enabled = int(sysctl.read_text()) == 0
    except (OSError, ValueError) as error:
        raise CollectorError(f"Cannot read {sysctl}: {error}.") from None
    if enabled:
        raise CollectorError(
            "Any user of this machine may load BPF programs.", "sudo sysctl -w kernel.unprivileged_bpf_disabled=2"
        )


def require_bpftrace(bpftrace: Path = BPFTRACE, trusted: Rule = only_root_can_change) -> str:
    try:
        where = first_untrusted([bpftrace], trusted)
    except OSError:
        raise CollectorError(f"{bpftrace} is not installed.", APT_INSTALL) from None
    if where:
        # Not chown: that would turn a program somebody has replaced into one root trusts.
        fix = "sudo apt-get install --reinstall bpftrace"
        raise CollectorError(f"Users other than root can change {where}.", fix)
    try:
        done = subprocess.run(
            [bpftrace, "--version"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
            env=environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CollectorError(f"{bpftrace} --version failed: {error}.") from None
    version = done.stdout.strip()
    if version != EXPECTED_VERSION:
        raise CollectorError(f"Found {version!r}, but only {EXPECTED_VERSION!r} is supported.", APT_INSTALL)
    return version
