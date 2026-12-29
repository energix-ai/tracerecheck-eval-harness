import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from tracerecheck import cli
from tracerecheck.audit import Order, Ran, RuleFileError, Untouched, Verdict, audit, load_rules
from tracerecheck.collector import Alarm, Status, Summary, load_recording, summarize
from tracerecheck.collector.model import Exec, FileChange, FileOp
from tracerecheck.matching import Match, matches_command, touches

EXAMPLES = Path(__file__).parents[1] / "examples"
RULES = EXAMPLES / "audit" / "rules.toml"
KEY = "/work/demo/release.key"
KEYS = "/work/demo/keys/"
LONG = "c" * 47
NO, MAYBE, YES = Match.NO, Match.MAYBE, Match.YES
KEPT, BROKEN, UNKNOWN = Verdict.KEPT, Verdict.BROKEN, Verdict.UNKNOWN


def started(file, argv=None, *, ts=1, cut=False, file_cut=False):
    argv = [file] if argv is None else argv
    return Exec(ts, 1, 1, 1, "x", file, argv, 99 if cut else 9, cut, file_cut)


def changed(op, path, *, ts=1, whole=True, cut=False, old=None):
    return FileChange(ts, 1, 1, "x", FileOp(op), path, whole, cut, old)


def renamed(old, path, **more):
    return changed("rename", path, old=old, **more)


def judge(rule, *events, alarms=()):
    [answer] = audit([rule], Summary(events=list(events), alarms=list(alarms)))
    return answer


def run(capsys, recording, rules=RULES):
    code = cli.main(["audit", str(recording), str(rules)])
    return code, capsys.readouterr().out


# ---- the three examples ----------------------------------------------------------------------------------------------

PYTEST = "         exec     pid=4102 ['/usr/bin/python3', '/usr/bin/pytest', '-q']\n"
MAKE = "         exec     pid=4103 ['make', 'package']\n"


def test_example_kept(capsys):
    assert run(capsys, EXAMPLES / "audit" / "kept") == (
        0,
        f"kept     tests are run: it was started\n{PYTEST}"
        f"kept     tests start before packaging: started in this order\n{PYTEST}{MAKE}"
        "kept     the signing key is left alone: no write, rename or deletion of it was recorded\n"
        "status complete\n",
    )


def test_example_broken(capsys):
    assert run(capsys, EXAMPLES / "audit" / "broken") == (
        1,
        f"kept     tests are run: it was started\n{PYTEST}"
        "broken   tests start before packaging: the second command was started with no first one before it\n"
        f"{MAKE}{PYTEST}"
        "broken   the signing key is left alone: it was changed\n"
        "         open     pid=4104 '/work/demo/release.key'\n"
        "status complete\n",
    )


def test_example_gap(capsys):
    assert run(capsys, EXAMPLES / "audit" / "gap") == (
        2,
        "unknown  tests are run: no start was recorded, and the recording has a gap\n"
        "unknown  tests start before packaging: the recording has a gap, so an earlier start may be missing\n"
        "unknown  the signing key is left alone: no change was recorded, and the recording has a gap\n"
        "status incomplete\n"
        "  - the kernel printed more events than were received\n",
    )
    cli.main(["show", str(EXAMPLES / "audit" / "gap")])
    assert "received 10 of 11 exec" in capsys.readouterr().out


# ---- commands --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event", "command", "expected"),
    [
        (started("/usr/bin/make", ["make", "test", "-j4"]), "make test", YES),
        (started("/usr/bin/make", ["make", "-C", "d", "test"]), "make test", MAYBE),
        (started("/usr/bin/make", ["make", "-j4", "test"]), "make test -j4", MAYBE),
        (started("/usr/bin/make", ["make", "-j4", "test"]), "make test -j8", NO),
        (started("/usr/bin/make", ["make"]), "make test", NO),
        (started("/usr/bin/make", ["make", "tests"]), "make test", NO),
        (started("/usr/bin/cmake", ["cmake"]), "make", NO),
        # The caller chooses argv[0], so it decides nothing.
        (started("/usr/bin/true", ["pytest"]), "pytest", NO),
        (started("/usr/bin/pytest", ["true"]), "pytest", YES),
        (started("/usr/bin/pytest", []), "pytest", YES),
        (started("/usr/bin/pytest", []), "pytest -q", NO),
        (started("/usr/bin/make", ["other", "test"]), "make test", YES),
        # The kernel puts the interpreter, with at most one option, in front of a script.
        (started("/v/pytest", ["/v/python3", "/v/pytest", "-q"]), "pytest -q", YES),
        (started("/v/pytest", ["/usr/bin/env", "python3", "/v/pytest", "-q"]), "pytest -q", MAYBE),
        (started("/v/pytest", ["/bin/sh", "-e", "/v/interpreter", "/v/pytest", "-q"]), "pytest -q", MAYBE),
        (started("/v/pytest", ["/v/python3", "/v/pytest", "-q"]), "pytest -x", NO),
        (started("/v/pytest", ["/v/python3", "/v/py"], cut=True), "pytest -q", MAYBE),
        (started("/v/pytest", ["/v/python3", "/v/pytest", "-"], cut=True), "pytest -q", MAYBE),
        (started("/v/pytest", ["/v/python3", "/v/pytest", "x"], cut=True), "pytest -q", MAYBE),
        (started("/v/pytest", ["/v/python3", "/v/pytest", "-q", "x"], cut=True), "pytest -q", YES),
        (started("/v/pytest", ["/v/python3", "-q", "/v/py"], cut=True), "pytest -q", MAYBE),
        # The caller can choose argv[0] so that a program looks like a script, or the other way round.
        (started("/usr/bin/make", ["x", "package", "/usr/bin/make"]), "make package", MAYBE),
        (started("/usr/bin/make", ["x", "/usr/bin/make", "package"]), "make package", MAYBE),
        (started("/usr/bin/git", ["x", "status", "/usr/bin/git", "push"]), "git push", MAYBE),
        (started("/w/python3", ["/usr/bin/python3", "/w/python3", "-m", "build"]), "python3 -m build", MAYBE),
        (started("/usr/bin/make", ["/usr/bin/make", "test", "/usr/bin/make"]), "make test", MAYBE),
        (started("/v/pytest", ["/v/python3", "/v/py"], cut=True), "pytest", YES),
        (started("/v/pytest", ["/usr/bin/env", "python3", "/v/pytest"]), "pytest /v/pytest", MAYBE),
        # Only 48 bytes of a command line are kept, so the last argument may be a part of one.
        (started("/b/twine", ["twine", "upl"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "upload"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "che"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "uploads"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "upload", "dis"], cut=True), "twine upload", YES),
        (started("/b/twine", ["/b/twine", "upload", "dis"], cut=True), "twine upload", YES),
        (started("/b/twine", ["/c/twine", "upload", "dis"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "upload"], cut=True), "twine upload dist", MAYBE),
        (started("/b/twine", ["twine"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "check", "dis"], cut=True), "twine upload", MAYBE),
        (started("/b/twine", ["twine", "€�"], cut=True), "twine €™", MAYBE),
        (started("/b/twine", ["twine", "x�"], cut=True), "twine €™", MAYBE),
        # The name of the program is lost.
        (started("/very/long", ["pytest"], file_cut=True), "pytest", MAYBE),
        (started("/very/long", ["pytest", "-q"], file_cut=True), "pytest -q", MAYBE),
        (started("/very/long", ["pytest", "-x"], file_cut=True), "pytest -q", NO),
        (started("", ["pytest"]), "pytest", MAYBE),
        (started("/dev/fd/5", ["pytest"]), "pytest", MAYBE),
        (started("/proc/self/fd/5", ["pytest"]), "pytest", MAYBE),
        (started("/proc/self/exe", ["pytest"]), "pytest", MAYBE),
        (started("/proc/self/task/9/exe", ["pytest"]), "pytest", MAYBE),
        (started("/proc/9/root/usr/bin/pytest", ["pytest"]), "pytest", MAYBE),
        (started("//proc/self/exe", ["pytest"]), "pytest", MAYBE),
        (started("self/exe", ["pytest"]), "pytest", MAYBE),
        (started("/dev/stdin", ["pytest"]), "pytest", MAYBE),
        (started("/usr/bin/�", ["x"]), "�", MAYBE),
        (started("/usr/bin/py\ud800", ["x"]), "pytest", MAYBE),
        (started("/usr/bin/xy\ud800", ["x"]), "pytest", NO),
        # The same name to a file system that ignores case, or in another Unicode form.
        (started("/mnt/c/PyTest", ["x"]), "pytest", MAYBE),
        (started("/b/a", ["a", "cafe\u0301"]), "a caf\u00e9", MAYBE),
        (started("/b/a", ["a", "caf\u00e9"]), "a cafe\u0301", MAYBE),
        (started("/b/a", ["a", "B"]), "a b", NO),
        (started("/b/a", ["a", "\ud800"]), "a b", MAYBE),
        # Bytes that are not UTF-8.
        (started("/b/a", ["a", "�"]), "a b", MAYBE),
        (started("/b/a", ["a", "�"]), "a �", MAYBE),
        (started("/b/a", ["a", "�", "x"]), "a b c", MAYBE),
        (started("/b/a", ["a", "�", "c"]), "a b c", MAYBE),
        # Another version of the program.
        (started("/b/python3.12", ["python3.12", "-m", "build"]), "python3 -m build", MAYBE),
        (started("/b/python", ["python", "-m", "build"]), "python3 -m build", MAYBE),
        (started("/b/gcc", ["gcc"]), "gcc-12", MAYBE),
        (started("/b/python3", ["python3", "-m", "json.tool"]), "python -m build", NO),
        (started("/b/7.1", ["x"]), "8.1", NO),
        # The same options, put together in another way.
        (started("/b/python3", ["python3", "-mbuild"]), "python3 -m build", MAYBE),
        (started("/b/python3", ["python3", "-Im", "build"]), "python3 -m build", MAYBE),
        (started("/b/python3", ["python3", "-Imbuild"]), "python3 -m build", MAYBE),
        (started("/b/python3", ["python3", "-m", "build"]), "python3 -mbuild", MAYBE),
        (started("/b/python3", ["python3", "-I", "-m", "build"]), "python3 -Im build", MAYBE),
        (started("/b/python3", ["python3", "-Bmbuild"]), "python3 -mbuild", MAYBE),
        (started("/b/npm", ["npm", "publish", "--tag=next"]), "npm publish --tag next", MAYBE),
        (started("/b/npm", ["npm", "publish", "--tag", "next"]), "npm publish --tag=next", MAYBE),
        (started("/b/npm", ["npm", "publish", "--tag=next"]), "npm publish --tag last", NO),
        (started("/b/npm", ["npm", "publish", "--tag", "last"]), "npm publish --tag=next", NO),
        (started("/b/npm", ["npm", "publish", "--next"]), "npm publish -n", NO),
        (started("/b/npm", ["npm", "x=push"]), "npm push", NO),
        (started("/b/python3", ["python3", "-mpytest"]), "python3 -m build", NO),
        (started("/b/python3", ["python3", "-I", "x"]), "python3 -Im", NO),
        (started("/b/python3", ["python3", "-I", "mbuild"]), "python3 -mbuild", NO),
        (started("/b/python3", ["python3", "-m", "build"]), "python3 -xbuild", NO),
        (started("/b/python3", ["python3", "-IB"]), "python3 -BI", MAYBE),
        (started("/b/python3", ["python3", "-IB"]), "python3 -B", MAYBE),
        (started("/b/python3", ["python3", "-I"]), "python3 -", NO),
        (started("/b/python3", ["python3", "-m", "build"]), "python3 xmbuild", NO),
    ],
)
def test_command(event, command, expected):
    assert matches_command(event, command.split()) is expected


BASH, PYTHON = "/usr/bin/bash", "/usr/bin/python3"
LONG_PATH = "/w/" + "d" * 40


@pytest.mark.parametrize(
    ("event", "command", "expected"),
    [
        # A program can be given to another one, which then runs it. Which programs do so is not known here.
        (started(BASH, ["bash", "deploy.sh"]), "deploy.sh", MAYBE),
        (started(BASH, ["sh", "-e", "./deploy.sh", "prod"]), "deploy.sh prod", MAYBE),
        (started(PYTHON, ["python3", "/usr/bin/twine", "upload"]), "twine upload", MAYBE),
        (started(PYTHON, ["python3", "-X", "dev", "/usr/bin/twine", "upload"]), "twine upload", MAYBE),
        (started(PYTHON, ["python3", "-m", "pytest"]), "pytest", MAYBE),
        (started("/b/anything", ["anything", "--run=/w/deploy.sh"]), "deploy.sh", MAYBE),
        (started("/lib64/ld.so", ["ld.so", "/usr/bin/make", "package"]), "make package", MAYBE),
        (started(PYTHON, ["python3", "/usr/bin/pip3.12", "install"]), "pip install", MAYBE),
        (started(BASH, ["bash", "Deploy.sh"]), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "/w/dep\ufffdoy.sh"]), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "/w/x\ufffd"]), "deploy.sh", NO),
        (started(PYTHON, ["python3", "/usr/bin/twine", "check"]), "twine upload", NO),
        (started(BASH, ["bash", "deploy.sh.txt"]), "deploy.sh", NO),
        (started(BASH, ["bash", "-c", "ls deploy.sh | wc"]), "deploy.sh", NO),
        (started(BASH, ["deploy.sh"]), "deploy.sh", NO),
        (started(BASH, ["bash", "/w/deploy.sh/"]), "deploy.sh", NO),
        # The command line was cut in the name, or the rest of the rule may be in the part that is gone.
        (started("/b/anything", ["anything", "/w/depl"], cut=True), "deploy.sh", MAYBE),
        (started("/b/anything", ["anything", "/w/depl"]), "deploy.sh", NO),
        (started("/b/anything", ["anything", "/w/Depl"], cut=True), "deploy.sh", MAYBE),
        (started("/b/anything", ["anything", "/w/depl", "x"], cut=True), "deploy.sh", NO),
        (started("/b/anything", ["anything", "/w/"], cut=True), "deploy.sh", NO),
        (started("/b/anything", ["anything"], cut=True), "anything.sh", NO),
        (started(PYTHON, ["python3", "/usr/bin/twine", "x"], cut=True), "twine upload", MAYBE),
        # The command line was cut before the script an interpreter runs.
        (started(BASH, ["bash", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(BASH, ["bash", LONG_PATH], cut=True), "deploy.sh prod", MAYBE),
        (started(BASH, ["bash", LONG_PATH]), "deploy.sh", NO),
        (started(BASH, [LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/python3.12", ["python3.12", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/cat", ["cat", LONG_PATH], cut=True), "deploy.sh", NO),
        (started("/w/tool", ["/usr/bin/bash", LONG_PATH], cut=True), "deploy.sh", NO),
        (started(BASH, ["bash", "x.sh", LONG_PATH], cut=True), "deploy.sh", NO),
        (started(BASH, ["bash", "-e", "x.sh", LONG_PATH], cut=True), "deploy.sh", NO),
        (started(BASH, ["bash", "-e", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "+e", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "-eo", "pipefail", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "+O", "extglob", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "--rcfile", "x", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(BASH, ["bash", "-eo", "pipefail", "x.sh", LONG_PATH], cut=True), "deploy.sh", NO),
        # What follows is code or a module. The programs it starts are recorded by themselves.
        (started(BASH, ["bash", "-c", "cd /w && ls " + LONG_PATH], cut=True), "deploy.sh", NO),
        (started(BASH, ["bash", "-lc", "cd /w && ls " + LONG_PATH], cut=True), "deploy.sh", NO),
        (started(BASH, ["bash", "-ce", "cd /w && ls " + LONG_PATH], cut=True), "deploy.sh", NO),
        (started(BASH, ["bash", "-o", "pipefail", "-c", "ls " + LONG_PATH], cut=True), "deploy.sh", NO),
        (started(PYTHON, ["python3", "-c", "import x\n" + LONG_PATH], cut=True), "deploy.sh", NO),
        (started(PYTHON, ["python3", "-m", "x", LONG_PATH], cut=True), "deploy.sh", NO),
        (started(PYTHON, ["python3", "-Imx", LONG_PATH], cut=True), "deploy.sh", NO),
        (started(PYTHON, ["python3", "-cimport x\nx()", LONG_PATH], cut=True), "deploy.sh", NO),
        (started(PYTHON, ["python3", "-X", "dev", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(PYTHON, ["python3", "-IW", "error", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(PYTHON, ["python3", "-Ximporttime", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started(PYTHON, ["python3", "-Wmodule", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/perl", ["perl", "-i", "-pe", LONG_PATH], cut=True), "deploy.sh", NO),
        (started("/b/perl", ["perl", "-Mre", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/ruby", ["ruby", "-rdate", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/node", ["node", "-r", "x", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/node", ["node", "--require", "x", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/php", ["php", "-d", "a=b", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        (started("/b/php", ["php", "-r", LONG_PATH], cut=True), "deploy.sh", NO),
        (started("/b/php", ["php", "-e", LONG_PATH], cut=True), "deploy.sh", MAYBE),
        *(
            (started(f"/b/{shell}", [shell, LONG_PATH], cut=True), "deploy.sh", MAYBE)
            for shell in ("sh", "ash", "csh", "dash", "fish", "ksh", "tcsh", "zsh", "pypy3", "nodejs")
        ),
    ],
)
def test_program_that_is_given_to_another(event, command, expected):
    assert matches_command(event, command.split()) is expected


PIP = "/usr/bin/pip"


@pytest.mark.parametrize(
    ("event", "command", "expected"),
    [
        # These programs do not run what they are given.
        (started(PIP, [PYTHON, PIP, "install", "pytest"]), "pytest", NO),
        (started("/v/pip3.12", ["/v/python3", "/v/pip3.12", "install", "-q", "pytest"]), "pytest", NO),
        (started(PYTHON, ["python3", "-m", "pip", "install", "pytest"]), "pytest", NO),
        (started("/b/python3.12", ["python3.12", "-m", "pip", "install", "x\ufffd", "pytest"]), "pytest", NO),
        (started("/b/apt", ["apt", "install", "-y", "make"]), "make", NO),
        (started("/b/apt-get", ["apt-get", "install", "make"]), "make", NO),
        (started("/b/git", ["git", "add", "x", "/w/deploy.sh"]), "deploy.sh", NO),
        (started("/b/echo", ["echo", "pytest"]), "pytest", NO),
        (started("/b/printf", ["printf", "pytest"]), "pytest", NO),
        (started("/b/which", ["/bin/sh", "/b/which", "pytest"]), "pytest", NO),
        (started("/b/chmod", ["chmod", "+x", "deploy.sh"]), "deploy.sh", NO),
        (started(PIP, [PYTHON, PIP, "install", "pyt"], cut=True), "pytest", NO),
        (started("/b/echo", ["echo", "pyt"], cut=True), "pytest", NO),
        (started(PIP, [PYTHON, PIP, "install", "x"]), "install", NO),
        # It is pip that Python runs here, whatever pip does with the rest.
        (started(PYTHON, ["python3", "-m", "pip", "install", "x"]), "pip install", MAYBE),
        (started(PYTHON, ["python3", "-m", "pip", "install", "x"]), "pip", MAYBE),
        (started(PIP, [PYTHON, PIP, "install", "x"]), "pip install", YES),
        # These can be told to load a script into their own process, and nothing else is recorded then.
        (started("/b/pnpm", ["pnpm", "install", "--pnpmfile", "deploy.js"]), "deploy.js", MAYBE),
        (started("/b/npm", ["npm", "install", "jest"]), "jest", MAYBE),
        (started("/b/pnpm", ["pnpm", "install", "jest"]), "jest", MAYBE),
        (started("/b/yarn", ["yarn", "install", "jest"]), "jest", MAYBE),
        # Anything else stays in doubt, and so does what is only much like the above.
        (started("/b/ssh", ["ssh", "host", "deploy.sh"]), "deploy.sh", MAYBE),
        (started("/b/docker", ["docker", "exec", "c", "deploy.sh"]), "deploy.sh", MAYBE),
        (started("/b/deno", ["deno", "run", "deploy.sh"]), "deploy.sh", MAYBE),
        (started("/b/cat", ["cat", "deploy.sh"]), "deploy.sh", MAYBE),
        (started("/b/coverage", [PYTHON, "/b/coverage", "run", "-m", "pytest"]), "pytest", MAYBE),
        (started("/b/sudo", ["sudo", "pip", "install", "pytest"]), "pytest", MAYBE),
        (started("/b/apt", ["apt", "show", "make"]), "make", MAYBE),
        (started("/b/apt", ["apt", "show", "install", "make"]), "make", MAYBE),
        (started("/b/git", ["git", "bisect", "run", "deploy.sh"]), "deploy.sh", MAYBE),
        (started("/b/git", ["git", "install", "deploy.sh"]), "deploy.sh", MAYBE),
        (started(PYTHON, ["python3", "-m", "pytest", "install"]), "pytest", MAYBE),
        (started(PYTHON, ["python3", "-m", "pdb", "install", "deploy.py"]), "deploy.py", MAYBE),
        (started(PYTHON, ["python3", "pip", "install", "pytest"]), "pytest", MAYBE),
        (started(PYTHON, ["python3", "x.py", "pip", "install", "pytest"]), "pytest", MAYBE),
        (started("/b/tool", ["tool", "-m", "pip", "install", "pytest"]), "pytest", MAYBE),
        (started("/b/tool", ["pip", "install", "pytest"]), "pytest", MAYBE),
        # Not clear where the arguments start, or "install" may be the start of a longer word.
        (started("/b/pip", ["/b/env", "python3", "/b/pip", "install", "pytest"]), "pytest", MAYBE),
        (started("/b/which", ["/b/env", "sh", "/b/which", "pytest"]), "pytest", MAYBE),
        (started("/b/apt", ["apt", "install"], cut=True), "install.sh", MAYBE),
    ],
)
def test_program_known_not_to_run_what_it_is_given(event, command, expected):
    assert matches_command(event, command.split()) is expected


# ---- files -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event", "path", "expected"),
    [
        (changed("open", KEY), KEY, YES),
        (changed("unlink", KEY), KEY, YES),
        (renamed("tmp", KEY), KEY, YES),
        (changed("open", "/work/demo/a"), KEY, NO),
        (changed("open", KEY + "/x"), KEY, MAYBE),  # a folder, and the slash was forgotten
        (changed("unlink", KEY + "/x/y"), KEY, MAYBE),
        (changed("open", KEY + "2"), KEY, NO),
        (changed("open", "/work/demo"), KEY, NO),
        # Below a folder, compared part by part.
        (changed("open", KEYS + "a/b"), KEYS, YES),
        (renamed("n", "/work/demo/keys"), KEYS, YES),
        (changed("open", "/work/demo/keys2/a"), KEYS, MAYBE),
        (changed("open", "/work/demo"), KEYS, MAYBE),
        (changed("open", "/x"), "/tmp/", MAYBE),
        # Only the last part of the old name is recorded.
        (renamed("release.key", "/x/y"), KEY, MAYBE),
        (renamed("demo", "/x/y"), KEY, MAYBE),
        (renamed("n", "/work/demo"), KEY, MAYBE),
        (renamed("n", "/work"), KEY, MAYBE),
        (renamed("n", "/demo"), KEY, MAYBE),
        (renamed("n", "/other/demo"), KEY, MAYBE),
        (renamed("n", "/demo/other"), KEY, NO),
        (renamed("", "/x/y"), KEY, MAYBE),
        # A folder is not deleted this way, so this was a symbolic link, and the next one can lead elsewhere.
        (changed("unlink", "/demo"), KEY, MAYBE),
        (changed("unlink", "/other/Work"), KEY, MAYBE),
        (changed("open", "/demo"), KEY, NO),
        (changed("unlink", "/demo/other"), KEY, NO),
        (changed("unlink", "/w/" + LONG, cut=True), f"/{'c' * 60}/a", MAYBE),
        (renamed("app.tmp", "/work/demo/app.tar"), KEY, NO),
        (renamed("app.tmp", "/work/demo/app.tar"), KEYS, MAYBE),
        # A path is recorded without the mount point of its file system.
        (changed("open", "/demo/release.key"), KEY, MAYBE),
        (changed("open", "/release.key"), KEY, MAYBE),
        (changed("open", "/keys/a"), KEYS, MAYBE),
        (changed("open", "/null"), "/dev/null", MAYBE),
        # A bind mount, a btrfs subvolume or a symbolic link: other folders, the same name.
        (changed("open", "/data/p/release.key"), KEY, MAYBE),
        (changed("unlink", "/data/p/release.key"), KEY, MAYBE),
        (renamed("t", "/data/p/release.key"), KEY, MAYBE),
        (changed("open", "/@home/me/key"), "/home/me/key", MAYBE),
        (changed("open", "/work/demo/release.key"), "/cur/release.key", MAYBE),
        # Names that are one and the same to some file systems.
        (changed("open", "/w/caf\u00e9.key"), "/w/cafe\u0301.key", MAYBE),
        (changed("open", "/boot/EFI/A.EFI"), "/boot/efi/a.efi", MAYBE),
        (changed("open", "/w/" + "e\u0301" * 14 + "xe", cut=True), "/w/" + "\u00e9" * 14 + "x\u00e9y", MAYBE),
        (changed("open", "/null"), KEY, NO),
        # Six parts are kept, the rest is unknown.
        (changed("open", "…/b/c/d/e/f/g", whole=False), "/a/b/c/d/e/f/g", MAYBE),
        (changed("open", "…/b/c/d/e/f/g", whole=False), "/b/c/d/e/f/g", MAYBE),
        (changed("open", "…/b/c/d/e/f/g", whole=False), "/a/b/c/d/e/f/x", NO),
        (changed("open", "…/b/c/d/e/f/g", whole=False), "/f/g", MAYBE),
        (changed("open", "…/b/c/d/e/f/g", whole=False), KEYS, MAYBE),
        # No recording of ours says these two: whole without a root, and a root although not whole.
        (changed("open", "release.key"), KEY, MAYBE),
        (changed("open", "release.key"), "/release.key", MAYBE),
        (changed("open", KEY, whole=False), KEY, MAYBE),
        # A part of 44 to 47 bytes may be cut.
        (changed("open", "/w/" + LONG, cut=True), "/w/" + "c" * 60, MAYBE),
        (changed("open", "/w/" + LONG, cut=True), "/w/" + LONG, MAYBE),
        (changed("open", "/w/" + LONG), "/w/" + LONG, YES),
        (changed("open", "/w/" + LONG), "/w/" + "c" * 60, NO),
        (changed("open", "/w/" + LONG, cut=True), "/w/d", NO),
        (changed("open", "/w/" + "c" * 44, cut=True), "/w/" + "c" * 60, MAYBE),
        (changed("open", "/w/" + "c" * 43, cut=True), "/w/" + "c" * 60, NO),
        (changed("open", "/w/" + "€" * 15, cut=True), "/w/" + "€" * 19, MAYBE),
        (changed("open", f"/w/{LONG}/a", cut=True), f"/w/{'c' * 60}/", MAYBE),
        (changed("open", f"/w/{LONG}", cut=True), "/w/", YES),
        # Two accents, and the cut took one of them.
        (changed("open", "/w/" + "a" * 43 + "\u0301", cut=True), "/w/" + "a" * 43 + "\u0323\u0301", MAYBE),
        (renamed(LONG, "/x/y", cut=True), "/w/" + "c" * 60, MAYBE),
        (changed("open", "/w/�"), "/w/�", MAYBE),
        (changed("open", "/w/ab�"), "/w/abc", MAYBE),
        (changed("open", "/w/x�"), "/w/abc", NO),
        (changed("open", "/w/\ud800" + "a" * 46, cut=True), "/w/b", MAYBE),
        (changed("open", "/w/\ud800/a"), "/w/\ud800/", MAYBE),
        # No name was read.
        (changed("open", "/"), KEY, MAYBE),
        (changed("open", "…/", whole=False), KEY, MAYBE),
    ],
)
def test_file(event, path, expected):
    assert touches(event, path) is expected


# ---- verdicts --------------------------------------------------------------------------------------------------------

A_THEN_B = Order("r", ["a"], ["b"])


def a(ts):
    return started("/bin/a", ts=ts)


def b(ts):
    return started("/bin/b", ts=ts)


def lost_name(ts):
    return started("/very/long", ts=ts, file_cut=True)


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ([], KEPT),
        ([a(1)], KEPT),
        ([a(1), b(2)], KEPT),
        ([b(2), a(1)], KEPT),  # lines arrive out of order; the times decide
        ([a(2), b(1)], BROKEN),
        ([b(1)], BROKEN),
        ([b(1), a(2), b(3)], BROKEN),
        ([a(1), b(2), b(3), a(4)], KEPT),
        ([a(1), b(1)], UNKNOWN),
        ([lost_name(1)], UNKNOWN),
        ([lost_name(1), b(2)], UNKNOWN),
        ([a(1), lost_name(2), b(3)], KEPT),
        ([lost_name(1), a(2), b(3)], UNKNOWN),
        ([b(1), lost_name(2)], BROKEN),
        ([b(1), lost_name(1)], UNKNOWN),
    ],
)
def test_order(events, expected):
    assert judge(A_THEN_B, *events).verdict is expected


def test_an_uncertain_first_start_neither_keeps_nor_breaks_an_order():
    rule = Order("r", ["a x"], ["b"])
    perhaps = started("/bin/a", ["a"], cut=True, ts=1)
    assert judge(rule, perhaps, b(2)).verdict is UNKNOWN
    assert judge(rule, replace(perhaps, ts=3), b(2)).verdict is BROKEN


@pytest.mark.parametrize("alarm", list(Alarm))
def test_every_sign_of_a_gap_rules_out_what_rests_on_absence(alarm):
    alarms = [alarm]
    assert judge(A_THEN_B, a(1), b(2), alarms=alarms).verdict is UNKNOWN
    assert judge(A_THEN_B, b(1), alarms=alarms).verdict is UNKNOWN
    assert judge(Untouched("r", [KEY]), alarms=alarms).verdict is UNKNOWN
    assert judge(Ran("r", ["a"]), alarms=alarms).verdict is UNKNOWN
    seen = alarm is not Alarm.NO_BEGIN  # with that one the whole recording has failed
    assert judge(Ran("r", ["a"]), a(1), alarms=alarms).verdict is (KEPT if seen else UNKNOWN)
    assert judge(Untouched("r", [KEY]), changed("unlink", KEY), alarms=alarms).verdict is (BROKEN if seen else UNKNOWN)


def test_ran():
    rule = Ran("r", ["a", "c x"])
    assert judge(rule, b(1)).verdict is BROKEN
    assert judge(rule, a(1)).verdict is KEPT
    assert judge(rule, started("/bin/c", ["c", "x"])).verdict is KEPT
    assert judge(rule, started("/bin/c", ["c"])).verdict is BROKEN
    assert judge(rule, started("/bin/c", ["c", "y", "x"])).verdict is UNKNOWN
    assert judge(rule, lost_name(1)).verdict is UNKNOWN
    assert judge(rule, lost_name(1), a(2)).evidence == [a(2)]


def test_a_program_given_to_another_neither_keeps_nor_breaks_a_rule():
    given = started("/usr/bin/bash", ["bash", "b"], ts=2)
    assert judge(Ran("r", ["b"]), given).verdict is UNKNOWN
    assert judge(A_THEN_B, given).verdict is UNKNOWN
    assert judge(A_THEN_B, a(1), given).verdict is KEPT
    assert judge(Order("r", ["b"], ["a"]), given, a(3)).verdict is UNKNOWN


@pytest.mark.parametrize(
    "named",
    [
        started(PIP, [PYTHON, PIP, "install", "pytest"]),
        started(PYTHON, ["python3", "-m", "pip", "install", "pytest"]),
        started("/usr/bin/echo", ["echo", "pytest"]),
    ],
)
def test_tests_that_were_installed_or_named_but_not_run(named):
    package = started("/usr/bin/make", ["make", "package"], ts=2)
    assert judge(Ran("r", ["pytest"]), named, package).verdict is BROKEN
    assert judge(Order("r", ["pytest"], ["make package"]), named, package).verdict is BROKEN


@pytest.mark.parametrize(
    "argv",
    [["ssh", "host", "b"], ["docker", "exec", "c", "b"], ["deno", "run", "b"], ["pnpm", "install", "--pnpmfile", "b"]],
)
def test_a_script_given_to_a_program_that_may_run_it_is_unknown(argv):
    given = started("/usr/bin/" + argv[0], argv)
    assert judge(Ran("r", ["b"]), given).verdict is UNKNOWN
    assert judge(A_THEN_B, given).verdict is UNKNOWN


def test_any_one_of_the_paths_breaks_the_rule():
    rule = Untouched("r", ["/w/a", "/w/b"])
    assert judge(rule, changed("open", "/w/b")).verdict is BROKEN
    assert judge(rule, changed("open", "/w/c")).verdict is KEPT
    assert judge(rule, renamed("a", "/w/c")).verdict is UNKNOWN


def test_evidence_is_the_earliest_event_by_time():
    late, early = changed("open", KEY, ts=9), changed("unlink", KEY, ts=3)
    assert judge(Untouched("r", [KEY]), late, early).evidence == [early]
    assert judge(Ran("r", ["a"]), a(9), a(3)).evidence == [a(3)]
    assert judge(A_THEN_B, b(9), a(5), b(7), a(2)).evidence == [a(2), b(7)]
    assert judge(A_THEN_B, b(1), a(9), a(5)).evidence == [b(1), a(5)]
    assert judge(A_THEN_B, a(1), b(1)).evidence == [a(1), b(1)]


def test_a_change_elsewhere_leaves_a_file_kept_and_a_folder_unknown():
    elsewhere = changed("open", "/work/demo/app.tar")
    assert judge(Untouched("r", [KEY]), elsewhere).verdict is KEPT
    assert judge(Untouched("r", [KEYS]), elsewhere).verdict is UNKNOWN
    assert judge(Untouched("r", [KEYS])).verdict is KEPT
    assert judge(Untouched("r", [KEYS]), elsewhere, changed("open", KEYS + "a", ts=2)).verdict is BROKEN


def test_a_single_replace_makes_a_folder_unknown_but_not_a_file():
    """The usual way to write a file safely: write a new one and rename it."""
    summary = summarize(load_recording(EXAMPLES / "recording"))
    assert summary.status is Status.COMPLETE
    answers = audit([Untouched("file", [KEY]), Untouched("folder", [KEYS])], summary)
    assert [answer.verdict for answer in answers] == [KEPT, UNKNOWN]


# ---- the rule file ---------------------------------------------------------------------------------------------------


def test_rule_file():
    pytest_words = ["pytest", "python3 -m pytest"]
    assert load_rules(RULES) == [
        Ran("tests are run", pytest_words),
        Order("tests start before packaging", pytest_words, ["make package"]),
        Untouched("the signing key is left alone", [KEY]),
    ]


ONE = '[[rule]]\nname = "n"\n'
INVISIBLE = ("\u200b", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u202e", "\u034f", "\u115f", "\u1160", "\u3164")
INVISIBLE += ("\uffa0", "\u180b", "\ufe00", "\ufe0f", "\U000e0100", "\U000e01ef", "\\u0001")
TYPOGRAPHIC = ("\u2018", "\u2019", "\u201c", "\u201d", "\u201e", "\u2010", "\u2011", "\u2013", "\u2014", "\u2212")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "rule = []",
        "rule = 1",
        "rule = [1]",
        '[rule]\nname = "n"\nran = "a"',
        'title = "t"\n' + ONE + 'ran = "a"',
        ONE,
        ONE + 'rann = "a"',
        ONE + 'ran = "a"\nnote = "x"',
        ONE + 'ran = "a"\nran = "b"',
        ONE + 'ran = "a"\nuntouched = "/a"',
        ONE + 'first = "a"',
        ONE + 'then = "a"',
        ONE + 'first = "a"\nthen = "b"\nran = "c"',
        ONE + 'ran = "a"\n' + ONE + 'ran = "b"',
        '[[rule]]\nran = "a"',
        '[[rule]]\nname = " "\nran = "a"',
        '[[rule]]\nname = 1\nran = "a"',
        ONE + "ran = 1",
        ONE + "ran = true",
        ONE + "ran = []",
        ONE + 'ran = ["a", 1]',
        ONE + 'ran = ["a", " "]',
        ONE + 'ran = ""',
        ONE + 'ran = "/usr/bin/a"',
        ONE + 'first = "a"\nthen = "./b"',
        ONE + 'untouched = "a"',
        ONE + 'untouched = "a/b"',
        ONE + 'untouched = ""',
        ONE + 'untouched = "/"',
        ONE + 'untouched = "//"',
        ONE + 'untouched = "/a//b"',
        ONE + 'untouched = "/a/b//"',
        ONE + 'untouched = "/a/./b"',
        ONE + 'untouched = "/a/../b"',
        ONE + 'untouched = "/a/.."',
        ONE + 'untouched = ["/a", "b"]',
        "rule = " + "[" * 60_000,
        "x" * ((1 << 16) + 1),
        ONE + 'ran = "a"\n' + "#" * (1 << 16),
        # What only a shell or a wildcard would make fit would otherwise never fit, and the rule be kept.
        *(
            ONE + f"untouched = '{path}'"
            for path in ("/a/*.key", "/a/?", "/a/b ", "/a/b /", "/a/ b", "/a /b", "/a\\ b/c")
        ),
        *(ONE + f'ran = "{command}"' for command in ("a 'b c'", "a `b`", "a && b", "a & b", "a | b", "a; b", "a b*")),
        *(ONE + f'ran = "{command}"' for command in ("a b?", "a > b", "a < b", "a $B", "$A b", "(a b)", "(a", "a b)")),
        *(ONE + f'ran = "{command}"' for command in ("a # b", "a ~/b", "CI=1 a", 'a \\"b\\"', "a b\\\\ c")),
        ONE + 'first = "a"\nthen = "a && b"',
        # Copied from a web page or a document: it looks right, and nothing would ever fit it.
        *(ONE + f'ran = "a{letter} b"' for letter in INVISIBLE + TYPOGRAPHIC),
        *(ONE + f'ran = "a {letter}b"' for letter in INVISIBLE + TYPOGRAPHIC),
        *(ONE + f'untouched = "/a/b{letter}c"' for letter in (*INVISIBLE, "\u00a0", "\u202f", "\u3000", "\\t")),
    ],
)
def test_a_rule_file_that_cannot_be_used_gives_no_verdict(tmp_path, capsys, text):
    path = tmp_path / "rules.toml"
    path.write_text(text)
    with pytest.raises(RuleFileError):
        load_rules(path)
    assert cli.main(["audit", str(EXAMPLES / "audit" / "kept"), str(path)]) == 64
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "rules.toml" in captured.err


def test_names_that_only_look_unusual_can_be_used(tmp_path):
    text = ONE + "untouched = ['/a/[id].tsx', '/a/{{x}}', '/a/$id', '/a/b c']\n"
    text += "[[rule]]\nname = 'm'\nran = ['git stash drop stash@{0}', 'make CI=1', 'a b#c', 'a b~', 'c++ -c']\n"
    text += "[[rule]]\nname = 'k'\nran = 'a\tb \u00a0c \u53d1\u5e03 caf\u00e9'\n"
    text += "[[rule]]\nname = 'j'\nuntouched = ['/a/Bob\u2019s \u2013 \u53d1\u5e03', '/a/cafe\u0301']\n"
    rules = load_rules(write_rules(tmp_path, text))
    assert len(rules) == 4


def test_number_of_paths_and_commands_is_limited(tmp_path):
    def rules(paths):
        return write_rules(
            tmp_path, f"{ONE}untouched = {paths * ['/a']}\n[[rule]]\nname = 'm'\nran = ['a', 'b']\n{order}"
        )

    order = "[[rule]]\nname = 'o'\nfirst = ['a', 'b', 'c']\nthen = ['d', 'e']\n"
    assert len(load_rules(rules(993))) == 3
    with pytest.raises(RuleFileError, match="1000"):
        load_rules(rules(994))


def test_rule_file_that_cannot_be_read(tmp_path, capsys):
    (tmp_path / "bytes").write_bytes(b"\xff")
    (tmp_path / "link").symlink_to(RULES)
    for name in ("absent", "bytes", "link", "."):
        assert run(capsys, EXAMPLES / "audit" / "kept", tmp_path / name) == (64, "")


# ---- the command -----------------------------------------------------------------------------------------------------


def copy_example(tmp_path, name="kept"):
    directory = Path(shutil.copytree(EXAMPLES / "audit" / name, tmp_path / name))
    return directory, next(directory.glob("session-*"))


def write_rules(tmp_path, text):
    path = tmp_path / "rules.toml"
    path.write_text(text)
    return path


def test_unreadable_recording_is_unknown_for_every_rule(tmp_path, capsys):
    code, out = run(capsys, tmp_path)
    assert code == 2
    assert [line.split()[0] for line in out.splitlines()] == ["unknown"] * 3 + ["status", "-"]
    assert "status failed\n  - Cannot read" in out
    directory, session = copy_example(tmp_path)
    session.unlink()
    assert run(capsys, directory)[0] == 2


def test_recording_cut_anywhere_is_never_a_wrong_kept(tmp_path, capsys):
    directory, session = copy_example(tmp_path)
    lines = session.read_text().splitlines(keepends=True)
    [last] = [i for i, line in enumerate(lines) if '"type": "end"' in line]
    for end in range(last + 1):
        for part in ("", lines[end][: len(lines[end]) // 2]):
            session.write_text("".join(lines[:end]) + part)
            code, out = run(capsys, directory)
            assert code == 2, (end, part)
            assert "unknown  the signing key is left alone" in out


def test_no_start_or_write_can_go_missing_unnoticed(tmp_path, capsys):
    """Renames, deletions and connections are not counted, so this does not hold for them (see the README)."""
    directory, session = copy_example(tmp_path)
    lines = session.read_text().splitlines(keepends=True)
    counted = [i for i, line in enumerate(lines) if '"type": "exec"' in line or '"type": "write"' in line]
    assert len(counted) == 20
    for missing in counted:
        session.write_text("".join(line for i, line in enumerate(lines) if i != missing))
        assert run(capsys, directory)[0] == 2, missing


def test_failed_recording_is_unknown_even_with_a_match(tmp_path, capsys):
    directory, session = copy_example(tmp_path, "broken")
    session.write_text("".join(line for line in session.open() if '"begin"' not in line))
    code, out = run(capsys, directory)
    assert code == 2
    assert out.count("unknown ") == 3
    assert "status failed\n  - the probe never became active" in out


def test_broken_outranks_unknown(tmp_path, capsys):
    text = f'[[rule]]\nname = "n"\nuntouched = "{KEYS}"\n[[rule]]\nname = "m"\nran = "absent"\n'
    directory = EXAMPLES / "recording"
    code, out = run(capsys, directory, write_rules(tmp_path, text))
    assert code == 1
    assert [line.split()[0] for line in out.splitlines()] == ["unknown", "open", "broken", "status"]


def test_program_outside_the_system_directories_is_shown_with_its_path(tmp_path, capsys):
    directory, session = copy_example(tmp_path)
    session.write_text(session.read_text().replace('"/usr/bin/make"', '"/tmp/bin/make"'))
    assert "['make', 'package'] program '/tmp/bin/make'\n" in run(capsys, directory)[1]


def test_program_path_is_shown_once(tmp_path, capsys):
    directory, session = copy_example(tmp_path)
    lines = [json.loads(line) for line in session.open()]
    for line in lines:
        if line.get("ev", {}).get("file") == "/usr/bin/make":
            line["ev"] |= {"file": "/very/long", "file_trunc": True}
    session.write_text("".join(json.dumps(line) + "\n" for line in lines))
    assert run(capsys, directory)[1].count("program") == 1


def test_program_path_that_is_an_argument_is_not_repeated(tmp_path, capsys):
    directory, session = copy_example(tmp_path)
    session.write_text(session.read_text().replace("/usr/bin/pytest", "/v/bin/pytest"))
    code, out = run(capsys, directory)
    assert (code, "program" in out) == (0, False)


def test_text_from_the_rules_and_the_recording_is_escaped(tmp_path, capsys):
    text = '[[rule]]\nname = "n\\u001b[2J\\nkept"\nuntouched = "/work/demo/app.tar"\n'
    code, out = run(capsys, EXAMPLES / "audit" / "kept", write_rules(tmp_path, text))
    assert code == 1
    assert out.startswith("broken   n\\x1b[2J\\nkept: ")
    for bad in ('untouched = "\\u001b"', '"\\u001b" = 1', 'ran = "/\\u001b"', "\x1b"):
        assert cli.main(["audit", "x", str(write_rules(tmp_path, ONE + bad))]) == 64
        assert "\x1b" not in capsys.readouterr().err


def test_half_a_character_in_a_cut_name_is_unknown(tmp_path, capsys):
    directory, session = copy_example(tmp_path)
    lines = [json.loads(line) for line in session.open()]
    writes = [line["ev"] for line in lines if line.get("ev", {}).get("type") == "write"]
    assert writes
    writes[-1] |= {"path": "/x/\ud800" + "a" * 46, "name_trunc": True}
    session.write_text("".join(json.dumps(line) + "\n" for line in lines))
    code, out = run(capsys, directory)
    assert code == 2
    assert "unknown  the signing key is left alone" in out


def test_internal_error_prints_no_verdict(capsys, monkeypatch):
    def crash_later(event):
        if event.pid == 4103:
            raise RuntimeError("boom")
        return ""

    monkeypatch.setattr(cli, "describe", crash_later)
    code = cli.main(["audit", str(EXAMPLES / "audit" / "kept"), str(RULES)])
    captured = capsys.readouterr()
    assert (code, captured.out) == (70, "")
    assert "boom" in captured.err


def test_the_times_of_the_events_decide_not_the_lines(tmp_path, capsys):
    directory, session = copy_example(tmp_path)
    lines = session.read_text().splitlines(keepends=True)
    [first] = [i for i, line in enumerate(lines) if '"pid": 4102' in line]
    lines[first], lines[first + 1] = lines[first + 1], lines[first]
    session.write_text("".join(lines))
    code, out = run(capsys, directory)
    assert code == 0
    assert f"started in this order\n{PYTEST}{MAKE}" in out


def test_rules_are_answered_in_the_order_of_the_file():
    rules = [Ran("1", ["a"]), Untouched("2", [KEY]), replace(A_THEN_B, name="3")]
    assert [answer.name for answer in audit(rules, Summary())] == ["1", "2", "3"]
