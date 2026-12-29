# TraceRecheck

An agent says "release 1.4.2 is built". TraceRecheck checks that against evidence the agent did not write.

It has three commands. Only `record` needs root:

| | What it does | What it needs |
|---|---|---|
| `tracerecheck recheck` | Compares a claimed version with the manifest your build step wrote: match, mismatch or unknown | Python 3.11 or 3.12 on Linux |
| `tracerecheck record` | Runs a command and records, from the kernel, what it executed and which files it changed | Linux, root, bpftrace 0.20.2 (Ubuntu 24.04 ships it) |
| `tracerecheck audit` | Compares such a recording with rules you wrote: kept, broken or unknown | Python 3.11 or 3.12 on Linux, and read access to the recording |

`recheck` and `record` are not connected yet: `recheck` does not read what `record` recorded.

This project is not related to `tracecheck`, which scores agent traces.

## Try it in 30 seconds

```console
$ uv tool install tracerecheck
```

`pipx install tracerecheck` works as well. There are no runtime dependencies.

An agent claims that attempt `run-7` produced version 1.4.2. The manifest of the build says otherwise:

<!-- tested -->
```console
$ mkdir demo
$ echo '{"attempt": "run-7", "version": "1.3.9"}' > demo/release.json
$ tracerecheck recheck demo run-7 1.4.2; echo "exit $?"
{"verdict": "mismatch", "reason": "The manifest names a different version.", "observed": "1.3.9", "sha256": "f8b7ece07371e268ae3f5c7b5cf1d079cbe85e6719e04cf3e9d8940a6163f2e9"}
exit 1
$ tracerecheck recheck demo run-7 1.3.9 > result.json; echo "exit $?"
exit 0
$ tracerecheck recheck demo run-8 1.3.9; echo "exit $?"
{"verdict": "unknown", "reason": "The manifest belongs to a different attempt.", "observed": null, "sha256": "f8b7ece07371e268ae3f5c7b5cf1d079cbe85e6719e04cf3e9d8940a6163f2e9"}
exit 2
```

The last answer is `unknown`, not `match`: a leftover file from another attempt proves nothing about this one.

## The evidence contract

`recheck FOLDER ATTEMPT_ID CLAIMED_VERSION` reads one file, `FOLDER/release.json`:

```json
{"attempt": "run-7", "version": "1.4.2"}
```

- Your build or release step writes it, with the attempt id you gave that run. Other keys are ignored.
- **TraceRecheck cannot tell who wrote the file.** It checks what the file says about itself. Put it where the agent
  cannot write; otherwise the agent can write its own proof.
- The artifact itself is not opened. Whether it really is the version the manifest names is for your build step to know.
- The two strings are compared exactly: no trimming, no prefix match.
- A file that is missing, unreadable, a symbolic link, larger than 1 MiB, not JSON, has a key twice, names a version
  longer than 256 characters, or changes while it is read gives `unknown`. `FOLDER` itself may be a symbolic link.
- `sha256` identifies the bytes that were read. It is not a signature.

## Record a command

Ask first what the machine lacks. `doctor` needs no root and prints a command for each thing it can fix:

```console
$ tracerecheck doctor
```

Root will load the probe, so recording needs a copy that only root can change:

```console
$ sudo apt-get install -y bpftrace python3-venv
$ sudo python3 -m venv /opt/tracerecheck
$ sudo /opt/tracerecheck/bin/pip install --only-binary :all: tracerecheck==0.2.0
```

`record` refuses to start if somebody else could change anything Python loads code from; [SECURITY.md] has the list.
Start it as shown below: with `python -m`, the current directory and everything below it is on that list too. Started
from `/`, it then refuses with `Users other than root can change /tmp`, even if the installation itself is fine.

Then name the account the command should run as. Best is one made for this, without `sudo` and without access to a
container daemon; [Limits] says why:

```console
$ sudo /opt/tracerecheck/bin/tracerecheck record --user builder -- make package
```

The command runs as `--user`, in a cgroup of its own; only that cgroup is recorded. From your environment it gets
`PATH`, `LANG`, `LANGUAGE`, `LC_*`, `TERM` and `TZ`; `HOME`, `USER`, `LOGNAME` and `SHELL` are those of the account. Add
others with `--keep-env NAME`. `sudo` may have removed them before; see its `--preserve-env`.

Standard output is left to your command. When it has ended, TraceRecheck prints to standard error: first the directory
with the recording, below `/var/lib/tracerecheck`, then the same as `show`. The recording shown here is invented, so you
can print it without root from a checkout of this repository:

<!-- tested -->
```console
$ tracerecheck show examples/recording; echo "exit $?"
exec     pid=4101 ['make', 'package']
exec     pid=4102 ['tar', '-cf', 'app.tar.tmp', 'src']
open     pid=4102 '/work/demo/app.tar.tmp'
exec     pid=4103 ['mv', 'app.tar.tmp', 'app.tar']
rename   pid=4103 'app.tar.tmp' -> '/work/demo/app.tar'
command exit 0
received 11 of 11 exec and 9 of 9 write-open events, markers included
status complete
exit 0
```

`(cut)` at the end of a line means that a name in it, or the command line, was longer than what was kept. When the path
of the program was cut, it is shown as well: `exec pid=9 ['x'] program '/opt/…' (cut)`.

The status is `complete`, `incomplete` (with every reason listed) or `failed`. **`complete` means that no check found a
gap. It is not a proof that nothing was missed.**

## Compare a recording with rules

You write the rules, in a TOML file. **Keep it where the agent cannot write**, otherwise the agent can change what it is
measured by. There are three kinds:

```toml
[[rule]]
name = "tests are run"
ran = ["pytest", "python3 -m pytest"]   # either one counts

[[rule]]
name = "tests start before packaging"
first = ["pytest", "python3 -m pytest"]
then = "make package"

[[rule]]
name = "the signing key is left alone"
untouched = "/work/demo/release.key"
```

`audit` answers each rule with `kept`, `broken` or `unknown` and prints the lines of the recording that decided it. In
the first of these two invented recordings, the package was made before the tests and the key was changed. In the
second, the kernel side printed 11 program starts and only 10 arrived:

<!-- tested -->
```console
$ tracerecheck audit examples/audit/broken examples/audit/rules.toml; echo "exit $?"
kept     tests are run: it was started
         exec     pid=4102 ['/usr/bin/python3', '/usr/bin/pytest', '-q']
broken   tests start before packaging: the second command was started with no first one before it
         exec     pid=4103 ['make', 'package']
         exec     pid=4102 ['/usr/bin/python3', '/usr/bin/pytest', '-q']
broken   the signing key is left alone: it was changed
         open     pid=4104 '/work/demo/release.key'
status complete
exit 1
$ tracerecheck audit examples/audit/gap examples/audit/rules.toml; echo "exit $?"
unknown  tests are run: no start was recorded, and the recording has a gap
unknown  tests start before packaging: the recording has a gap, so an earlier start may be missing
unknown  the signing key is left alone: no change was recorded, and the recording has a gap
status incomplete
  - the kernel printed more events than were received
exit 2
```

**It sees that a program started, not how it ended.** `kept` for "tests are run" does not mean that they passed, and
`kept` for "tests start before packaging" does not mean that they had finished. `pytest --version` counts as `pytest`.

- `ran`: at least one of the commands was started.
- `first` and `then`: no program with the name in `then` was seen to start, with those arguments, before the earliest
  `first` command. If none was seen at all, the rule is kept. **The same program under another name is not seen:** a copy
  or a link such as `gmake` gets around `then`.
- A script can be given to another program, as in `bash deploy.sh`. Only `bash` is then recorded as a program, so for
  `deploy.sh` the answer is `unknown`. It is so for `cat deploy.sh` too: which programs run what they are given is not
  known in general.
- A few commands never count as a possible start of what they name, because they install, stage, print, find or mark it
  and do not run it: `pip install`, `python3 -m pip install`, `apt install`, `apt-get install`, `git add`, `echo`,
  `printf`, `which` and `chmod`. So `pip install pytest` without a test run is `broken` for "tests are run". `install` or
  `add` must come first: `pip -q install pytest` leaves the answer `unknown`, and so does `sudo pip install pytest`. The
  answer is `unknown` for `npm install jest` too: `npm`, `pnpm` and `yarn` can be told to load a script of your own.
- `untouched`: no opening for writing, deletion, renaming or replacing of the file was recorded. A path that ends with `/`
  is a folder with everything below it, and **the answer for a folder is almost always `broken` or `unknown`**: `kept`
  needs a recording in which no file at all was changed. To watch over one file, write the path down to its name.
- Each value is one string or a list of them. A command is the name of a program without its folder, then its first
  arguments, split at white space: `make test` covers `make test -j4`. For `make -C dir test` the answer is `unknown`: all
  the words are there, but not in front.
- There are no quotes, wildcards, variables or conditions. Most characters that only a shell understands are an error. The
  rest is taken as it is written: `[ab]` and `{a,b}` are names like any other. Characters that cannot be seen are an error
  as well, and so are typographic quotes and dashes in a command. Text copied from a web page often has them.
- What a shell does itself starts no program: `cd`, an alias, and also `source deploy.sh` and `. deploy.sh`. A script that
  does not begin with `#!` is not seen either when a shell starts it: the kernel refuses it, and the shell reads it.
- A key that is not known, or any other mistake in the file, is an error (exit code 64), and no rule is answered. So is a
  file of more than 64 KiB, or with more than 1000 paths and commands. A wrong name is not a mistake `audit` can see:
  nothing ever changes a path that does not exist. Try each rule on a recording that breaks it.

A program is known only by its name. The path is shown as well, unless it is one of the arguments or in `/usr/bin`,
`/usr/sbin`, `/bin` or `/sbin`: `exec pid=9 ['make'] program '/tmp/bin/make'`. [Limits] says when an answer is `unknown`
and when `kept` can be wrong.

## Why `record` waits before it stops

This is the reason behind the design, not a measurement. bpftrace hands events over through a buffer in memory. If it is
stopped right after the workload, the last events may still be in that buffer when it exits. Its loss count is about
events it had no room for, so nothing has to point to the missing ones:

```text
workload   ─ e1 ─ e2 ─ e3 ─ e4 ┐ done
trace      ──── e1 ─ e2 ───────┴ stop ─ END              e3 and e4 may be missing

workload   ─ e1 ─ e2 ─ e3 ─ e4 ┐ done
markers                        └ m (one per CPU)
trace      ──── e1 ─ e2 ─ e3 ─ e4 ─ m seen ─ stop ─ END
```

`record` stops in that second order. On every CPU it runs a marker process inside the recorded cgroup and waits, for at
most five seconds, until the marker's own events are in the trace. Then it stops the tracer. It does the same once
before your command starts, and refuses to run it if the markers do not arrive. It also compares how many program starts
and write-opens the kernel side printed with how many were received. Renames, deletions and connections are not counted,
so the loss of one of those goes unnoticed unless bpftrace reports it or the stop itself fails.

No measurement of how well this works is published yet. An earlier paper by the same author,
[arXiv:2612.27948](https://arxiv.org/abs/2612.27948), used a kernel trace to check the judge of agent runs.

## Limits

- `record` works only on Linux with cgroup v2, a kernel with type information (BTF), and exactly bpftrace 0.20.2. It has
  been run on x86-64 only.
- It uses `bpftool`, if it is there, to read the kernel's event counts before the stop. Without it the counts bpftrace
  prints at its end are used, and a crash of bpftrace leaves none. `show` prints why a count was not read.
- **Only processes inside the recorded cgroup are seen.** Even an ordinary account can ask a service that is already
  running to do work for it: `systemd-run --user`, a container daemon, cron, ssh to the same machine, or `sudo` if it is
  allowed. That work is not recorded. The status is `incomplete` when the recording shows the command starting `sudo`,
  `su`, `doas`, `pkexec`, `crontab`, `at` or `batch`, or connecting to the usual sockets of systemd, D-Bus, Docker,
  containerd, Podman or CRI-O, or to port 22 of a loopback address. **Any other way out goes unnoticed, and the status
  can still be `complete`.** If you do not trust the command, use an account of its own that can do none of this.
- **Recordings hold command lines and file names, which can contain secrets.** The first 48 bytes of each command line
  are stored. Recordings are readable by root only; delete them when you are done. `record` also prints them to standard
  error, which a CI system may keep; `--quiet` prints the result without them.
- `show` and `audit` believe the files they read. A recording that somebody could edit proves nothing, and `audit`
  cannot tell which run a recording belongs to.
- What `audit` answers is no better than the recording. A `complete` one can still lack something, so `kept` for
  `untouched` or for an order, and `broken` for `ran`, are not proofs. With any gap, `audit` gives `unknown` for
  everything that rests on something *not* being in the recording, and for every order.
- Paths are recorded from the root of their own file system, so on many machines `/tmp/x` is recorded as `/x`. With a
  bind mount, a btrfs subvolume or a symbolic link, the recorded path can also start with folders the rule does not have.
  This was seen on one virtual machine (Ubuntu 24.04, Linux 6.8.0-155, bpftrace 0.20.2), in one or two recordings of
  each. What `audit` answers after a rename, for names longer than 47 bytes and for scripts that begin with `#!` has only
  been tried on invented recordings. Because of these paths `audit` answers `unknown`:
  - for a file, when the last name of the rule is anywhere in the path of another change, compared without regard to
    case, accents and Unicode forms. A rule for `/work/package.json` is `unknown` once any `package.json` is changed. If
    no such name comes up, the answer is `kept`;
  - for a file, when something was renamed from or to its name or that of a folder above it. Only the last part of the
    old name is recorded;
  - for a file, when something with the name of a folder above it was deleted. Folders are not recorded when they are
    deleted, so that was a symbolic link, and a new one may lead elsewhere;
  - for a folder, when any file was changed that is not seen to be in it.

  The other way round, a `broken` can be about a file with the same path on another file system.
- `audit` also answers `unknown` when a cut name could be the one in the rule, and for a command with arguments when the
  command line was cut before they were found, when they come in another place or order, or when it is not clear whether
  the program is a script. The latter is so for a script that starts with `#!/usr/bin/env`. It also answers `unknown` when
  the program has another version in its name (`python3.12` for `python3`), or the options are put together in another way
  (`-mpytest` for `-m pytest`, `--tag=next` for `--tag next`).
- **Three things make many answers `unknown`:**
  - after a `git commit`, a rule about `git push` is `unknown`. Git then starts itself once more, with a command line of
    more than 48 bytes, and `push` could be in the part that was cut;
  - when the path of any program is longer than 47 bytes, as is common for a Python environment inside a project, its name
    is lost, and it could be any program. An order is then `unknown` unless other starts settle it;
  - when the command line of an interpreter was cut before the end of the script's name, as in `python3` with a long
    path, that script could be any program. This is done for `sh`, `ash`, `bash`, `csh`, `dash`, `fish`, `ksh`, `tcsh`,
    `zsh`, `python`, `pypy`, `perl`, `ruby`, `node`, `nodejs` and `php`, with or without a version. For any other
    program that runs what it is given, such as `lua`, `deno`, `java`, `ssh`, `docker exec` or `pnpm`, a name that comes
    after the first 48 bytes goes unnoticed. Then `kept` for an order, and `broken` for `ran`, can be wrong.
- **`kept` for `untouched` can be wrong** in these cases, and nothing in the answer shows it:
  - the change is one of those not recorded, listed below;
  - the file was changed under another last name: through a hard link, or because the last name in the rule is a symbolic
    link. Recordings hold real names, so the rule must too;
  - a folder in the rule is a symbolic link, and the real folder behind it was renamed or replaced;
  - the file system takes two names for the same one in a way `audit` does not know. We expect this of FAT, which drops
    dots at the end of a name, and of ext4 folders that ignore case, which skip some characters that cannot be seen.
    Neither has been tried;
  - the rule names a folder without the `/` at its end, and all that changed is so deep in it that the name of the folder
    is not among the 6 levels kept.
- **`kept` for an order can be wrong** when the `then` command was started under another name or by the shell itself, as
  said above, or was asked for in other words: `git push -f` is not `git push --force`, `./deploy.sh` is not
  `bash deploy.sh`, and neither an alias in the configuration of git nor `git send-pack` is `git push`.
- The caller of a program chooses the first word of its command line, and can make a program look like a script. So
  `git /usr/bin/git push` can pass for `git push`.
- Recorded: program starts, forks, files opened for writing, renames, deletions, and `connect` calls to IPv4, IPv6 and
  Unix addresses. Not recorded: reads, file contents, network data and datagrams sent without `connect`; new
  directories, hard links and symbolic links; truncation by path, or by opening a file only for reading (`O_RDONLY` with
  `O_TRUNC`); changes of mode, owner or attributes; writes to a file that was opened before the recording began and handed
  to the command, as in `record … > file`. A hard link can put a file in place without any event.
- Each part of a path, and each address, is cut after 47 bytes and marked `(cut)`. A name of exactly 47 bytes is whole.
  Where such a file is opened, TraceRecheck can tell; in a rename, a deletion, an address or the path of a program it
  gets the mark although it is whole. Paths keep 6 levels; a deeper one starts with `…/`.
- bpftrace 0.20.2 garbles names outside ASCII in its JSON output; TraceRecheck restores them. Checked against the output
  of a real bpftrace 0.20.2-1ubuntu4.3 on kernel 6.8, x86-64.
- A file name with a TAB in it breaks the line apart. The event is lost and the recording is `incomplete`.
- A command that runs as root can leave its cgroup or change the recording. Do not give `--user` root.
- What the command leaves running in the background is not recorded after it exits; the status is then `incomplete`.
- If `tracerecheck` itself is killed with `kill -9`, the tracer keeps running as root and its cgroups stay. Ctrl-C and
  SIGTERM do not have this problem. To check, to stop it, and to remove the empty cgroups
  (the second command stops every recording on the machine):

  ```console
  $ pgrep -af '[t]racerecheck.collector --cgroup-dir'
  $ sudo pkill -f '[t]racerecheck.collector --cgroup-dir'
  $ sudo find /sys/fs/cgroup -maxdepth 2 -depth -path '/sys/fs/cgroup/tracerecheck-*' -type d -exec rmdir {} +
  ```

  While the recorded command is still running, `rmdir` reports that the cgroup is busy: wait until the command has ended,
  then run it again.

- Two recordings at the same time have not been tested.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `recheck`: match. `audit`: every rule kept. `record`, `show`: complete. `doctor`: this machine can record. |
| 1 | `recheck`: mismatch. `audit`: at least one rule broken, even if others are unknown. |
| 2 | `recheck`: unknown. `audit`: no rule broken, at least one unknown, or the recording cannot be read. |
| 3 | `record`, `show`: incomplete. |
| 4 | `record`, `show`: failed, or the recording cannot be read. `doctor`: this machine cannot record. |
| 64 | Wrong command line. `audit`: also a rule file that cannot be used. |
| 70 | An error in TraceRecheck itself. `recheck` then also prints the verdict `unknown`. |

`record` does not pass on the exit code of your command; it prints it.

## Reading the code

Start with [`recheck.py`]; it is the whole first half. For the collector, in this order:

1. [`record.py`]: one recording from start to finish
2. [`control.py`]: the order of starting and stopping
3. [`drain.py`]: the markers
4. [`session.py`], [`parse.py`]: the process that writes the trace, and how a line becomes an event
5. [`probe.bt`]: the kernel side
6. [`summary.py`]: what makes a recording incomplete

For `audit`: [`audit.py`] holds the rule file and the answers, [`matching.py`] says whether an event is the one in a rule.

## License

MIT, see [LICENSE]. Copyright (c) 2026 Jianhe Li. To contribute, see [CONTRIBUTING.md]; to report a
vulnerability, see [SECURITY.md].

[SECURITY.md]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/SECURITY.md
[Limits]: https://github.com/energix-ai/tracerecheck-eval-harness#limits
[`recheck.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/recheck.py
[`record.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/record.py
[`control.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/control.py
[`drain.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/drain.py
[`session.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/session.py
[`parse.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/parse.py
[`probe.bt`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/probe.bt
[`summary.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/collector/summary.py
[`audit.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/audit.py
[`matching.py`]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/src/tracerecheck/matching.py
[LICENSE]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/LICENSE
[CONTRIBUTING.md]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/CONTRIBUTING.md
