# TraceRecheck

An agent says "release 1.4.2 is built". TraceRecheck checks that against evidence the agent did not write.

It has two separate commands. The first one needs no root:

| | What it does | What it needs |
|---|---|---|
| `tracerecheck recheck` | Compares a claimed version with the manifest your build step wrote: match, mismatch or unknown | Python 3.11 or 3.12 on Linux |
| `tracerecheck record` | Runs a command and records, from the kernel, what it executed and which files it changed | Linux, root, bpftrace 0.20.2 (Ubuntu 24.04 ships it) |

They are not connected yet: `recheck` does not read what `record` recorded.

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
$ sudo /opt/tracerecheck/bin/pip install --only-binary :all: tracerecheck==0.1.0
```

`record` refuses to start if somebody else could change anything Python loads code from; [SECURITY.md] has the list.
Start it as shown below: with `python -m`, the current directory is on that list too.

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

## Why `record` waits before it stops

This is the reason behind the design, not a measurement. bpftrace hands events over through a buffer for each CPU. If it
is stopped right after the workload, the last events may still be in such a buffer when it exits. Its loss count is about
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
- `show` believes the files it reads. A recording that somebody could edit proves nothing.
- Recorded: program starts, forks, files opened for writing, renames, deletions, and `connect` calls to IPv4, IPv6 and
  Unix addresses. Not recorded: reads, file contents, network data and datagrams sent without `connect`; new
  directories, hard links and symbolic links; truncation by path; changes of mode, owner or attributes. A hard link can
  put a file in place without any event.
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
| 0 | `recheck`: match. `record`, `show`: complete. `doctor`: this machine can record. |
| 1 | `recheck`: mismatch. |
| 2 | `recheck`: unknown. |
| 3 | `record`, `show`: incomplete. |
| 4 | `record`, `show`: failed, or the recording cannot be read. `doctor`: this machine cannot record. |
| 64 | Wrong command line. |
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
[LICENSE]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/LICENSE
[CONTRIBUTING.md]: https://github.com/energix-ai/tracerecheck-eval-harness/blob/main/CONTRIBUTING.md
