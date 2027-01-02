# Changelog

## 0.2.1

- `record` no longer asks bpftrace for the path of each new cgroup. bpftrace 0.20.2 walks the cgroup tree for it and can
  abort with "cannot increment recursive directory iterator" when another process removes a cgroup at that moment; the
  recording then breaks off. The `path` of a `cgroup` event is now empty. Nothing in this package used it. Recordings
  made by earlier versions can still be read.

## 0.2.0

- `audit` compares a recording with rules in a TOML file: a command was started, one was started before another, a file
  or folder was left alone. It answers each with kept, broken or unknown. It sees that a program started, not whether it
  succeeded. For a folder the answer is kept only if no file at all was changed.

## 0.1.0

First public version.

- `recheck` compares a claimed version with `release.json`: match, mismatch or unknown.
- `record` runs a command and records its program starts, file changes and connections with bpftrace. It drains every CPU
  before it stops, and reports each sign of a gap it can see.
- `show` prints a recording, `doctor` says what a machine lacks for recording.
