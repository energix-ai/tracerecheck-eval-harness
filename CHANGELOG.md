# Changelog

## 0.1.0 (unreleased)

First public version.

- `recheck` compares a claimed version with `release.json`: match, mismatch or unknown.
- `record` runs a command and records its program starts, file changes and connections with bpftrace. It drains every CPU
  before it stops, and reports each sign of a gap it can see.
- `show` prints a recording, `doctor` says what a machine lacks for recording.
