# Contributing

You need [uv](https://docs.astral.sh/uv/) 0.13.7 or later.

```console
$ uv sync --locked
$ uv run --locked pytest
$ uvx ruff@0.17.6 format --check . && uvx ruff@0.17.6 check .
$ uvx mypy@2.4.1
```

The tests in `tests/test_kernel.py` load the real probe. They are skipped unless you run them as root, on a machine you
can afford to disturb, from a copy that only root can change. The command is at the top of that file. Say in your pull
request whether you ran them.

- A change of behaviour needs a test that fails without it.
- Evidence that cannot be used is `unknown`, and a recording with a possible gap is `incomplete`. Never the reverse.
- Changes to `probe.bt`, or to the order of steps in `control.py` and `drain.py`, need a run on a real kernel.
