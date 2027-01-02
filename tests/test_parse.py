import json
from pathlib import Path

import pytest

from tracerecheck.collector.model import Counters, EventRecord, Lost, Malformed, Other
from tracerecheck.collector.parse import RAW_MAX_BYTES, parse_line

NONCE = "1234567890abcdef"


def escape(data: bytes) -> bytes:
    """What bpftrace 0.20.2 does to a string in JSON output on machines where char is signed."""
    out = b""
    for byte in data:
        if byte > 0x7F:
            out += b"\\u%x" % (byte - 256 & 0xFFFFFFFF)
        else:
            out += json.dumps(chr(byte))[1:-1].encode()
    return out


def printf(*fields, escaped=escape) -> bytes:
    data = b"\t".join(f if isinstance(f, bytes) else str(f).encode() for f in (NONCE, *fields))
    return b'{"type": "printf", "data": "' + escaped(data) + b'\\n"}\n'


def parse(line: bytes):
    return parse_line(line, NONCE, 5)


def event(*fields, **options):
    record = parse(printf(*fields, **options))
    assert isinstance(record, EventRecord), record
    return record.event.to_json()


def opened(*names, **options):
    names = [*names, *[""] * (6 - len(names))]
    return parse(printf("W", 1, 77, 9, *[len(n) for n in names], 2, "sh", *names, **options))


def test_exec():
    assert event("E", 1, 77, 9, 8, 20, r"\x6c\x73\x00\x2d\x6c\x00", "bash", "/usr/bin/ls") == {
        "type": "exec",
        "ts": 1,
        "cg": 77,
        "pid": 9,
        "ppid": 8,
        "comm": "bash",
        "file": "/usr/bin/ls",
        "argv": ["ls", "-l"],
        "argv_len": 20,
        "argv_trunc": True,
        "file_trunc": False,
    }
    assert event("E", 1, 77, 9, 8, 6, "6c 73 00 2d 6c 00", "bash", "x" * 47)["argv_trunc"] is False
    assert event("E", 1, 77, 9, 8, 0, "", "bash", "x" * 46)["file_trunc"] is False
    assert event("E", 1, 77, 9, 8, 0, "", "bash", "x" * 47 + "..")["file_trunc"] is True


def test_write_open():
    seen = event("W", 1, 77, 9, 7, 3, 1, 0, 0, 0, 2, "sh", "out.txt", "tmp", "/", "", "", "")
    assert (seen["op"], seen["path"], seen["abs"], seen["name_trunc"]) == ("open", "/tmp/out.txt", True, False)
    assert (seen["name_lens"], seen["depth"], "old" in seen) == ([7, 3, 1, 0, 0, 0], 2, False)


def test_path_deeper_than_the_probe_reads():
    seen = event("U", 1, 77, 9, "sh", *"fedcba")
    assert (seen["op"], seen["path"], seen["abs"]) == ("unlink", "\u2026/a/b/c/d/e/f", False)


def test_rename_and_cut_names():
    seen = event("R", 1, 77, 9, "sh", "o" * 47 + "..", "new", "/", "", "", "", "")
    assert (seen["op"], seen["old"], seen["path"], seen["name_trunc"]) == ("rename", "o" * 47, "/new", True)


@pytest.mark.parametrize(
    ("family", "port", "address", "expected"),
    [
        (2, 80, "10.0.0.1", ("inet", "10.0.0.1:80")),
        (10, 443, "::1", ("inet6", "[::1]:443")),
        (1, 0, "/run/x.sock", ("unix", "/run/x.sock")),
        (16, 0, "", ("16", "")),
    ],
)
def test_connect(family, port, address, expected):
    seen = event("C", 1, 77, 9, family, port, "curl", address)
    assert (seen["family"], seen["dest"]) == expected


def test_cut_address_and_cgroup_path():
    assert event("C", 1, 77, 9, 1, 0, "curl", "/" * 47 + "..")["dest_trunc"] is True
    assert event("C", 1, 77, 9, 1, 0, "curl", "/" * 47)["dest_trunc"] is False
    assert event("P", 1, 77, "/" * 47 + "..")["path_trunc"] is True


@pytest.mark.parametrize(("length", "cut"), [(47, False), (48, True), (300, True)])
def test_kernel_length_tells_a_whole_name_from_a_cut_one(length, cut):
    lengths = [length, 1, 0, 0, 0, 0]
    seen = event("W", 1, 77, 9, *lengths, 1, "sh", "x" * 47 + "..", "/", "", "", "", "")
    assert (seen["path"], seen["name_trunc"]) == ("/" + "x" * 47, cut)
    lengths = [length, 48, 1, 0, 0, 0]
    assert event("W", 1, 77, 9, *lengths, 2, "sh", "x" * 47 + "..", "y" * 47 + "..", "/", "", "", "")["name_trunc"]


def test_small_events():
    assert event("B", 1) == {"type": "begin", "ts": 1}
    assert event("Z", 1) == {"type": "end", "ts": 1}
    assert event("H", 1) == {"type": "hb", "ts": 1}
    assert event("P", 1, 77, "") == {"type": "cgroup", "ts": 1, "cg": 77, "path": "", "path_trunc": False}
    assert event("P", 1, 77, "/a") == {"type": "cgroup", "ts": 1, "cg": 77, "path": "/a", "path_trunc": False}
    assert event("F", 1, 77, 9, 10) == {"type": "fork", "ts": 1, "cg": 77, "pid": 9, "child": 10}


@pytest.mark.parametrize("escaped", [escape, lambda data: data.replace(b"\t", b"\\t")], ids=["escaped", "raw bytes"])
def test_non_ascii_names(escaped):
    record = opened("\u53d1\u5e03.json".encode(), "caf\u00e9".encode(), b"/", escaped=escaped)
    assert record.event.path == "/caf\u00e9/\u53d1\u5e03.json"
    assert not record.event.name_trunc
    assert "name_invalid" not in record.to_json()


def test_name_that_looks_like_an_escape():
    assert opened(rb"\uffffffe5", b"/").event.path == r"/\uffffffe5"


def test_undecodable_name_is_flagged():
    record = opened(b"a\xe5b", b"/")
    assert record.event.path == "/a\ufffdb"
    assert record.to_json()["name_invalid"] is True


def test_character_split_by_the_cut_is_not_an_invalid_name():
    record = opened("\u53d1".encode() * 15 + b"\xe5\x8f..", b"/")
    assert record.event.path == "/" + "\u53d1" * 15
    assert (record.event.name_trunc, record.name_invalid) == (True, False)
    assert opened(b"\xe5\x8f", b"/").name_invalid
    assert opened(b"x" * 20 + b"\xe5" + b"x" * 26 + b"..", b"/").name_invalid


def test_process_name_cut_by_the_kernel_inside_a_character():
    # The program was called "x" and six Chinese characters; the kernel keeps 15 bytes and adds no mark.
    kept = "x\N{CJK UNIFIED IDEOGRAPH-53D1}\N{CJK UNIFIED IDEOGRAPH-5E03}\N{CJK UNIFIED IDEOGRAPH-5DE5}"
    kept += "\N{CJK UNIFIED IDEOGRAPH-5177}"
    whole = kept.encode() + b"\xe8\x84"
    record = parse(printf("U", 1, 77, 9, whole, "f", "/", "", "", "", ""))
    assert len(whole) == 15
    assert (record.event.comm, record.event.name_trunc, record.name_invalid) == (kept, False, False)
    for bad in (whole[:-5] + b"\xe8\x84", b"\xe8" + b"x" * 14):  # too short to be cut; broken at the start
        assert parse(printf("U", 1, 77, 9, bad, "f", "/", "", "", "", "")).name_invalid


@pytest.mark.parametrize("name", ["a..", "..", "x" * 46 + "..", "x" * 47 + ".", "x" * 44 + "..", "x" * 49])
def test_dots_that_are_not_the_cut_mark(name):
    record = opened(name.encode(), b"/")
    assert (record.event.path, record.event.name_trunc) == ("/" + name, False)


def test_lines_printed_by_a_real_bpftrace():
    """Taken unchanged from bpftrace 0.20.2-1ubuntu4.3 on kernel 6.8: name, was it cut, is it invalid."""
    lines = (Path(__file__).parent / "data" / "bpftrace-0.20.2.jsonl").read_bytes().splitlines(keepends=True)
    seen = []
    for line in lines:
        nonce = line.split(b'"data": "')[1][:16].decode()
        record = parse_line(line, nonce, 5)
        if isinstance(record, EventRecord):
            seen.append((record.event.path.rsplit("/", 1)[1], record.event.name_trunc, record.name_invalid))
        else:
            seen.append(record.KIND)
    edition = "\u7248"  # three bytes in UTF-8
    assert seen == [
        ("\u53d1\u5e03.json", False, False),
        ("\u30ea\u30ea\u30fc\u30b9.json", False, False),
        ("caf\u00e9.json", False, False),
        ("\U0001f4e6.json", False, False),
        ("\U0001f4e62.json", False, False),
        (edition * 15, False, False),  # 45 bytes
        (edition * 15 + "x", False, False),  # 46
        (edition * 15 + "ab", False, False),  # 47: whole; the kernel length tells it from a cut one
        (edition * 15, True, False),  # 48: two of the last character's three bytes were kept
        ("a" + edition * 15, True, False),  # 49: one of three was kept
        ("\ufffd.bad", False, True),
        ("latin-\ufffd.bad", False, True),
        (r"lit\uffffffe5.x", False, False),
        ("x\\", False, False),
        "malformed",  # a TAB in a name breaks the line apart
        ("ctl\x01\x1f\x7f", False, False),
    ]


@pytest.mark.parametrize("line", [b"Lost 12 events\n", b'{"type": "lost_events", "data": {"events": 12}}\n'])
def test_lost(line):
    assert parse(line) == Lost(5, 12)


def test_counters():
    assert parse(b'{"type": "map", "data": {"@sent_e": 3}}') == Counters(5, {"sent_e": 3})
    for data in (b'{"@seen": 3}', b'{"@sent_e": true}', b"{}", b"[]", b'{"@sent_e": {"0": 1}}'):
        assert isinstance(parse(b'{"type": "map", "data": ' + data + b"}"), Other)


@pytest.mark.parametrize("line", [b"\n", b'{"type": "attached_probes", "data": {"probes": 9}}\n'])
def test_other(line):
    assert parse(line) == Other(5, line.decode().rstrip("\n"), len(line) - 1)


@pytest.mark.parametrize(
    "line",
    [
        b"not json",
        b"[1]",
        b"[" * 200_000,
        b"Lost " + b"9" * 5000 + b" events",
        b"\xff\xfe",
        b'{"type": "printf"}',
        b'{"type": "printf", "data": 5}',
        b'{"type": "lost_events", "data": null}',
        b'{"type": "lost_events", "data": {"events": "x"}}',
        b'{"type": "lost_events", "data": {"events": 1e999}}',
        printf("B", 1).replace(NONCE.encode(), b"2234567890abcdef"),
        printf("?", 1),
        printf("B", "x"),
        printf("P", 1, "x", "/a"),
    ],
)
def test_malformed_never_raises(line):
    record = parse(line)
    assert isinstance(record, Malformed)
    assert (record.cg, record.raw_len) == (None, len(line.rstrip(b"\n")))
    assert len(record.raw) <= RAW_MAX_BYTES


def test_malformed_event_keeps_its_cgroup():
    assert parse(printf("F", 1, 77, 9)).cg == 77  # a field short
    assert parse(printf("F", 1, 77, 9, "x")).cg == 77
    assert parse(printf("E", 1, 77, 9, 8, 20, "zz", "bash", "/bin/ls")).cg == 77
