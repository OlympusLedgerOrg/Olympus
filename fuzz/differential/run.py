# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Differential fuzzing of canonical JSON: Rust against the Python and JS encoders.

Feeds the same bytes to all three (see README.md) and compares accept/reject
and the canonical bytes. A disagreement with Rust, the authoritative encoder,
counts as known only when Rust, fed the input as the other side reads it,
gives that side's exact answer (``Explainer``). Anything else is reported
unexplained, shrunk to a minimal input, and exits 1.
"""

import argparse
import decimal
import json
import random
import re
import subprocess
import sys
import threading
import unicodedata
from decimal import Decimal
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
VECTORS = REPO / "verifiers" / "test_vectors"
BATCH = 4000


# ---- oracles ------------------------------------------------------------------


class Oracle:
    """One long-lived oracle process speaking the hex line protocol."""

    def __init__(self, cmd: list[str]):
        self.cmd = cmd
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def ask(self, inputs: list[bytes]) -> list[str]:
        payload = "".join(b.hex() + "\n" for b in inputs).encode()
        writer = threading.Thread(target=self.proc.stdin.write, args=(payload,))
        writer.start()
        answers = []
        for _ in inputs:
            line = self.proc.stdout.readline()
            if not line.endswith(b"\n"):
                # EOF, or a partial reply cut short by a crash: never an answer.
                culprit = inputs[len(answers)].hex()
                raise RuntimeError(f"{self.cmd[-1]} exited {self.proc.wait()} on input {culprit}")
            answers.append(line.decode().rstrip("\n"))
        writer.join()
        return answers


def start_oracles(rust_bin: Path) -> dict[str, Oracle]:
    return {
        "rust": Oracle([str(rust_bin)]),
        "python": Oracle([sys.executable, "-I", str(HERE / "oracle_python.py")]),
        "js": Oracle(["node", str(HERE / "oracle_js.cjs")]),
    }


def evaluate(oracles: dict[str, Oracle], inputs: list[bytes]) -> list[dict[str, str]]:
    results: list[dict[str, str]] = [{} for _ in inputs]
    for start in range(0, len(inputs), BATCH):
        chunk = inputs[start : start + BATCH]
        for side, oracle in oracles.items():
            for i, answer in enumerate(oracle.ask(chunk)):
                results[start + i][side] = answer
    return results


def accepted(answer: str) -> bool:
    return answer.startswith("ok ")


def agree(a: str, b: str) -> bool:
    # Refusals agree whatever their reason; acceptances must match byte for byte.
    return a == b if accepted(a) or accepted(b) else True


def diverging(r: dict[str, str]) -> tuple[str, ...]:
    """The sides that disagree with Rust, the authoritative encoder."""
    return tuple(side for side in ("python", "js") if not agree(r["rust"], r[side]))


# ---- classification ------------------------------------------------------------

NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
RUST_UNICODE = "17.0"  # olympus_crypto::canonical::CANONICAL_UNICODE_VERSION
NODE_UNICODE = subprocess.run(
    ["node", "-p", "process.versions.unicode"], capture_output=True, text=True, check=True
).stdout.strip()
# How each side refuses a number it cannot hold.
NUMBER_REFUSALS = {
    "js": {"err unsafe-integer-not-allowed", "err non-finite-number-not-allowed"},
    "python": {"err Overflow", "err InvalidOperation", "err ValueError"},
}


def decode_literal(literal: str) -> str | None:
    try:
        return json.loads(literal)
    except ValueError:
        return None


def scan(text: str) -> tuple[list[tuple[int, int]], list[str], bool]:
    """Number token spans, decoded strings, and whether an object repeats a key.

    Lenient: it reads broken JSON too, as far as tokens can be told apart.
    """
    numbers, strings, repeated = [], [], False
    keys: list[set[str]] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            decoded = decode_literal(text[i : j + 1])
            if decoded is not None:
                strings.append(decoded)
                if keys and text[j + 1 :].lstrip(" \t\n\r").startswith(":"):
                    repeated |= decoded in keys[-1]
                    keys[-1].add(decoded)
            i = j + 1
        elif c == "-" or c.isdigit():
            m = NUMBER.match(text, i)
            end = m.end() if m and m.end() > i else i + 1
            if end > i + (c == "-"):
                numbers.append((i, end))
            i = end
        else:
            if c == "{":
                keys.append(set())
            elif c == "}" and keys:
                keys.pop()
            i += 1
    return numbers, strings, repeated


def differs(a: str, b: str) -> bool:
    try:
        return Decimal(a) != Decimal(b)
    except decimal.DecimalException:
        return True


def js_number(tok: str) -> str | None:
    """The double `JSON.parse` makes of `tok`, spelled as JSON; None if JS refuses it."""
    f = float(tok)
    if f in (float("inf"), float("-inf")) or (f.is_integer() and abs(f) > 2**53 - 1):
        return None
    return repr(f)


def py_number(tok: str) -> str | None:
    """What `Decimal.normalize()` keeps of `tok` (28-digit context); None if Python refuses it."""
    if not any(ch in tok for ch in ".eE") and len(tok.lstrip("-")) > 4300:
        return None
    try:
        d = Decimal(tok)
        return "0" if d.is_zero() else str(d.normalize())
    except decimal.DecimalException:
        return None


def neg_zero_standin(text: str) -> str | None:
    """A number absent from `text` that Rust keeps as written, or None.

    Python prints a nonzero negative that underflows its context as `-0`, which
    Rust reads as plain 0, so the model writes this instead and `explain` turns
    it back into `-0`. With every candidate taken, the model keeps `-0` and the
    input stays unexplained.
    """
    return next((f"-{d}e-999999999999999" for d in range(1, 10) if f"{d}e-999999999999999" not in text), None)


class Model(NamedTuple):
    text: bytes  # the input as the other side reads it
    found: list[str]  # the classes that changed it
    refused: bool  # whether that side refuses one of its numbers
    standin: str | None  # what stands for Python's `-0`, if anything does
    standins: int  # how many times the model wrote it


def model(text: str, side: str) -> Model:
    """`text` as the other side reads it, with what changed it on the way."""
    found, refused, standin, standins, looked = [], False, None, 0, False
    if side == "js" and text.startswith("\ufeff"):
        text = text[1:]
        found.append("js-strips-bom")
    spans, strings, repeated = scan(text)
    out, last = [], 0
    for a, b in spans:
        tok = text[a:b]
        seen = (js_number if side == "js" else py_number)(tok)
        if seen is None:
            refused = True
            if side == "js":
                found.append("js-double")
            else:
                big_int = not any(ch in tok for ch in ".eE") and len(tok.lstrip("-")) > 4300
                found.append("python-int-digits" if big_int else "python-decimal-range")
        elif differs(seen, tok):
            if side == "js":
                found.append("js-double")
            else:
                normal = abs(Decimal(tok).adjusted()) <= decimal.getcontext().Emax - 28
                found.append("python-decimal-precision" if normal else "python-decimal-range")
        if seen == "-0" and side == "python":
            if not looked:
                standin, looked = neg_zero_standin(text), True
            if standin:
                seen, standins = standin, standins + 1
        out += [text[last:a], tok if seen is None else seen]
        last = b
    out.append(text[last:])
    if side == "js" and repeated:
        found.append("js-duplicate-key-last-wins")
        out = [last_wins("".join(out))]
    # NFC is stable only for assigned code points: older tables leave a mark
    # that Unicode 17 assigns unreordered and uncomposed. Python 3.13 ships
    # 15.1; Node ships 17 from 22.24 but older on earlier releases.
    if side == "python" or NODE_UNICODE != RUST_UNICODE:
        if any(unicodedata.category(ch) == "Cn" for s in [text, *strings] for ch in s if not 0xD800 <= ord(ch) <= 0xDFFF):
            found.append(f"{side}-unicode-tables")
    return Model("".join(out).encode("utf-8", "surrogatepass"), found, refused, standin, standins)


class Token(str):
    """A number token, written back exactly as read."""


def last_wins(text: str) -> str:
    """`text` with each repeated key's earlier members dropped, as `JSON.parse` keeps them."""

    def dump(v) -> str:
        if isinstance(v, dict):
            return "{" + ",".join(json.dumps(k) + ":" + dump(x) for k, x in v.items()) + "}"
        if isinstance(v, list):
            return "[" + ",".join(map(dump, v)) + "]"
        return v if isinstance(v, Token) else json.dumps(v)

    def refuse(name: str):
        raise ValueError(name)

    try:
        return dump(json.loads(text, parse_float=Token, parse_int=Token, parse_constant=refuse))
    except (ValueError, RecursionError):
        return text


def mark_runs(text: str) -> list[str]:
    """`text` in NFD, cut before each starter: a starter and the marks after it.

    A mark is a character with a nonzero combining class, or one these tables
    leave unassigned (Unicode 17 may make it a mark).
    """
    runs: list[str] = []
    for ch in unicodedata.normalize("NFD", text):
        if runs and (unicodedata.combining(ch) or unicodedata.category(ch) == "Cn"):
            runs[-1] += ch
        else:
            runs.append(ch)
    return runs


def tables_only(a: str, b: str) -> bool:
    """Could one run differ from the other by Unicode tables alone?

    Canonical ordering is a stable sort by combining class, and an assigned
    character's class never changes. So a run with no unassigned character
    must match exactly, and in any run, marks of one class keep their order;
    only an unassigned character, and marks it lets past, may move.
    """
    if a == b:
        return True
    if sorted(a) != sorted(b) or not any(unicodedata.category(ch) == "Cn" for ch in a):
        return False
    assigned = lambda run, ccc: [ch for ch in run[1:] if unicodedata.category(ch) != "Cn" and unicodedata.combining(ch) == ccc]
    return a[0] == b[0] and all(assigned(a, c) == assigned(b, c) for c in {unicodedata.combining(ch) for ch in a})


def same_code_points(side: str, rust: str) -> bool:
    """Both accepted, the side's output NFC under these tables, and differing
    from Rust's only where Unicode tables can make them differ."""
    if not (accepted(side) and accepted(rust)):
        return False
    side_text, rust_text = (bytes.fromhex(x[3:]).decode() for x in (side, rust))
    if unicodedata.normalize("NFC", side_text) != side_text:
        return False
    ra, rb = mark_runs(side_text), mark_runs(rust_text)
    return len(ra) == len(rb) and all(tables_only(x, y) for x, y in zip(ra, rb))


class Explainer:
    """Checks that a known class accounts for the answer a side actually gave:
    Rust, fed the input as that side reads it, must give that same answer."""

    def __init__(self, oracles: dict[str, Oracle]):
        self.rust = {"rust": oracles["rust"]}
        self.cache: dict[bytes, str] = {}

    def models(self, data: bytes, side: str) -> Model | None:
        try:
            return model(data.decode("utf-8"), side)
        except UnicodeDecodeError:
            return None

    def prefetch(self, items: list[tuple[bytes, str]]) -> None:
        wanted = {m.text for d, side in items if (m := self.models(d, side)) and m.text not in self.cache}
        wanted = list(wanted)
        for data, r in zip(wanted, evaluate(self.rust, wanted)):
            self.cache[data] = r["rust"]

    def explain(self, data: bytes, side: str, r: dict[str, str]) -> str | None:
        m = self.models(data, side)
        if m is None or not m.found:
            return None
        found, refused = m.found, m.refused
        self.prefetch([(data, side)])
        expected = self.cache[m.text]
        if m.standins and accepted(expected):
            body, standin = bytes.fromhex(expected[3:]), m.standin.encode()
            # Swap back only if the answer spells the stand-in exactly as often
            # as the model wrote it. Any other count (a string that decodes to
            # it, say) means the prediction cannot be trusted at all.
            if body.count(standin) != m.standins:
                return None
            expected = "ok " + body.replace(standin, b"-0").hex()
        if r[side] == expected and r[side] != r["rust"]:
            return found[0]
        if refused and r[side] in NUMBER_REFUSALS[side]:
            return next(c for c in found if c in ("js-double", "python-int-digits", "python-decimal-range"))
        # Compare with Rust's answer on the side's reading as well as on the
        # input itself, so a table difference in a string is still explained
        # when a number in the same document was also read differently.
        if f"{side}-unicode-tables" in found and (
            same_code_points(r[side], r["rust"]) or same_code_points(r[side], expected)
        ):
            return f"{side}-unicode-tables"
        return None


# ---- generator -----------------------------------------------------------------

NUMBER_SEEDS = [
    "0", "-0", "0.0", "-0.0", "1", "-1", "01", "00", "-", "1.", ".5", "1e", "1e+", "+1",
    "1.50", "1.5e-7", "1e-7", "0.000001", "0.0000001", "1e20", "1e21", "100000000000000000000",
    "1000000000000000000000", "9007199254740993", "9007199254740992", "1E400", "1e-400",
    "123456789012345678901234567890", "1.2345678901234567890123456789",
    "0.1000000000000000000001", "5e9223372036854775807", "0.5e-9223372036854775808",
    "12e9223372036854775807", "50e9223372036854775807", "1e999999", "1e1000000", "1e-1000000",
    "1e-999999", "1e-1000030", "9" * 29, "1" + "0" * 4301, "1.0e+0", "-1.23E-0", "1e00", "1e-00",
    "0e5", "0e-9223372036854775808", "2.5e-324", "1.7976931348623157e308", "4.9e-324",
]
STRING_SEEDS = [
    r"\"", r"\\", r"\/", r"\b", r"\f", r"\n", r"\r", r"\t", r"\u0000", r"\u001f", r"\u007f",
    r"\u2028", r"\u2029", r"\ud83d\ude00", r"\uD83D\uDE00", r"\ud800", r"\udc00", r"\ud800\u0041",
    r"\ud800\ud800", r"\x", r"\u12", r"\u12g4", r"\U0041", r"\'", "e\u0301", "\u00e9", "A\u030a",
    "\u212b", "\u1e9b\u0323", "\ufb01", "\u0301", "a\u05c8\u0301", "a\u0316\u05c9", "\U00010000",
    "\uffff", "\ufeff", "\U0001f600", "\u0378", "\U000e0001", "\x01", "\x7f", "\u0085", "\u00a0",
    "\U0001612a\u0301", "\U00011f00\u0301", "a\u0897\u0301",
]
INVALID_UTF8 = [
    b"\x80", b"\xbf", b"\xc0\xaf", b"\xc1\xbf", b"\xe0\x80\xaf", b"\xed\xa0\x80", b"\xed\xbf\xbf",
    b"\xf0\x80\x80\xaf", b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xff", b"\xfe", b"\xc3",
    b"\xe2\x82", b"\xf0\x9f\x98", b"\xed\xa0\xbd\xed\xb8\x80", b"\xef\xbb\xbf",
]
WS = [" ", "\t", "\n", "\r", "", "", "", "\x0b", "\x0c", "\u00a0"]


def gen_number(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return rng.choice(NUMBER_SEEDS)
    sign = rng.choice(["", "", "-"])
    intpart = rng.choice(["0", str(rng.randint(1, 9)) + "".join(rng.choices("0123456789", k=rng.randint(0, 40)))])
    frac = "." + "".join(rng.choices("0123456789", k=rng.randint(1, 40))) if rng.random() < 0.5 else ""
    exp = ""
    if rng.random() < 0.5:
        e = rng.choice([rng.randint(-30, 30), rng.randint(-10**6, 10**6), rng.choice([2**63 - 1, -(2**63), 2**63, 999999, -999999, 21, 20, -6, -7])])
        exp = rng.choice("eE") + rng.choice(["", "+"] if e >= 0 else [""]) + str(e)
    return sign + intpart + frac + exp


def gen_string(rng: random.Random) -> str:
    parts = []
    for _ in range(rng.randint(0, 4)):
        r = rng.random()
        if r < 0.6:
            parts.append(rng.choice(STRING_SEEDS))
        elif r < 0.8:
            parts.append(chr(rng.choice([rng.randint(0x20, 0x7e), rng.randint(0xa0, 0x2fff), rng.randint(0x10000, 0x10ffff)])).replace('"', "").replace("\\", ""))
        else:
            parts.append("\\u%04x" % rng.randint(0, 0xFFFF))
    return '"' + "".join(parts) + '"'


def gen_value(rng: random.Random, depth: int) -> str:
    r = rng.random()
    if depth > 3 or r < 0.35:
        return gen_number(rng)
    if r < 0.6:
        return gen_string(rng)
    if r < 0.65:
        return rng.choice(["true", "false", "null", "nul", "tru", "NaN", "Infinity", "-Infinity"])
    if r < 0.8:
        items = [gen_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
        return "[" + rng.choice(WS) + ",".join(items) + rng.choice(WS) + "]"
    keys = [gen_string(rng) for _ in range(rng.randint(0, 4))]
    if keys and rng.random() < 0.2:
        keys.append(rng.choice(keys))
    pairs = [k + rng.choice(WS) + ":" + rng.choice(WS) + gen_value(rng, depth + 1) for k in keys]
    return "{" + ",".join(pairs) + "}"


def gen_nested(rng: random.Random) -> str:
    d = rng.choice([63, 64, 65, 66, rng.randint(1, 200)])
    if rng.random() < 0.5:
        return "[" * d + gen_value(rng, 9) + "]" * d
    return '{"x":' * d + gen_value(rng, 9) + "}" * d


def mutate(rng: random.Random, data: bytes) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        op = rng.random()
        pos = rng.randint(0, len(b))
        if op < 0.4:
            b[pos:pos] = rng.choice(INVALID_UTF8)
        elif op < 0.6 and b:
            del b[min(pos, len(b) - 1)]
        elif op < 0.8 and b:
            b[min(pos, len(b) - 1)] = rng.randint(0, 255)
        else:
            b[pos:pos] = rng.choice([b'"', b"\\", b",", b"]", b"}", b":", b"\x00", b" ", b"0"])
    return bytes(b)


def generate(rng: random.Random) -> bytes:
    r = rng.random()
    if r < 0.05:
        text = gen_nested(rng)
    else:
        text = rng.choice(WS[:5]) + gen_value(rng, 0) + rng.choice(WS[:5])
    data = text.encode("utf-8", "surrogatepass")
    if rng.random() < 0.25:
        data = mutate(rng, data)
    if rng.random() < 0.03:
        data = b"\xef\xbb\xbf" + data
    return data


# ---- inputs, shrinking, reporting -----------------------------------------------


def tsv_inputs() -> list[bytes]:
    names = ("canonicalizer_vectors.tsv", "canonicalizer_rejected.tsv")
    lines = [l for n in names for l in (VECTORS / n).read_text().splitlines()]
    return [bytes.fromhex(l.split("\t")[1]) for l in lines if l and not l.startswith("#")]


def corpus_inputs(dirs: list[str], libfuzzer_dirs: list[str]) -> list[bytes]:
    out = []
    for d in dirs:
        out += [p.read_bytes() for p in sorted(Path(d).iterdir()) if p.is_file()]
    # fuzz_canonicalize_bytes entries start with a mode byte; only raw-mode
    # (even) entries are JSON bytes, and the mode byte is not part of them.
    for d in libfuzzer_dirs:
        for p in sorted(Path(d).iterdir()):
            data = p.read_bytes() if p.is_file() else b""
            if data and data[0] % 2 == 0:
                out.append(data[1:])
    return out


def signature(r: dict[str, str]) -> tuple:
    return tuple(accepted(r[s]) for s in ("rust", "python", "js")) + diverging(r)


def shrink(cmds: dict[str, "Oracle"], data: bytes, want: tuple, budget: int = 400) -> bytes:
    """ddmin over bytes, keeping the same accept pattern and diverging sides."""
    n = 2
    while len(data) > 1 and budget > 0:
        budget -= 1
        size = max(1, len(data) // n)
        candidates = [data[:i] + data[i + size :] for i in range(0, len(data), size)]
        results = evaluate(cmds, candidates)
        hit = next((c for c, r in zip(candidates, results) if signature(r) == want), None)
        if hit is not None:
            data, n = hit, max(n - 1, 2)
        elif size == 1:
            break
        else:
            n = min(n * 2, len(data))
    return data


def short(answer: str) -> str:
    if accepted(answer):
        body = bytes.fromhex(answer[3:])
        return "ok " + body[:60].decode("utf-8", "backslashreplace") + ("…" if len(body) > 60 else "")
    return answer


def replay(cmds: dict[str, "Oracle"], path: Path) -> int:
    rows = [l.split("\t") for l in path.read_text().splitlines() if l and not l.startswith("#")]
    results = evaluate(cmds, [bytes.fromhex(r[1]) for r in rows])
    bad = 0
    for row, res in zip(rows, results):
        want = {"rust": row[2], "python": row[3], "js": row[4]}
        for side in ("rust", "python", "js"):
            ok = {want[side]}
            # The JS answer was recorded under Unicode 17. Node with tables
            # older than the mark answers like Python instead; nothing else.
            if side == "js" and row[5] == "python-unicode-tables" and NODE_UNICODE != RUST_UNICODE:
                ok.add(want["python"])
            if res[side] not in ok:
                bad += 1
                print(f"{row[0]}: {side} now answers {short(res[side])}, recorded {short(want[side])}")
    print(f"replayed {len(rows)} recorded divergences, {bad} changed")
    return 1 if bad else 0


def self_test(cmds: dict[str, "Oracle"], path: Path) -> int:
    """Every pinned row must stay explained, and lose its explanation when the
    other side's answer is swapped for an unrelated one."""
    rows = [l.split("\t") for l in path.read_text().splitlines() if l and not l.startswith("#")]
    explainer, bad = Explainer(cmds), 0
    for row in rows:
        data = bytes.fromhex(row[1])
        r = {"rust": row[2], "python": row[3], "js": row[4]}
        side = "python" if row[5].startswith("python") else "js"
        tampered = ["err TypeError", "ok " + b'"x"'.hex()]
        if explainer.explain(data, side, r) != row[5]:
            bad += 1
            print(f"{row[0]}: not explained as {row[5]}")
        for answer in tampered:
            if explainer.explain(data, side, {**r, side: answer}):
                bad += 1
                print(f"{row[0]}: {side} answer {short(answer)} was explained")
    # Same code points as a table-only difference would give, but two letters
    # swapped, which no NFC reordering does.
    data = '"ab\u0897\u0f7b"'.encode()
    r = evaluate(cmds, [data])[0]
    if explainer.explain(data, "python", r) != "python-unicode-tables":
        bad += 1
        print("letters-and-marks: the real Python answer is not explained")
    if explainer.explain(data, "python", {**r, "python": "ok " + '"ba\u0897\u0f7b"'.encode().hex()}):
        bad += 1
        print("letters-and-marks: swapped letters were explained")
    # Two same-class marks swapped in a string with no unassigned character,
    # beside one that has one: NFC never swaps marks of one class.
    data = '["\\u0378","q\\u0301\\u0300"]'.encode()
    r = evaluate(cmds, [data])[0]
    swapped = json.dumps(["\u0378", "q\u0300\u0301"], ensure_ascii=False, separators=(",", ":"))
    if explainer.explain(data, "python", {**r, "python": "ok " + swapped.encode().hex()}):
        bad += 1
        print("same-class marks: a swap NFC never makes was explained")
    # A decomposed accent the side's own tables would have composed.
    data = '["\\u0378","\\u00e9"]'.encode()
    r = evaluate(cmds, [data])[0]
    decomposed = json.dumps(["\u0378", "e\u0301"], ensure_ascii=False, separators=(",", ":"))
    if explainer.explain(data, "python", {**r, "python": "ok " + decomposed.encode().hex()}):
        bad += 1
        print("composition: an answer that is not NFC was explained")
    # A table difference in a string beside a number Python rounds: each is
    # explained alone, so together they must be too, and a changed letter in
    # the string still must not be.
    data = '["a\u0897\u0301\ua9b3",123456789012345678901234567890]'.encode()
    r = evaluate(cmds, [data])[0]
    if explainer.explain(data, "python", r) != "python-unicode-tables":
        bad += 1
        print("tables and precision: the real Python answer is not explained")
    swapped = r["python"]
    if accepted(swapped):
        body = bytes.fromhex(swapped[3:]).decode()
        swapped = "ok " + body.replace('"a', '"b', 1).encode().hex()
    if explainer.explain(data, "python", {**r, "python": swapped}):
        bad += 1
        print("tables and precision: a changed letter was explained")
    # Python's `-0` for a negative that underflowed, put on the wrong element.
    data = b"[-1e-1000030,1e-1000030]"
    r = evaluate(cmds, [data])[0]
    if explainer.explain(data, "python", r) != "python-decimal-range":
        bad += 1
        print("negative zero: the real Python answer is not explained")
    if explainer.explain(data, "python", {**r, "python": "ok " + b"[0,-0]".hex()}):
        bad += 1
        print("negative zero: -0 on the positive number was explained")
    # A string that decodes to the stand-in, beside a number Python prints as
    # -0: an answer echoing the stand-in back is not Python's.
    data = b'[-1e-1000030,"-1\\u0065-999999999999999"]'
    r = evaluate(cmds, [data])[0]
    echoed = "ok " + b'[-1e-999999999999999,"-1e-999999999999999"]'.hex()
    if explainer.explain(data, "python", {**r, "python": echoed}):
        bad += 1
        print("negative zero: an answer echoing the stand-in was explained")
    print(f"self-test on {len(rows)} rows, {bad} failures")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iterations", type=int, default=20000, help="generated inputs")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--corpus", action="append", default=[], help="directory of extra inputs")
    ap.add_argument("--libfuzzer-corpus", action="append", default=[], help="fuzz_canonicalize_bytes corpus")
    ap.add_argument("--rust-bin", default=str(REPO / "fuzz" / "target" / "release" / "examples" / "canon_oracle"))
    ap.add_argument("--replay", help="check a known_divergences.tsv still holds")
    ap.add_argument("--self-test", help="check the classifier against a known_divergences.tsv")
    ap.add_argument("--examples", type=int, default=2, help="shortest inputs printed per class")
    args = ap.parse_args()

    rust_bin = Path(args.rust_bin)
    if not rust_bin.exists():
        manifest = str(REPO / "fuzz" / "Cargo.toml")
        cmd = ["cargo", "build", "--locked", "--release", "--manifest-path", manifest, "--example", "canon_oracle"]
        subprocess.run(cmd, check=True)
    cmds = start_oracles(rust_bin)
    if args.replay:
        return replay(cmds, Path(args.replay))
    if args.self_test:
        return self_test(cmds, Path(args.self_test))

    rng = random.Random(args.seed)
    inputs = tsv_inputs() + corpus_inputs(args.corpus, args.libfuzzer_corpus) + [generate(rng) for _ in range(args.iterations)]
    results = evaluate(cmds, inputs)

    explainer = Explainer(cmds)
    explainer.prefetch([(d, side) for d, r in zip(inputs, results) for side in diverging(r)])
    by_class: dict[str, list[tuple[bytes, dict[str, str]]]] = {}
    for data, r in zip(inputs, results):
        sides = diverging(r)
        if not sides:
            continue
        # The lenient scanner misses tokens in badly broken input; shrinking
        # first keeps the cause and drops the noise around it.
        why = {side: explainer.explain(data, side, r) for side in sides}
        if not all(why.values()):
            small = shrink(cmds, data, signature(r))
            small_r = evaluate(cmds, [small])[0]
            small_why = {side: explainer.explain(small, side, small_r) for side in diverging(small_r)}
            # Keep the shrunk input only if it is still unexplained; a cut that
            # restores a known answer would otherwise hide the original failure.
            if not all(small_why.values()):
                data, r, why = small, small_r, small_why
        sides = list(why)
        for side in sides:
            by_class.setdefault(why[side] or f"UNEXPLAINED-{side}", []).append((data, r))
        # Python and JS agreeing with each other against Rust, with either of
        # them unexplained, is the shape a Rust bug would take.
        if len(sides) == 2 and agree(r["python"], r["js"]) and not all(why.values()):
            by_class.setdefault("RUST-OUTVOTED", []).append((data, r))

    agreed, by_all = sum(not diverging(r) for r in results), sum(all(map(accepted, r.values())) for r in results)
    print(f"{len(inputs)} inputs, {agreed} agreed ({by_all} accepted by all three)")
    unexplained = 0
    for cls in sorted(by_class):
        hits = by_class[cls]
        print(f"\n{cls}: {len(hits)}")
        if cls.startswith(("UNEXPLAINED", "RUST-OUTVOTED")):
            unexplained += len(hits)
        shortest = {data: r for data, r in sorted(hits, key=lambda h: -len(h[0]))}
        for data, r in sorted(shortest.items(), key=lambda h: len(h[0]))[: args.examples]:
            shown = repr(data) if len(data) <= 120 else repr(data[:120]) + f"… ({len(data)} bytes)"
            print(f"  input {shown}\n" + "".join(f"    {s:6} {short(r[s])}\n" for s in ("rust", "python", "js")), end="")
    return 1 if unexplained else 0


if __name__ == "__main__":
    sys.exit(main())
