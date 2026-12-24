# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Differential fuzzing of canonical JSON: Rust against the Python and JS encoders.

Feeds the same bytes to all three (see README.md) and compares accept/reject
and the canonical bytes. Each disagreement with Rust, the authoritative
encoder, falls in a known class (``KNOWN``) or is reported unexplained, shrunk
to a minimal input; anything unexplained exits 1.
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
from decimal import Decimal, InvalidOperation
from pathlib import Path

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
            if not line:
                raise RuntimeError(f"{self.cmd[-1]} exited {self.proc.wait()} mid-batch")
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
WIDE = decimal.Context(prec=decimal.MAX_PREC, Emax=decimal.MAX_EMAX, Emin=decimal.MIN_EMIN)


def decode_literal(literal: str) -> str | None:
    try:
        return json.loads(literal)
    except ValueError:
        return None


def scan(text: str) -> tuple[list[str], list[str], bool]:
    """Number tokens, decoded strings, and whether an object repeats a key.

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
                rest = text[j + 1 :].lstrip(" \t\n\r")
                if keys and rest.startswith(":"):
                    repeated |= decoded in keys[-1]
                    keys[-1].add(decoded)
            i = j + 1
        elif c == "-" or c.isdigit():
            m = NUMBER.match(text, i)
            if m and m.end() > i:
                numbers.append(m.group())
            i = m.end() if m and m.end() > i else i + 1
        else:
            if c == "{":
                keys.append(set())
            elif c == "}" and keys:
                keys.pop()
            i += 1
    return numbers, strings, repeated


def number_classes(tok: str) -> list[str]:
    try:
        d = Decimal(tok)
    except InvalidOperation:
        # Past libmpdec's exponent range, which Decimal() refuses outright;
        # Rust refuses an exponent past i64 and JS reads it as a double.
        return ["python-decimal-range", "js-double"]
    if d.is_zero():
        return []
    found = []
    if len(d.normalize(WIDE).as_tuple().digits) > 28:
        found.append("python-decimal-precision")
    if abs(d.adjusted()) > decimal.getcontext().Emax - 28:
        found.append("python-decimal-range")
    if not any(ch in tok for ch in ".eE") and len(tok.lstrip("-")) > 4300:
        found.append("python-int-digits")
    f = float(tok)
    if f in (float("inf"), float("-inf")) or Decimal(f) != d or (f.is_integer() and abs(f) > 2**53 - 1):
        found.append("js-double")
    return found


def classes(data: bytes) -> list[str]:
    """Known divergence classes this input could trigger."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    numbers, strings, repeated = scan(text)
    found = ["js-strips-bom"] if text.startswith("\ufeff") else []
    if repeated:
        found.append("js-duplicate-key-last-wins")
    # NFC is stable only for assigned code points: older tables leave a mark
    # that Unicode 17 assigns unreordered and uncomposed. Python's tables are
    # older than 17 (3.13 ships 15.1); Node's are on some Node releases.
    if any(unicodedata.category(ch) == "Cn" for s in [text, *strings] for ch in s if not 0xD800 <= ord(ch) <= 0xDFFF):
        found.append("python-unicode-tables")
        if NODE_UNICODE != RUST_UNICODE:
            found.append("js-unicode-tables")
    for tok in numbers:
        found += number_classes(tok)
    return sorted(set(found))


RUST_UNICODE = "17.0"  # olympus_crypto::canonical::CANONICAL_UNICODE_VERSION
NODE_UNICODE = subprocess.run(
    ["node", "-p", "process.versions.unicode"], capture_output=True, text=True, check=True
).stdout.strip()

# Which side each class makes disagree.
KNOWN = {
    "js-unicode-tables": "js",
    "js-strips-bom": "js",
    "js-double": "js",
    "js-duplicate-key-last-wins": "js",
    "python-unicode-tables": "python",
    "python-decimal-precision": "python",
    "python-decimal-range": "python",
    "python-int-digits": "python",
}


def explain(data: bytes, side: str) -> str | None:
    return next((cls for cls in classes(data) if KNOWN[cls] == side), None)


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
            # The JS answer was recorded under Unicode 17; an older Node
            # answers the Unicode rows like Python instead.
            if side == "js" and row[5] == "python-unicode-tables" and NODE_UNICODE != RUST_UNICODE:
                continue
            if res[side] != want[side]:
                bad += 1
                print(f"{row[0]}: {side} now answers {short(res[side])}, recorded {short(want[side])}")
    print(f"replayed {len(rows)} recorded divergences, {bad} changed")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iterations", type=int, default=20000, help="generated inputs")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--corpus", action="append", default=[], help="directory of extra inputs")
    ap.add_argument("--libfuzzer-corpus", action="append", default=[], help="fuzz_canonicalize_bytes corpus")
    ap.add_argument("--rust-bin", default=str(REPO / "fuzz" / "target" / "release" / "examples" / "canon_oracle"))
    ap.add_argument("--replay", help="check a known_divergences.tsv still holds")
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

    rng = random.Random(args.seed)
    inputs = tsv_inputs() + corpus_inputs(args.corpus, args.libfuzzer_corpus) + [generate(rng) for _ in range(args.iterations)]
    results = evaluate(cmds, inputs)

    by_class: dict[str, list[tuple[bytes, dict[str, str]]]] = {}
    for data, r in zip(inputs, results):
        sides = diverging(r)
        if not sides:
            continue
        # The lenient scanner misses tokens in badly broken input; shrinking
        # first keeps the cause and drops the noise around it.
        if not all(explain(data, side) for side in sides):
            data = shrink(cmds, data, signature(r))
            r = evaluate(cmds, [data])[0]
        for side in sides:
            cls = explain(data, side) or f"UNEXPLAINED-{side}"
            by_class.setdefault(cls, []).append((data, r))
        # Python and JS agreeing with each other against Rust, with either of
        # them unexplained, is the shape a Rust bug would take.
        if len(sides) == 2 and agree(r["python"], r["js"]) and not (
            explain(data, "python") and explain(data, "js")
        ):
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
