# Canonical-JSON differential fuzzing

`run.py` feeds the same bytes to three canonical-JSON encoders and compares
what each accepts and the bytes it produces:

| Side   | Oracle              | Encoder                                                                  |
| ------ | ------------------- | ------------------------------------------------------------------------ |
| Rust   | `canon_oracle`      | `olympus_crypto::canonical::canonicalize_bytes`, the authoritative one   |
| Python | `oracle_python.py`  | the retired `protocol/canonical_json.py` (commit `2f37d029`), test only  |
| JS     | `oracle_js.cjs`     | `verifiers/javascript`'s `canonicalJsonEncodeBytes` after `JSON.parse`   |

Rust is the reference, so a disagreement is charged to the side that differs
from it. It counts as a known class below only when Rust, fed the input
rewritten the way that side reads it (BOM dropped, numbers as doubles or
28-digit decimals, earlier duplicate keys dropped), gives that side's exact
answer, or that side refuses a number it cannot hold, or (Unicode classes only)
the side's output is NFC under its own tables and differs from Rust's answer
(on the input, or on the side's reading when a number in the same document was
also read differently) only where tables can: inside a run of marks that holds
a code point the older tables leave unassigned, with same-class marks in order. Anything else is
`UNEXPLAINED-<side>`, shrunk only while the smaller input stays unexplained;
Python and JS agreeing against Rust with either of them unexplained is also
`RUST-OUTVOTED`, the shape a Rust bug would take. Either exits 1.

```bash
cargo build --release --manifest-path fuzz/Cargo.toml --example canon_oracle
(cd verifiers/javascript && npm ci)
python3 -I fuzz/differential/run.py --iterations 200000 --seed 1
python3 -I fuzz/differential/run.py --libfuzzer-corpus fuzz/corpus/fuzz_canonicalize_bytes
python3 -I fuzz/differential/run.py --replay fuzz/differential/known_divergences.tsv
python3 -I fuzz/differential/run.py --self-test fuzz/differential/known_divergences.tsv
```

`--self-test` checks the classifier itself: every pinned row must stay
explained, and must stop being explained when its answer is swapped for an
unrelated error or unrelated bytes, or (Unicode) for letters reordered around
a mark, same-class marks swapped, an accent left decomposed, or a letter
changed in a string that sits beside a number Python rounds.

Inputs: the conformance TSVs, corpus directories, and a seeded generator for
malformed UTF-8, number edges and escapes (surrogates, bad `\u`, raw controls,
NFC pairs, keys that sort differently in UTF-16 and code-point order).

## Known divergences

`known_divergences.tsv` pins a minimal input for each class with all three
answers, and `--replay` fails if any of them changes. In every class Rust's
answer is the one the canonical-JSON rules call for.

| Class                         | What differs                                                                                                                         | Wrong side, and why it stands                                                       |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------- |
| `js-double`                   | `JSON.parse` turns numbers into doubles: `0.1000000000000000000001` becomes `0.1`, `1e-400` becomes `0`, `1e21` and `9007199254740993` are refused as unsafe integers, `1E400` as infinite | JS. Documented (audit M-1): the JS encoder is not authoritative for numbers.       |
| `js-duplicate-key-last-wins`  | `JSON.parse` keeps the last of two equal keys (`{"a":1,"\u0061":2}` → `{"a":2}`); Rust and Python refuse                              | JS front end. The encoder works on parsed values and never sees the first key.    |
| `js-strips-bom`               | `TextDecoder` drops a leading U+FEFF unless `ignoreBOM` is set, so JS accepts what Rust and Python refuse                             | JS front end (the decoding `test_canonical_json.js` uses).                         |
| `python-decimal-precision`    | `Decimal.normalize()` rounds to the 28-digit context: `99999999999999999999999999999` becomes `1e+29`, colliding with the number 1e29 | Python. Rust keeps every digit, as the exact-decimal rule requires.               |
| `python-decimal-range`        | Python refuses exponents past `Emax` (`1e1000000`: `Overflow`) or libmpdec's limit, and prints tiny negatives as `-0`                 | Python. Rust accepts any exponent that fits `i64`.                                  |
| `python-int-digits`           | Python 3.11+ refuses integer literals over 4300 digits                                                                               | Python. Rust has no digit limit.                                                    |
| `python-unicode-tables`       | Python 3.13's `unicodedata` is Unicode 15.1; Rust pins 17, so a mark assigned since (`"\u0897\u0f7b"`) is reordered only in Rust     | Python, by version. Node 22.24 ships Unicode 17 and matches Rust; on an older Node the same input is `js-unicode-tables`. |

None of these is a Rust bug. The Python classes matter only for a future
Python canonicalizer: `clients/python` has none today.
