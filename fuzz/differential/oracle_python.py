# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Python side of the canonical-JSON differential harness: a test oracle only.

The encoder is the pure-Python path of the retired ``protocol/canonical_json.py``
(last carried by commit 2f37d029, removed with the Python API layer), which
``canonical.rs`` claims byte parity with; docstrings and the acceleration
import are dropped. The byte front end is the retired ``canonicalizer.py``'s:
strict UTF-8, ``parse_float=Decimal``, repeated keys refused. Nothing imports
this module. Protocol: a hex input per stdin line, answered ``ok <hex>`` or
``err <exception class>``.
"""

import json
import sys
import unicodedata
from decimal import Decimal
from typing import Any

MAX_JSON_DEPTH = 64


# ---- retired protocol/canonical_json.py (pure-Python path) -------------------


def canonical_json_encode(obj: Any) -> str:
    return _encode_value(_normalize_for_canonical_json(obj))


def _normalize_for_canonical_json(obj: Any, _depth: int = 0) -> Any:
    if _depth > MAX_JSON_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds limit of {MAX_JSON_DEPTH}")
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, int):
        return obj
    if isinstance(obj, Decimal):
        if not obj.is_finite():
            raise ValueError("Infinity is not allowed in canonical JSON")
        return obj
    if isinstance(obj, float):
        raise ValueError("Float values are not allowed in canonical JSON; use Decimal")
    if isinstance(obj, list | tuple):
        return [_normalize_for_canonical_json(item, _depth + 1) for item in obj]
    if isinstance(obj, dict):
        normalized_obj: dict[str, Any] = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise TypeError("Object keys must be strings for canonical JSON")
            normalized_key = unicodedata.normalize("NFC", key)
            if normalized_key in normalized_obj:
                raise ValueError(f"Duplicate key after NFC normalization: {normalized_key!r}")
            normalized_obj[normalized_key] = _normalize_for_canonical_json(value, _depth + 1)
        return normalized_obj
    raise TypeError(f"Type {type(obj).__name__} is not JSON-serializable for canonical JSON")


def _encode_value(value: Any, _depth: int = 0) -> str:
    if _depth > MAX_JSON_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds limit of {MAX_JSON_DEPTH}")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        for ch in value:
            if 0xD800 <= ord(ch) <= 0xDFFF:
                raise ValueError("String contains a lone surrogate character")
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int | Decimal) and not isinstance(value, bool):
        return _encode_number(value)
    if isinstance(value, list | tuple):
        return "[" + ",".join(_encode_value(item, _depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value.keys(), key=lambda k: k.encode("utf-16-be")):
            items.append(
                f"{_encode_value(key, _depth + 1)}:{_encode_value(value[key], _depth + 1)}"
            )
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Type {type(value)} is not JSON-serializable")


def _encode_number(value: int | Decimal) -> str:
    dec_value = value if isinstance(value, Decimal) else Decimal(value)
    if dec_value.is_zero():
        return "0"
    dec_value = dec_value.normalize()
    sign = "-" if dec_value.is_signed() else ""
    dec_value = abs(dec_value)
    dec_tuple = dec_value.as_tuple()
    digits = "".join(str(d) for d in dec_tuple.digits)
    exponent = int(dec_tuple.exponent)
    adjusted_exponent = dec_value.adjusted()
    if -6 <= adjusted_exponent <= 20:
        formatted = _format_fixed(digits, exponent)
    else:
        formatted = _format_scientific(digits, adjusted_exponent)
    return sign + formatted


def _format_fixed(digits: str, exponent: int) -> str:
    if exponent >= 0:
        return digits + ("0" * exponent)
    idx = len(digits) + exponent
    if idx > 0:
        return digits[:idx] + "." + digits[idx:]
    return "0." + ("0" * -idx) + digits


def _format_scientific(digits: str, adjusted_exponent: int) -> str:
    mantissa = digits if len(digits) == 1 else digits[0] + "." + digits[1:]
    return mantissa + f"e{adjusted_exponent:+d}"


# ---- byte front end (retired protocol/canonicalizer.py) ----------------------


def _refuse_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def canonicalize_bytes(data: bytes) -> bytes:
    text = data.decode("utf-8")
    obj = json.loads(text, parse_float=Decimal, object_pairs_hook=_refuse_repeated_keys)
    return canonical_json_encode(obj).encode("utf-8")


def main() -> None:
    sys.setrecursionlimit(10_000)
    out = sys.stdout
    for line in sys.stdin:
        try:
            data = bytes.fromhex(line.strip())
        except ValueError:
            out.write("bad-hex\n")
            continue
        try:
            out.write("ok " + canonicalize_bytes(data).hex() + "\n")
        except Exception as exc:  # every refusal is an answer, not a crash
            out.write("err " + type(exc).__name__ + "\n")
        out.flush()


if __name__ == "__main__":
    main()
