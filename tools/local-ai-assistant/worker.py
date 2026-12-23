# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Opt-in, single-request offline text ranking. No ledger or file access API."""

import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import time

MODEL_REVISION = "962c8cb905fce1ec0dc137846db4772f59a3c810"
MODEL_REPO = "sentence-transformers/all-MiniLM-L6-v2"
ASSETS = (
    ("openvino/openvino_model_qint8_quantized.bin", 22_933_664,
     "c92ea4af3c6bc7b4a0f3b3d61b147c850f4dbdd7c9e7beee0c0c70dc12da289b"),
    ("openvino/openvino_model_qint8_quantized.xml", 368_006,
     "a19425e3f56f7736f752923f0a0b5a8d61c7878017f02e1fc9086615391105dd"),
    ("tokenizer.json", 466_247, "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037"),
)
MAX_REQUEST = 32_768
MAX_LINES = 24
MAX_QUERY = 256
MAX_LINE = 512
TOKENS = 64
DEVICE = re.compile(r"(?:NPU|CPU|GPU\.[0-9]{1,2})\Z")


class Refusal(ValueError):
    """Only fixed, public error labels are returned to the renderer."""


def verify_asset(path, size, expected):
    with path.open("rb") as f:
        data = f.read(size + 1)
    if len(data) != size:
        raise Refusal("model_asset_mismatch")
    value = hashlib.sha256(data).hexdigest()
    if value != expected:
        raise Refusal("model_asset_mismatch")


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Refusal("invalid_request")
        result[key] = value
    return result


def validate_request(data):
    if not isinstance(data, dict) or set(data) != {"device", "query", "lines"}:
        raise Refusal("invalid_request")
    device, query, lines = data["device"], data["query"], data["lines"]
    if not isinstance(device, str) or not DEVICE.fullmatch(device):
        raise Refusal("invalid_device")
    if not isinstance(query, str) or not query.strip() or len(query.encode()) > MAX_QUERY:
        raise Refusal("invalid_query")
    if not isinstance(lines, list) or not 1 <= len(lines) <= MAX_LINES:
        raise Refusal("invalid_lines")
    if any(not isinstance(line, str) or not line.strip() or len(line.encode()) > MAX_LINE
           for line in lines):
        raise Refusal("invalid_lines")
    return device, query, lines


def block_python_network(event, _args):
    if event.startswith("socket.") and event not in {"socket.__new__", "socket.gethostname"}:
        raise RuntimeError("network_disabled")


def prepare_private_runtime(home):
    # OpenVINO telemetry's Windows consent file is relative to LOCALAPPDATA.
    # Set a private consent location for this child only; never touch the
    # operator's global preference. Also deny Python socket/DNS operations.
    local = home / "private-runtime"
    consent = local / "Intel Corporation" / "openvino_telemetry"
    consent.parent.mkdir(parents=True, exist_ok=True)
    consent.write_text("0", encoding="ascii")
    os.environ["LOCALAPPDATA"] = str(local)
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    sys.addaudithook(block_python_network)


def rank(device, query, lines, home):
    prepare_private_runtime(home)
    import numpy as np
    import openvino as ov
    from tokenizers import Tokenizer

    model_dir = home / "model"
    for name, size, expected in ASSETS:
        verify_asset(model_dir / Path(name).name, size, expected)
    core = ov.Core()
    if device not in core.available_devices:
        raise Refusal("device_unavailable")
    tokenizer = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
    # Check token counts before padding. No silent truncation: a long line
    # could hide precisely the content an operator wants to find.
    tokenizer.no_truncation()
    tokenizer.no_padding()
    raw = tokenizer.encode_batch([*lines, query])
    if any(len(item.ids) > TOKENS for item in raw):
        raise Refusal("text_exceeds_token_limit")
    tokenizer.enable_padding(length=TOKENS, pad_id=0, pad_token="[PAD]")
    encodings = tokenizer.encode_batch([*lines, query])
    model = core.read_model(model_dir / "openvino_model_qint8_quantized.xml")
    model.reshape({port.any_name: [1, TOKENS] for port in model.inputs})
    options = {"PERFORMANCE_HINT": "LATENCY"}
    if device == "CPU":
        options["INFERENCE_NUM_THREADS"] = 2
    start = time.perf_counter()
    compiled = core.compile_model(model, device, options)
    compile_ms = (time.perf_counter() - start) * 1000
    actual = compiled.get_property("EXECUTION_DEVICES")
    actual_devices = [actual] if isinstance(actual, str) else list(actual)
    # Never label a CPU fallback as NPU execution.
    if actual_devices != [device]:
        raise Refusal("unexpected_execution_device")
    infer = compiled.create_infer_request()
    vectors, timings = [], []
    for item in encodings:
        ids = {"input_ids": item.ids, "attention_mask": item.attention_mask,
               "token_type_ids": item.type_ids}
        data = {port.any_name: np.array([ids[port.any_name]], dtype=np.int64)
                for port in model.inputs}
        start = time.perf_counter()
        result = infer.infer(data)
        timings.append((time.perf_counter() - start) * 1000)
        raw = np.asarray(next(iter(result.values())), dtype=np.float32)
        mask = np.array(item.attention_mask, dtype=np.float32)[None, :, None]
        value = ((raw * mask).sum(axis=1) / mask.sum(axis=1)).flatten() if raw.ndim == 3 else raw.flatten()
        norm = float(np.linalg.norm(value))
        if value.shape != (384,) or not np.isfinite(value).all() or not math.isfinite(norm) or norm <= 0:
            raise Refusal("invalid_embedding")
        vectors.append(value / norm)
    scores = [float(np.clip(np.dot(vector, vectors[-1]), -1.0, 1.0)) for vector in vectors[:-1]]
    indices = sorted(range(len(scores)), key=lambda i: (-scores[i], i))
    return {
        "device": device, "actual_devices": actual_devices,
        "device_name": str(core.get_property(device, "FULL_DEVICE_NAME")),
        "compile_ms": round(compile_ms, 2),
        "median_ms": round(float(np.median(timings)), 2),
        "matches": [{"index": i, "similarity": scores[i]} for i in indices],
    }


def main():
    try:
        content = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(content) > MAX_REQUEST:
            raise Refusal("request_too_large")
        device, query, lines = validate_request(json.loads(content, object_pairs_hook=strict_object))
        result = rank(device, query, lines, Path(__file__).resolve().parent)
        print(json.dumps({"ok": True, "result": result}, allow_nan=False))
        return 0
    except Refusal as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 0
    except (ValueError, UnicodeError):
        print('{"ok":false,"error":"invalid_request"}')
        return 0
    except Exception:
        # Do not echo exceptions that might contain document text or paths.
        print('{"ok":false,"error":"local_inference_failed"}')
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

