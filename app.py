from __future__ import annotations

import hashlib
import io
import json
import math
import os
import struct
from datetime import datetime, timezone
from typing import Any

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from PIL import Image, UnidentifiedImageError


APP_TITLE = "StegoMesh Python"
MAX_FILE_BYTES = 10 * 1024 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAGIC = b"SMX1"
VERSION = 1
SALT_BYTES = 16
NONCE_BYTES = 12
HEADER_FORMAT = "!4sBB16s12sI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

app = FastAPI(
    title=APP_TITLE,
    description="Local-first PNG steganography and image intelligence workspace.",
    version="1.0.0",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_upload_bytes(upload: UploadFile) -> bytes:
    data = upload.file.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File is too large. The limit is {MAX_FILE_BYTES // (1024 * 1024)} MB.",
        )
    if not data.startswith(PNG_SIGNATURE):
        raise HTTPException(
            status_code=415,
            detail="Only PNG files are supported by this Python build.",
        )
    return data


def open_png(data: bytes) -> Image.Image:
    try:
        image = Image.open(io.BytesIO(data))
        image.load()
    except (UnidentifiedImageError, OSError) as exc:
        raise HTTPException(
            status_code=400,
            detail="The file is not a valid readable PNG image.",
        ) from exc
    if image.format != "PNG":
        raise HTTPException(status_code=415, detail="Only PNG files are supported.")
    return image


def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("A password is required for encrypted payloads.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390_000,
    )
    return kdf.derive(password.encode("utf-8"))


def make_payload(message: str, password: str | None) -> bytes:
    plaintext = message.encode("utf-8")
    if not plaintext:
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    flags = 1 if password else 0
    if password:
        associated_data = MAGIC + bytes([VERSION, flags])
        body = AESGCM(derive_key(password, salt)).encrypt(
            nonce, plaintext, associated_data
        )
    else:
        body = plaintext

    header = struct.pack(
        HEADER_FORMAT, MAGIC, VERSION, flags, salt, nonce, len(body)
    )
    return header + body


def payload_capacity_bytes(image: Image.Image) -> int:
    width, height = image.size
    return (width * height * 3) // 8


def encode_lsb(image: Image.Image, payload: bytes) -> bytes:
    rgb = image.convert("RGB")
    capacity = payload_capacity_bytes(rgb)
    if len(payload) > capacity:
        raise HTTPException(
            status_code=413,
            detail=(
                f"Payload is too large for this image. "
                f"Capacity: {capacity} bytes; required: {len(payload)} bytes."
            ),
        )

    array = np.array(rgb, dtype=np.uint8)
    flat = array.reshape(-1)
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))
    flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits

    output = io.BytesIO()
    Image.fromarray(array, mode="RGB").save(output, format="PNG", optimize=False)
    return output.getvalue()


def read_lsb_bytes(image: Image.Image, count: int) -> bytes:
    rgb = image.convert("RGB")
    capacity = payload_capacity_bytes(rgb)
    if count > capacity:
        raise ValueError("The declared payload length exceeds image capacity.")
    array = np.array(rgb, dtype=np.uint8).reshape(-1)
    bits = array[: count * 8] & 1
    return np.packbits(bits).tobytes()


def decode_lsb(image: Image.Image, password: str | None) -> dict[str, Any]:
    capacity = payload_capacity_bytes(image)
    if capacity < HEADER_SIZE:
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "reason": "Image is smaller than the supported payload header.",
        }

    try:
        header = read_lsb_bytes(image, HEADER_SIZE)
        magic, version, flags, salt, nonce, length = struct.unpack(
            HEADER_FORMAT, header
        )
    except (ValueError, struct.error) as exc:
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "reason": str(exc),
        }

    if magic != MAGIC:
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "reason": "No valid StegoMesh payload header detected.",
        }
    if version != VERSION:
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "reason": f"Unsupported payload version: {version}.",
        }
    if flags & ~1:
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "reason": "Payload flags are invalid.",
        }
    if length < 1 or HEADER_SIZE + length > capacity:
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "reason": "Payload length is invalid for this image.",
        }

    body = read_lsb_bytes(image, HEADER_SIZE + length)[HEADER_SIZE:]
    try:
        if flags & 1:
            if not password:
                return {
                    "success": False,
                    "technique": "StegoMesh RGB LSB v1",
                    "encrypted": True,
                    "reason": "This payload is encrypted. Enter the password to decrypt it.",
                }
            plaintext = AESGCM(derive_key(password, salt)).decrypt(
                nonce, body, MAGIC + bytes([VERSION, flags])
            )
        else:
            plaintext = body
        message = plaintext.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return {
            "success": False,
            "technique": "StegoMesh RGB LSB v1",
            "encrypted": bool(flags & 1),
            "reason": "Authentication or UTF-8 validation failed. The password may be wrong or the payload may be corrupted.",
        }

    return {
        "success": True,
        "technique": "StegoMesh RGB LSB v1",
        "encrypted": bool(flags & 1),
        "payload_length": length,
        "message": message,
        "reason": "Payload authenticated and extracted successfully.",
    }


def correlation(left: np.ndarray, right: np.ndarray) -> float | None:
    if left.size < 2 or right.size < 2:
        return None
    left_centered = left.astype(np.float64) - float(left.mean())
    right_centered = right.astype(np.float64) - float(right.mean())
    denominator = math.sqrt(
        float(np.sum(left_centered**2) * np.sum(right_centered**2))
    )
    if denominator == 0:
        return None
    return round(float(np.sum(left_centered * right_centered) / denominator), 6)


def entropy(values: np.ndarray) -> float:
    counts = np.bincount(values.reshape(-1), minlength=256).astype(np.float64)
    probabilities = counts[counts > 0] / values.size
    return round(float(-(probabilities * np.log2(probabilities)).sum()), 6)


def analyze_image(data: bytes, filename: str) -> dict[str, Any]:
    image = open_png(data)
    rgb = np.array(image.convert("RGB"), dtype=np.uint8)
    height, width, channels = rgb.shape
    channel_names = ["red", "green", "blue"]

    lsb = rgb & 1
    lsb_ratios = {
        name: round(float(lsb[:, :, index].mean()), 6)
        for index, name in enumerate(channel_names)
    }
    mean = {
        name: round(float(rgb[:, :, index].mean()), 4)
        for index, name in enumerate(channel_names)
    }
    standard_deviation = {
        name: round(float(rgb[:, :, index].std()), 4)
        for index, name in enumerate(channel_names)
    }

    gray = np.array(image.convert("L"), dtype=np.uint8)
    horizontal = correlation(gray[:, :-1], gray[:, 1:]) if width > 1 else None
    vertical = correlation(gray[:-1, :], gray[1:, :]) if height > 1 else None
    diagonal = (
        correlation(gray[:-1, :-1], gray[1:, 1:])
        if width > 1 and height > 1
        else None
    )

    metadata: dict[str, str] = {}
    for key, value in image.info.items():
        if isinstance(value, bytes):
            value = value[:200].decode("utf-8", errors="replace")
        metadata[str(key)] = str(value)[:500]

    lsb_deviation = sum(abs(ratio - 0.5) for ratio in lsb_ratios.values()) / 3
    heuristic_score = round(max(0.0, min(100.0, (1 - lsb_deviation * 2) * 100)), 2)
    if heuristic_score < 35:
        heuristic_level = "LOW"
    elif heuristic_score < 70:
        heuristic_level = "MEDIUM"
    else:
        heuristic_level = "HIGH"

    return {
        "analyzed_at": utc_now(),
        "filename": filename or "uploaded.png",
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_size_bytes": len(data),
        "format": image.format,
        "mode": image.mode,
        "dimensions": {"width": width, "height": height},
        "channels": channels,
        "entropy": entropy(gray),
        "rgb_mean": mean,
        "rgb_standard_deviation": standard_deviation,
        "lsb_one_ratio": lsb_ratios,
        "pixel_correlation": {
            "horizontal": horizontal,
            "vertical": vertical,
            "diagonal": diagonal,
        },
        "metadata": metadata,
        "heuristic_suspicion": {
            "score": heuristic_score,
            "level": heuristic_level,
            "label": "Heuristic index, not probability of steganography.",
            "inputs": ["RGB LSB one-ratios"],
        },
        "limitations": [
            "The score is an uncalibrated heuristic and is not a probability.",
            "A failed supported extraction does not prove that an image has no hidden data.",
            "This build supports PNG and StegoMesh RGB LSB v1 only.",
            "ML analysis is not available until a real model is trained and evaluated.",
        ],
    }


@app.get("/api/healthz")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "stegomesh-python"}


@app.post("/api/analyze")
async def analyze(file: UploadFile = File(...)) -> dict[str, Any]:
    data = safe_upload_bytes(file)
    return analyze_image(data, file.filename or "uploaded.png")


@app.post("/api/decode")
async def decode(
    file: UploadFile = File(...),
    password: str = Form(""),
) -> dict[str, Any]:
    data = safe_upload_bytes(file)
    result = decode_lsb(open_png(data), password or None)
    result["filename"] = file.filename or "uploaded.png"
    result["sha256"] = hashlib.sha256(data).hexdigest()
    result["limitation"] = (
        "StegoMesh attempts detection and extraction using supported techniques. "
        "No valid payload here does not prove the image has no hidden data."
    )
    return result


@app.post("/api/encode")
async def encode(
    file: UploadFile = File(...),
    message: str = Form(""),
    password: str = Form(""),
) -> StreamingResponse:
    data = safe_upload_bytes(file)
    image = open_png(data)
    payload = make_payload(message, password or None)
    output = encode_lsb(image, payload)
    output_name = f"stegomesh_{file.filename or 'output.png'}"
    if not output_name.lower().endswith(".png"):
        output_name += ".png"
    headers = {
        "Content-Disposition": f'attachment; filename="{output_name}"',
        "X-StegoMesh-Payload-Bytes": str(len(payload)),
        "X-StegoMesh-Encrypted": "true" if password else "false",
    }
    return StreamingResponse(
        io.BytesIO(output),
        media_type="image/png",
        headers=headers,
    )


HTML = r"""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>StegoMesh Python</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #080c12;
      --panel: #101722;
      --panel-2: #131d2a;
      --line: #223143;
      --text: #e8eef5;
      --muted: #8190a3;
      --teal: #19d3b1;
      --blue: #65b9ff;
      --amber: #f2b35d;
      --red: #ff6c76;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; color: var(--text);
      font: 14px/1.55 Inter, ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      background-image: linear-gradient(rgba(70,100,130,.045) 1px, transparent 1px),
        linear-gradient(90deg, rgba(70,100,130,.045) 1px, transparent 1px);
      background-size: 28px 28px;
    }
    .shell { display: grid; grid-template-columns: 252px 1fr; min-height: 100vh; }
    aside { border-right: 1px solid var(--line); padding: 25px 18px; background: rgba(9,14,21,.9); }
    .brand { display:flex; align-items:center; gap:12px; margin-bottom:38px; }
    .mark { width:35px; height:35px; border:1px solid rgba(25,211,177,.55); border-radius:10px; display:grid; place-items:center; color:var(--teal); font-weight:800; }
    .brand strong { display:block; font-size:16px; letter-spacing:-.02em; }
    .brand small, .eyebrow, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .brand small { color:var(--muted); font-size:9px; letter-spacing:.18em; text-transform:uppercase; }
    nav h4 { color:#5f6d80; font:10px ui-monospace, monospace; letter-spacing:.2em; margin:22px 7px 8px; }
    nav a { display:block; padding:10px 11px; color:var(--muted); text-decoration:none; border-radius:8px; margin:3px 0; }
    nav a:hover, nav a.active { color:var(--text); background:rgba(25,211,177,.1); }
    main { min-width:0; }
    header { height:76px; border-bottom:1px solid var(--line); display:flex; align-items:center; justify-content:space-between; padding:0 38px; }
    header .crumb { color:var(--muted); font:11px ui-monospace, monospace; letter-spacing:.14em; text-transform:uppercase; }
    .online { color:var(--teal); font:11px ui-monospace, monospace; }
    .content { max-width:1240px; margin:0 auto; padding:43px 38px 70px; }
    h1 { font-size:46px; line-height:1.08; letter-spacing:-.05em; margin:8px 0 12px; }
    h2 { font-size:23px; letter-spacing:-.025em; margin:0 0 8px; }
    h3 { font-size:15px; margin:0 0 4px; }
    p { color:var(--muted); }
    .eyebrow { color:var(--teal); font-size:11px; letter-spacing:.16em; text-transform:uppercase; }
    .hero { display:flex; align-items:end; justify-content:space-between; gap:30px; margin-bottom:34px; }
    .hero p { max-width:650px; font-size:15px; }
    .actions { display:flex; gap:10px; flex-wrap:wrap; }
    button, .button { border:1px solid var(--line); border-radius:7px; padding:11px 15px; background:#151e2a; color:var(--text); cursor:pointer; font-weight:650; text-decoration:none; }
    button.primary, .button.primary { background:var(--teal); color:#07120f; border-color:var(--teal); }
    button:hover, .button:hover { filter:brightness(1.12); }
    .grid { display:grid; gap:14px; }
    .metrics { grid-template-columns:repeat(4,1fr); }
    .two { grid-template-columns:1.35fr 1fr; }
    .card { border:1px solid var(--line); background:rgba(16,23,34,.9); border-radius:9px; padding:20px; }
    .card-head { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--line); margin:-20px -20px 20px; padding:15px 20px; }
    .card-head span { color:var(--muted); font:10px ui-monospace, monospace; letter-spacing:.16em; text-transform:uppercase; }
    .metric-label { color:var(--muted); font:10px ui-monospace, monospace; letter-spacing:.12em; text-transform:uppercase; }
    .metric-value { font-size:27px; margin:10px 0 3px; }
    .metric-note { color:var(--muted); font-size:12px; }
    .empty { min-height:190px; display:grid; place-items:center; text-align:center; padding:22px; }
    .empty .icon { color:var(--teal); font-size:28px; margin-bottom:7px; }
    .terminal { background:#080c11; border:1px solid #1c2a3a; border-radius:6px; padding:15px; font:12px/2 ui-monospace, monospace; color:#8da0b7; }
    .terminal b { color:var(--teal); font-weight:500; }
    .terminal .warn { color:var(--amber); }
    .scope { margin-top:14px; border-left:3px solid var(--amber); background:rgba(242,179,93,.07); padding:13px 15px; color:#c9b18d; font-size:12px; }
    .form-grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
    label { color:var(--muted); font:11px ui-monospace, monospace; letter-spacing:.08em; text-transform:uppercase; display:block; margin-bottom:7px; }
    input, textarea { width:100%; border:1px solid var(--line); border-radius:6px; background:#0b121b; color:var(--text); padding:12px; outline:none; }
    textarea { resize:vertical; min-height:120px; }
    input:focus, textarea:focus { border-color:var(--teal); }
    .drop { border:1px dashed #355267; border-radius:8px; padding:30px 20px; text-align:center; background:rgba(23,45,61,.15); }
    .drop input { display:none; }
    .drop label { color:var(--text); cursor:pointer; text-transform:none; font:inherit; letter-spacing:0; }
    .drop strong { display:block; margin-bottom:5px; }
    .result { margin-top:16px; white-space:pre-wrap; word-break:break-word; }
    .result pre { overflow:auto; max-height:500px; background:#080c11; border:1px solid var(--line); padding:15px; border-radius:6px; color:#b9c9d9; }
    .badge { display:inline-block; border-radius:999px; padding:4px 9px; font:10px ui-monospace, monospace; letter-spacing:.08em; background:rgba(25,211,177,.1); color:var(--teal); }
    .badge.warn { color:var(--amber); background:rgba(242,179,93,.1); }
    .notice { border:1px solid #304157; background:rgba(101,185,255,.07); padding:14px; color:#adc5dc; border-radius:7px; }
    .hidden { display:none; }
    footer { color:#5e6d80; font:11px ui-monospace, monospace; margin-top:28px; }
    @media (max-width: 980px) { .shell { grid-template-columns:1fr; } aside { display:none; } header { padding:0 20px; } .content { padding:30px 20px 50px; } .metrics { grid-template-columns:repeat(2,1fr); } .two { grid-template-columns:1fr; } }
    @media (max-width: 600px) { h1 { font-size:35px; } .hero { display:block; } .metrics, .form-grid { grid-template-columns:1fr; } .actions { margin-top:18px; } }
  </style>
</head>
<body>
  <div class="shell">
    <aside>
      <div class="brand"><div class="mark">SM</div><div><strong>StegoMesh</strong><small>Python console</small></div></div>
      <nav>
        <h4>COMMAND</h4><a class="active" href="#dashboard">Command center</a>
        <h4>STEGANOGRAPHY</h4><a href="#encode">Encode payload</a><a href="#decode">Decode payload</a><a href="#analyze">Image intelligence</a>
        <h4>RESEARCH</h4><a href="#limits">ML steganalysis</a><a href="#limits">Dataset lab</a><a href="#limits">Model lab</a>
        <h4>CASEWORK</h4><a href="#limits">Evidence and cases</a><a href="#limits">Report center</a>
      </nav>
    </aside>
    <main>
      <header><div class="crumb">/ workspace / local python runtime</div><div class="online">● LOCAL-FIRST</div></header>
      <div class="content">
        <section id="dashboard" class="hero">
          <div><div class="eyebrow">Local investigation console</div><h1>Read the image.<br><em style="color:var(--teal);font-family:Georgia,serif;font-weight:400">Question the signal.</em></h1><p>A self-contained Python workspace for supported PNG steganography, measured image intelligence, and defensible forensic context.</p></div>
          <div class="actions"><a class="button primary" href="#analyze">Analyze specimen</a><a class="button" href="#encode">New operation</a></div>
        </section>
        <section class="grid metrics">
          <div class="card"><div class="metric-label">Specimens inspected</div><div class="metric-value" id="inspected">—</div><div class="metric-note">This browser session</div></div>
          <div class="card"><div class="metric-label">Payloads extracted</div><div class="metric-value" id="extracted">—</div><div class="metric-note">Only authenticated packets</div></div>
          <div class="card"><div class="metric-label">Supported format</div><div class="metric-value">PNG</div><div class="metric-note">RGB LSB v1</div></div>
          <div class="card"><div class="metric-label">ML engine</div><div class="metric-value">N/A</div><div class="metric-note">No trained model loaded</div></div>
        </section>
        <div class="scope"><strong>Scope note.</strong> StegoMesh attempts detection and extraction using supported techniques. A failed extraction does not prove an image has no hidden data.</div>
        <section id="encode" class="card" style="margin-top:22px">
          <div class="card-head"><span>Secure message encoder</span><span class="badge">AES-256-GCM optional</span></div>
          <div class="form-grid">
            <div>
              <div class="drop"><label for="encode-file"><strong>Choose a PNG evidence image</strong><span>Local processing only. Nothing is uploaded to a third party.</span></label><input id="encode-file" type="file" accept=".png,image/png"></div>
              <p id="encode-file-name" class="mono">No image selected.</p>
            </div>
            <div><label for="message">UTF-8 message</label><textarea id="message" placeholder="Write a short payload for this specimen..."></textarea><label for="password" style="margin-top:14px">Password (optional AES-256-GCM)</label><input id="password" type="password" placeholder="Never stored or logged"></div>
          </div>
          <div class="actions" style="margin-top:16px"><button class="primary" id="encode-btn">Encrypt and embed PNG</button><span id="encode-status" class="metric-note"></span></div>
        </section>
        <section id="decode" class="card" style="margin-top:14px">
          <div class="card-head"><span>Payload extraction engine</span><span class="badge">Supported techniques only</span></div>
          <div class="form-grid"><div class="drop"><label for="decode-file"><strong>Choose a PNG to inspect</strong><span>StegoMesh RGB LSB v1 packet validation</span></label><input id="decode-file" type="file" accept=".png,image/png"></div><div><label for="decode-password">Password if encrypted</label><input id="decode-password" type="password" placeholder="Optional"><p id="decode-status" class="metric-note">No valid payload is assumed without a valid header and authentication.</p></div></div>
          <div class="actions" style="margin-top:16px"><button class="primary" id="decode-btn">Attempt extraction</button></div><div id="decode-result" class="result"></div>
        </section>
        <section id="analyze" class="card" style="margin-top:14px">
          <div class="card-head"><span>Image intelligence</span><span class="badge">Measured locally</span></div>
          <div class="drop"><label for="analyze-file"><strong>Choose a PNG for measured analysis</strong><span>Dimensions, metadata, entropy, RGB statistics, LSB ratios, correlation, and SHA-256</span></label><input id="analyze-file" type="file" accept=".png,image/png"></div>
          <div class="actions" style="margin-top:16px"><button class="primary" id="analyze-btn">Run local analysis</button><span id="analyze-status" class="metric-note"></span></div><div id="analyze-result" class="result"></div>
        </section>
        <section id="limits" class="card" style="margin-top:14px">
          <div class="card-head"><span>Research and casework scope</span><span class="badge warn">Coming soon</span></div>
          <div class="notice">ML detection, dataset generation, model evaluation, explainable feature importance, persistent evidence cases, forensic reports, JPEG/DCT analysis, and robustness testing are not available in this standalone build. They should only be added with real implementations and real measurements.</div>
        </section>
        <footer>StegoMesh Python 1.0 · local-first · no arbitrary shell commands · no secret messages stored</footer>
      </div>
    </main>
  </div>
  <script>
    const $ = (id) => document.getElementById(id);
    const showJson = (id, value) => { $(id).innerHTML = '<pre>' + JSON.stringify(value, null, 2).replace(/</g, '&lt;') + '</pre>'; };
    let inspected = 0, extracted = 0;
    function selectedName(fileId, outputId) { const file = $(fileId).files[0]; $(outputId).textContent = file ? file.name : 'No image selected.'; return file; }
    $('encode-file').addEventListener('change', () => selectedName('encode-file', 'encode-file-name'));
    $('encode-btn').addEventListener('click', async () => {
      const file = selectedName('encode-file', 'encode-file-name'), message = $('message').value, password = $('password').value;
      if (!file || !message) { $('encode-status').textContent = 'Choose an image and enter a message.'; return; }
      const form = new FormData(); form.append('file', file); form.append('message', message); form.append('password', password);
      $('encode-status').textContent = 'Embedding locally...';
      const response = await fetch('/api/encode', { method:'POST', body:form });
      if (!response.ok) { $('encode-status').textContent = (await response.json()).detail || 'Encoding failed.'; return; }
      const blob = await response.blob(), url = URL.createObjectURL(blob), link = document.createElement('a');
      link.href = url; link.download = 'stegomesh_output.png'; link.click(); URL.revokeObjectURL(url);
      $('encode-status').textContent = `Downloaded authenticated PNG (${response.headers.get('X-StegoMesh-Payload-Bytes')} payload bytes).`;
    });
    $('decode-btn').addEventListener('click', async () => {
      const file = $('decode-file').files[0]; if (!file) { $('decode-status').textContent = 'Choose a PNG first.'; return; }
      const form = new FormData(); form.append('file', file); form.append('password', $('decode-password').value);
      $('decode-status').textContent = 'Validating supported packet...';
      const response = await fetch('/api/decode', { method:'POST', body:form }), data = await response.json(); showJson('decode-result', data);
      if (data.success) { extracted++; $('extracted').textContent = extracted; }
      $('decode-status').textContent = data.success ? 'Authenticated payload recovered.' : 'No valid supported payload recovered.';
    });
    $('analyze-btn').addEventListener('click', async () => {
      const file = $('analyze-file').files[0]; if (!file) { $('analyze-status').textContent = 'Choose a PNG first.'; return; }
      const form = new FormData(); form.append('file', file); $('analyze-status').textContent = 'Calculating measured values...';
      const response = await fetch('/api/analyze', { method:'POST', body:form }), data = await response.json(); showJson('analyze-result', data);
      if (response.ok) { inspected++; $('inspected').textContent = inspected; $('analyze-status').textContent = 'Analysis complete. Review limitations with the measurements.'; }
      else $('analyze-status').textContent = data.detail || 'Analysis failed.';
    });
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def homepage() -> str:
    return HTML


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)