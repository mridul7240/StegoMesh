# StegoMesh Python

A self-contained Python version of StegoMesh for running from VS Code.

## What is included

- FastAPI local web application
- PNG validation and safe file-size limit
- SHA-256 evidence hashing
- PNG dimensions, mode, metadata, entropy, RGB statistics
- RGB least-significant-bit ratios and pixel correlation
- Heuristic index clearly labeled as **not probability**
- StegoMesh RGB LSB v1 payload encoding and extraction
- Optional AES-256-GCM encryption with PBKDF2-HMAC-SHA256 key derivation
- Honest limitations for ML, persistent cases, reports, JPEG/DCT analysis, and advanced extractors

No uploaded image or password is sent to a third-party service. The app does not store secret messages.

## Run in VS Code

Open a terminal in this folder:

```bash
python -m venv .venv
```

Activate the virtual environment.

### Windows PowerShell

```powershell
.\.venv\Scripts\Activate.ps1
```

### Windows Command Prompt

```bat
.venv\Scripts\activate.bat
```

### macOS/Linux

```bash
source .venv/bin/activate
```

Install the libraries:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Start StegoMesh:

```bash
python app.py
```

Open:

```text
http://127.0.0.1:8000
```

## Use the encoder and decoder

1. Choose a PNG image under **Encode payload**.
2. Enter a UTF-8 message.
3. Optionally enter a password. This enables AES-256-GCM encryption.
4. Download the generated PNG.
5. Open **Decode payload**, choose the generated PNG, and enter the same password.
6. Use **Image intelligence** to inspect actual measurements.

Use PNG only. JPEG/DCT steganography is not implemented in this version.

## Direct API endpoints

- `GET /api/healthz`
- `POST /api/analyze` with multipart field `file`
- `POST /api/encode` with multipart fields `file`, `message`, and optional `password`
- `POST /api/decode` with multipart fields `file` and optional `password`

## Research honesty

The heuristic index is a transparent, uncalibrated indicator derived from measured RGB LSB ratios. It is not a probability of steganography. A failed supported extraction does not prove an image has no hidden payload.