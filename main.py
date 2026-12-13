from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse

app = FastAPI(
    title="FIFA 22 Legacy Mod Inspector",
    version="0.2.0",
    description="Read-only structural scanner for FIFA 22 mod containers. It does not decompress or modify files.",
)

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
ALLOWED_SUFFIXES = {".fifamod", ".big", ".zip"}
PRINTABLE = re.compile(rb"[\x20-\x7e]{5,}")
MARKERS = {
    b"FETM": "FETM",
    b"BIGF": "BIGF",
    b"BIG4": "BIG4",
    b"FBIG": "FBIG",
    b" OOD": "possible Oodle-related marker",
    b"OODL": "possible Oodle-related marker",
    b"oo2core": "Oodle library reference",
    b"PK\x03\x04": "ZIP local-file header",
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"DDS ": "DDS texture",
    b"RIFF": "RIFF container",
}

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())

def find_markers(data: bytes, limit: int = 200) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for marker, label in MARKERS.items():
        start = 0
        while len(found) < limit:
            offset = data.find(marker, start)
            if offset < 0:
                break
            found.append({
                "offset": offset,
                "offset_hex": hex(offset),
                "marker_hex": marker.hex(" "),
                "marker_ascii": label,
            })
            start = offset + 1
    found.sort(key=lambda item: item["offset"])
    return found[:limit]

def inspect_bytes(data: bytes, filename: str) -> dict[str, Any]:
    header = data[:32]
    strings = [
        match.group().decode("ascii", errors="replace")
        for match in PRINTABLE.finditer(data)
    ][:300]

    if data.startswith(b"FETM"):
        detected = "FETM legacy FIFAMOD container"
    elif data.startswith((b"BIGF", b"BIG4")):
        detected = "BIG archive signature"
    elif data.startswith(b"PK\x03\x04"):
        detected = "ZIP archive"
    else:
        detected = "Unknown or unsupported container signature"

    return {
        "filename": Path(filename).name,
        "extension": Path(filename).suffix.lower(),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "header_hex": header.hex(" "),
        "header_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in header),
        "detected_format": detected,
        "contains_oodle_reference": any("oodle" in item.lower() for item in strings),
        "printable_strings": strings,
        "capabilities": {
            "metadata_inspection": True,
            "read_only_structure_scan": True,
            "oodle_decompression": False,
            "big_extraction": False,
            "fifamod_rebuild": False,
        },
        "notice": "Inspection only. Original file bytes are not modified.",
    }

@app.get("/")
def root() -> dict[str, str]:
    return {"name": app.title, "version": app.version, "status": "ready"}

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

async def read_upload(file: UploadFile) -> tuple[str, bytes]:
    filename = file.filename or "upload.bin"
    if Path(filename).suffix.lower() not in ALLOWED_SUFFIXES:
        raise HTTPException(status_code=400, detail="Upload a .fifamod, .big, or .zip file.")
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 100 MiB upload limit.")
    if not data:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    return filename, data

@app.post("/inspect")
async def inspect_mod(file: UploadFile = File(...)) -> JSONResponse:
    filename, data = await read_upload(file)
    return JSONResponse(inspect_bytes(data, filename))

@app.post("/analyze-structure")
async def analyze_structure(file: UploadFile = File(...)) -> JSONResponse:
    filename, data = await read_upload(file)

    # Fixed-size windows are diagnostic only; they are not claimed to be true file chunks.
    window_size = 4096
    windows = []
    for offset in range(0, len(data), window_size):
        block = data[offset:offset + window_size]
        windows.append({
            "offset": offset,
            "offset_hex": hex(offset),
            "length": len(block),
            "entropy_bits_per_byte": round(entropy(block), 4),
            "preview_hex": block[:24].hex(" "),
            "preview_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in block[:24]),
        })

    markers = find_markers(data)
    return JSONResponse({
        "filename": Path(filename).name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "container_signature": data[:16].hex(" "),
        "markers_found": markers,
        "window_size_bytes": window_size,
        "windows": windows,
        "interpretation_notes": [
            "Window boundaries are sampling intervals, not proven resource boundaries.",
            "High entropy can indicate compressed or encrypted data, but cannot identify Oodle by itself.",
            "A missing Oodle string does not prove the file contains no Oodle-compressed payload.",
            "No bytes were changed, decompressed, extracted, or rebuilt.",
        ],
        "capabilities": {
            "read_only_structure_scan": True,
            "oodle_decompression": False,
            "big_extraction": False,
            "fifamod_rebuild": False,
        },
    })
