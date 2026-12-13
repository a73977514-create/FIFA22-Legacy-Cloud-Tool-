from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse

app = FastAPI(
    title="FIFA 22 Legacy Mod Inspector",
    version="0.1.0",
    description="Safe first-stage inspector for FIFA 22 mod containers. Inspection only; no decompression or rebuilding yet.",
)

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
ALLOWED_SUFFIXES = {".fifamod", ".big", ".zip"}
PRINTABLE = re.compile(rb"[\x20-\x7e]{5,}")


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


@app.post("/inspect")
async def inspect_mod(file: UploadFile = File(...)) -> JSONResponse:
    filename = file.filename or "upload.bin"
    if Path(filename).suffix.lower() not in ALLOWED_SUFFIXES:
        raise HTTPException(
            status_code=400,
            detail="Upload a .fifamod, .big, or .zip file.",
        )

    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 100 MiB upload limit.")
    if not data:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")

    return JSONResponse(inspect_bytes(data, filename))
