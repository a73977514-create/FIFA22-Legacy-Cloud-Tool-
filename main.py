from __future__ import annotations

import hashlib
import logging
import math
import os
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any, BinaryIO, List, Literal, Optional, Tuple

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(
    title="FIFA 22 Legacy Mod Inspector",
    version="0.4.1",
    description=(
        "Read-only structural scanner for FIFA 22 mod containers. "
        "It does not decompress, extract, or modify files."
    ),
)

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
PROBE_MAX_UPLOAD_BYTES = 256 * 1024 * 1024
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

logger = logging.getLogger("fifa22.inspector")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def find_markers_with_total(
    data: bytes, limit: int = 200
) -> tuple[list[dict[str, Any]], int]:
    """Return the first `limit` markers in file order and the exact total."""
    if limit < 0:
        raise ValueError("limit must be non-negative")

    found: list[dict[str, Any]] = []
    total = 0
    for marker, label in MARKERS.items():
        start = 0
        while True:
            offset = data.find(marker, start)
            if offset < 0:
                break
            total += 1
            found.append({
                "offset": offset,
                "offset_hex": hex(offset),
                "marker_hex": marker.hex(" "),
                "marker_ascii": label,
            })
            start = offset + 1

    found.sort(key=lambda item: item["offset"])
    return found[:limit], total


def find_markers(data: bytes, limit: int = 200) -> list[dict[str, Any]]:
    """Backward-compatible helper returning only the limited marker list."""
    return find_markers_with_total(data, limit)[0]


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


def validate_filename(filename: str) -> None:
    if Path(filename).suffix.lower() not in ALLOWED_SUFFIXES:
        raise HTTPException(status_code=400, detail="ارفع ملف .fifamod أو .big أو .zip.")


async def read_upload(file: UploadFile, max_bytes: int = MAX_UPLOAD_BYTES) -> tuple[str, bytes]:
    filename = file.filename or "upload.bin"
    validate_filename(filename)
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"حجم الملف يتجاوز الحد المسموح ({max_bytes // (1024 * 1024)} MiB).",
        )
    if not data:
        raise HTTPException(status_code=400, detail="الملف فارغ.")
    return filename, data


@app.get("/")
def root() -> dict[str, str]:
    return {"name": app.title, "version": app.version, "status": "ready"}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/inspect")
async def inspect_mod(file: UploadFile = File(...)) -> JSONResponse:
    filename, data = await read_upload(file)
    return JSONResponse(inspect_bytes(data, filename))


@app.post("/analyze-structure")
async def analyze_structure(
    file: UploadFile = File(...),
    detail: bool = Query(False, description="فعّلها لإظهار تفاصيل نوافذ القراءة."),
    max_windows: int = Query(30, ge=1, le=200),
) -> JSONResponse:
    filename, data = await read_upload(file)
    window_size = 4096
    total_windows = (len(data) + window_size - 1) // window_size
    windows: list[dict[str, Any]] = []

    # By default return a compact summary instead of thousands of windows.
    if detail:
        step = max(1, math.ceil(total_windows / max_windows))
        for index, offset in enumerate(range(0, len(data), window_size)):
            if index % step:
                continue
            block = data[offset:offset + window_size]
            windows.append({
                "offset": offset,
                "offset_hex": hex(offset),
                "length": len(block),
                "entropy_bits_per_byte": round(entropy(block), 4),
                "preview_hex": block[:24].hex(" "),
                "preview_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in block[:24]),
            })

    markers, markers_total = find_markers_with_total(data, limit=200)
    entropies = [
        entropy(data[offset:offset + window_size])
        for offset in range(0, len(data), window_size)
    ]
    return JSONResponse({
        "filename": Path(filename).name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "container_signature": data[:16].hex(" "),
        "markers_found": markers,
        "markers_found_total": markers_total,
        "markers_truncated": markers_total > len(markers),
        "window_size_bytes": window_size,
        "window_count": total_windows,
        "entropy_summary": {
            "minimum": round(min(entropies), 4) if entropies else 0,
            "maximum": round(max(entropies), 4) if entropies else 0,
            "average": round(sum(entropies) / len(entropies), 4) if entropies else 0,
        },
        "windows": windows if detail else [],
        "detail_enabled": detail,
        "interpretation_notes": [
            "نوافذ القراءة للتشخيص فقط وليست حدود موارد مؤكدة.",
            "الانتروبيا المرتفعة قد تشير إلى ضغط أو تشفير، ولا تثبت استعمال Oodle.",
            "عدم ظهور اسم Oodle لا يثبت غياب بيانات مضغوطة به.",
            "لم يقع تعديل الملف أو فك ضغطه أو استخراج موارده.",
        ],
        "capabilities": {
            "read_only_structure_scan": True,
            "oodle_decompression": False,
            "big_extraction": False,
            "fifamod_rebuild": False,
        },
    })


# ---------------------------------------------------------------------------
# BIGF read-only parser.
# Format tested here: BIGF + u32be archive_size + u32be resource_count,
# followed by resource entries: u32be offset + u32be size + NUL name.
# A candidate is accepted only if every entry fits within the declared archive.
# ---------------------------------------------------------------------------

PROBE_PATH = "/probe-bigf"
BIGF_MAGIC = b"BIGF"
BIGF_SCAN_CHUNK = 1024 * 1024
BIGF_DEFAULT_LIMIT = 50
BIGF_MAX_LIMIT = 200
BIGF_MAX_RESOURCES = 10000
BIGF_MAX_NAME_BYTES = 512
BIGF_MAX_RETURNED_ENTRIES = 100


def find_bigf_offsets(
    stream: BinaryIO, keep: int, chunk_size: int = BIGF_SCAN_CHUNK
) -> Tuple[int, List[int]]:
    offsets: List[int] = []
    total = 0
    tail = b""
    position = 0
    stream.seek(0)

    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        buffer = tail + chunk
        base = position - len(tail)
        search_from = 0
        while True:
            index = buffer.find(BIGF_MAGIC, search_from)
            if index < 0:
                break
            total += 1
            if len(offsets) < keep:
                offsets.append(base + index)
            search_from = index + len(BIGF_MAGIC)
        tail = buffer[-(len(BIGF_MAGIC) - 1):]
        position += len(chunk)

    return total, offsets


def read_c_string(stream: BinaryIO, max_bytes: int, end_position: int) -> tuple[Optional[str], int]:
    """Read a bounded NUL-terminated resource name; return (name, bytes_read)."""
    result = bytearray()
    consumed = 0
    while consumed < max_bytes and stream.tell() < end_position:
        part = stream.read(1)
        if not part:
            return None, consumed
        consumed += 1
        if part == b"\x00":
            return result.decode("utf-8", errors="replace"), consumed
        result.extend(part)
    return None, consumed


def parse_bigf_candidate(
    stream: BinaryIO,
    marker_offset: int,
    physical_file_size: int,
    next_marker_offset: Optional[int],
) -> dict[str, Any]:
    stream.seek(marker_offset + 4)
    fixed = stream.read(8)

    result: dict[str, Any] = {
        "offset": marker_offset,
        "offset_hex": hex(marker_offset),
        "distance_to_next_marker": (
            next_marker_offset - marker_offset if next_marker_offset is not None else None
        ),
        "declared_archive_size": None,
        "resource_count": None,
        "parsed_resource_count": 0,
        "resources": [],
        "resources_omitted": 0,
        "validation_status": "invalid",
        "warnings": [],
    }

    if len(fixed) != 8:
        result["validation_status"] = "truncated"
        result["warnings"].append("ما فماش 8 بايت كاملة بعد علامة BIGF لقراءة الحجم وعدد الموارد.")
        return result

    archive_size, resource_count = struct.unpack(">II", fixed)
    result["declared_archive_size"] = archive_size
    result["resource_count"] = resource_count

    archive_end = marker_offset + archive_size
    failures: list[str] = []

    if archive_size < 12:
        failures.append("archive_size_too_small")
        result["warnings"].append("الحجم المعلن أصغر من رأس BIGF الأساسي.")
    if archive_end > physical_file_size:
        failures.append("archive_runs_past_eof")
        result["warnings"].append("الحجم المعلن يتجاوز نهاية الملف.")
    if resource_count == 0:
        failures.append("zero_resources")
        result["warnings"].append("عدد الموارد المعلن يساوي صفراً.")
    if resource_count > BIGF_MAX_RESOURCES:
        failures.append("resource_count_too_large")
        result["warnings"].append(
            f"عدد الموارد يتجاوز سقف الفحص الآمن ({BIGF_MAX_RESOURCES})."
        )

    if failures:
        return result

    # Hypothesis under test: 12-byte header, then offset/size/NUL-name entries.
    cursor = marker_offset + 12
    entries: list[dict[str, Any]] = []
    all_ranges: list[tuple[int, int, int]] = []
    parsed_count = 0

    for entry_index in range(resource_count):
        if cursor + 8 > archive_end:
            failures.append("entry_header_outside_archive")
            result["warnings"].append(f"رأس المورد رقم {entry_index} يتجاوز حدود الأرشيف.")
            break

        stream.seek(cursor)
        entry_header = stream.read(8)
        if len(entry_header) != 8:
            failures.append("truncated_entry_header")
            result["warnings"].append(f"رأس المورد رقم {entry_index} مبتور.")
            break

        data_offset, data_size = struct.unpack(">II", entry_header)
        name, name_bytes = read_c_string(
            stream,
            BIGF_MAX_NAME_BYTES,
            min(archive_end, cursor + 8 + BIGF_MAX_NAME_BYTES),
        )
        if name is None:
            failures.append("unterminated_or_truncated_name")
            result["warnings"].append(
                f"اسم المورد رقم {entry_index} ناقص أو ما عندوش نهاية صفرية ضمن الحد المسموح."
            )
            break

        next_cursor = cursor + 8 + name_bytes
        relative_end = data_offset + data_size
        if data_offset < 12 or relative_end > archive_size or relative_end < data_offset:
            failures.append("resource_data_out_of_archive")
            result["warnings"].append(
                f"إزاحة أو حجم المورد رقم {entry_index} خارج حدود الأرشيف."
            )

        all_ranges.append((data_offset, relative_end, entry_index))
        parsed_count += 1
        if len(entries) < BIGF_MAX_RETURNED_ENTRIES:
            entries.append({
                "name": name,
                "offset": data_offset,
                "size": data_size,
                "end_offset": relative_end,
            })
        cursor = next_cursor

    result["parsed_resource_count"] = parsed_count
    result["resources"] = entries
    result["resources_omitted"] = max(0, parsed_count - len(entries))

    # Check every parsed resource, not only the first 100 returned in JSON.
    index_end_relative = cursor - marker_offset
    if parsed_count == resource_count:
        for data_offset, _data_end, entry_index in all_ranges:
            if data_offset < index_end_relative:
                failures.append("resource_overlaps_index")
                result["warnings"].append(
                    f"المورد رقم {entry_index} يبدأ قبل نهاية قائمة الموارد؛ يلزم التثبت من صيغة الأرشيف."
                )
                break

    if failures:
        result["validation_status"] = "invalid"
    elif parsed_count == resource_count:
        result["validation_status"] = "plausible"
        result["warnings"].append(
            "البنية متناسقة مبدئياً حسب فرضية BIGF المختبرة؛ هذا لا يثبت وحده صحة الأرشيف أو قابلية استخراج موارده."
        )
    else:
        result["validation_status"] = "invalid"
        result["warnings"].append("لم يقع تحليل كل الموارد المعلنة؛ لا يمكن اعتماد هذه البنية.")

    if next_marker_offset is not None and archive_end > next_marker_offset:
        result["warnings"].append(
            "علامة BIGF التالية تظهر داخل الحجم المعلن لهذا الأرشيف؛ قد تكون بيانات داخلية أو علامة زائفة."
        )

    return result


def probe_bigf_stream(
    stream: BinaryIO, file_size: int, limit: int = BIGF_DEFAULT_LIMIT
) -> dict[str, Any]:
    total, found = find_bigf_offsets(stream, keep=limit + 1)
    analysed = found[:limit]
    markers = [
        parse_bigf_candidate(
            stream,
            offset,
            file_size,
            found[index + 1] if index + 1 < len(found) else None,
        )
        for index, offset in enumerate(analysed)
    ]

    plausible = sum(1 for item in markers if item["validation_status"] == "plausible")
    if total == 0:
        overall = "no_bigf_found"
    elif plausible:
        overall = "plausible_candidates_found"
    else:
        overall = "no_plausible_candidates"

    warnings = [
        "BIGF هي علامة مرشّحة فقط؛ النتيجة لا تثبت وحدها أن الملف أرشيف صالح.",
        "التحليل لا يفك الضغط ولا يستخرج الملفات ولا يعيد بناء FIFAMOD.",
    ]
    if total > len(analysed):
        warnings.append(f"تم تحليل أول {len(analysed)} علامات فقط من أصل {total}.")

    return {
        "file_size": file_size,
        "bigf_count": total,
        "offsets": [item["offset"] for item in markers],
        "markers": markers,
        "validation_status": overall,
        "warnings": warnings,
    }


class BigfProbeResponse(BaseModel):
    file_size: int
    bigf_count: int
    offsets: List[int]
    markers: List[dict[str, Any]]
    validation_status: Literal[
        "no_bigf_found", "plausible_candidates_found", "no_plausible_candidates"
    ]
    warnings: List[str]


@app.post(
    PROBE_PATH,
    response_model=BigfProbeResponse,
    tags=["BIGF probe"],
    summary="فحص بنية BIGF دون تعديل الملف",
)
def probe_bigf(
    file: UploadFile = File(...),
    limit: int = Query(BIGF_DEFAULT_LIMIT, ge=1, le=BIGF_MAX_LIMIT),
) -> dict[str, Any]:
    filename = file.filename or "upload.bin"
    validate_filename(filename)
    stream = file.file

    try:
        stream.seek(0, os.SEEK_END)
        file_size = stream.tell()
        if file_size == 0:
            raise HTTPException(status_code=400, detail="الملف فارغ.")
        if file_size > PROBE_MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"حجم الملف يتجاوز {PROBE_MAX_UPLOAD_BYTES // (1024 * 1024)} MiB.",
            )
        result = probe_bigf_stream(stream, file_size, limit=limit)
    except HTTPException:
        raise
    except (OSError, ValueError, struct.error) as exc:
        logger.exception("تعذّر فحص BIGF")
        raise HTTPException(status_code=500, detail="تعذّر قراءة الملف أو تحليله.") from exc
    finally:
        # FastAPI normally closes UploadFile after request handling; do not close it here.
        pass

    logger.info(
        "probe-bigf: size=%d markers=%d analysed=%d status=%s",
        result["file_size"],
        result["bigf_count"],
        len(result["markers"]),
        result["validation_status"],
    )
    return result
