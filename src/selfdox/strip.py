"""Remove identifying metadata from photos and Office files without touching the picture or the text."""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib

from .file_metadata import _OFFICE_MEDIA, OFFICE_EXTENSIONS, _exif_block, _pdf_info, _read_ifd, scan_metadata

_XMP_JPEG = b"http://ns.adobe.com/xap/1.0/\x00"
_XMP_JPEG_MORE = b"http://ns.adobe.com/xmp/extension/\x00"


class CannotStrip(ValueError):
    """This format needs a dedicated tool."""


def strip_metadata(name: str, raw: bytes) -> bytes:
    """Return a clean copy, verified by scanning the result again."""
    low = name.lower()
    try:
        if raw[:2] == b"\xff\xd8":
            clean = _strip_jpeg(raw)
        elif raw[:8] == b"\x89PNG\r\n\x1a\n":
            clean = _strip_png(raw)
        elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
            clean = _strip_webp(raw)
        elif low.endswith(OFFICE_EXTENSIONS):
            clean = _strip_office(raw)
        elif raw[:5] == b"%PDF-":
            clean = _strip_pdf(raw)
        else:
            raise CannotStrip("use exiftool for this file type")
    except CannotStrip:
        raise
    except (struct.error, IndexError, ValueError, KeyError, EOFError, OSError, NotImplementedError, RuntimeError,
            zlib.error, zipfile.BadZipFile) as exc:  # damaged files fail in many ways; none of them may crash a fix
        raise CannotStrip("the file looks damaged") from exc
    left = _pdf_info(clean) if raw[:5] == b"%PDF-" else {}
    if scan_metadata(name, clean) or any(k in left for k in ("title", "subject", "keywords")):
        raise CannotStrip("some metadata could not be removed, use exiftool")
    return clean


_PDF_FIELD = re.compile(rb"/(?:Author|Title|Subject|Keywords)\s*(?:\(((?:\\.|[^\\()]){0,4000})\)|<([0-9A-Fa-f\s]{0,8000})>)")
_XMP_TEXT = re.compile(rb"(<(?:rdf:li|pdf:Author|pdf:Keywords|xmp:CreatorTool)\b[^>]{0,200}>)([^<]{1,4000})(?=</)")


def _strip_pdf(raw: bytes) -> bytes:
    """Blank who wrote a PDF and what it was called, byte for byte.

    The same length keeps every offset in the PDF's index valid, so the file still opens everywhere.
    A field inside a compressed object stream cannot be reached this way; the scan afterwards catches that.
    """
    def blank(m: re.Match[bytes]) -> bytes:
        start, end = m.span(1) if m.group(1) is not None else m.span(2)
        filler = b" " if m.group(1) is not None else b"20"
        size = end - start
        body = (filler * size)[:size] if filler == b" " else (b"20" * (size // 2) + b"0" * (size % 2))
        return m.group(0)[: start - m.start()] + body + m.group(0)[end - m.start():]

    clean = _PDF_FIELD.sub(blank, raw)
    xmp = clean.find(b"<x:xmpmeta")
    if xmp >= 0:
        stop = clean.find(b"</x:xmpmeta>", xmp)
        stop = len(clean) if stop < 0 else stop
        clean = clean[:xmp] + _XMP_TEXT.sub(lambda m: m.group(1) + b" " * len(m.group(2)), clean[xmp:stop]) + clean[stop:]
    if len(clean) != len(raw):
        raise CannotStrip("the file looks damaged")
    return clean


def _orientation(raw: bytes) -> int:
    """Phones store photos sideways plus a rotation flag; dropping the flag would turn the picture."""
    tiff = _exif_block(raw)
    if not tiff or len(tiff) < 8:
        return 1
    order = "<" if tiff[:2] == b"II" else ">"
    try:
        entry = _read_ifd(tiff, order, struct.unpack(order + "I", tiff[4:8])[0]).get(0x0112)
        return struct.unpack(order + "H", entry[2][:2])[0] if entry else 1
    except (struct.error, IndexError):
        return 1


def _strip_jpeg(raw: bytes) -> bytes:
    out = [raw[:2]]
    orientation = _orientation(raw)
    if 2 <= orientation <= 8:
        tiff = b"II*\x00\x08\x00\x00\x00" + struct.pack("<HHHIHHI", 1, 0x0112, 3, 1, orientation, 0, 0)
        out.append(b"\xff\xe1" + struct.pack(">H", len(tiff) + 8) + b"Exif\x00\x00" + tiff)
    pos = 2
    while pos + 4 <= len(raw):
        if raw[pos] != 0xFF:
            raise CannotStrip("the file looks damaged")
        marker = raw[pos + 1]
        if marker == 0xFF:  # fill byte
            pos += 1
            continue
        if marker == 0xDA:  # image data: copy up to the end marker, dropping trailers (motion photos, thumbnails)
            end = raw.rfind(b"\xff\xd9")
            out.append(raw[pos : _jpeg_end(raw, pos) or (end + 2 if end > pos else len(raw))])
            break
        if marker == 0xD9:
            out.append(raw[pos : pos + 2])
            break
        size = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
        body = raw[pos + 4 : pos + 2 + size]
        personal = (marker == 0xE1 and body.startswith((b"Exif\x00", _XMP_JPEG, _XMP_JPEG_MORE))) or marker in (0xED, 0xFE)
        if not personal:
            out.append(raw[pos : pos + 2 + size])
        pos += 2 + size
    return b"".join(out)


def _jpeg_end(raw: bytes, pos: int) -> int | None:
    """End of the primary image: the first real marker FFD9 after scan data (progressive files have many scans)."""
    pos += 2 + struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
    while True:
        pos = raw.find(b"\xff", pos)
        if pos < 0 or pos + 1 >= len(raw):
            return None
        marker = raw[pos + 1]
        if marker == 0xD9:
            return pos + 2
        if marker == 0x00 or marker == 0xFF or 0xD0 <= marker <= 0xD7:
            pos += 1 if marker == 0xFF else 2
            continue
        pos += 2 + struct.unpack(">H", raw[pos + 2 : pos + 4])[0]


def _strip_png(raw: bytes) -> bytes:
    out, pos = [raw[:8]], 8
    while pos + 12 <= len(raw):
        size, kind = struct.unpack(">I4s", raw[pos : pos + 8])
        if kind not in (b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"):
            out.append(raw[pos : pos + 12 + size])
        pos += 12 + size
        if kind == b"IEND":
            break
    return b"".join(out)


def _strip_webp(raw: bytes) -> bytes:
    out, pos = [], 12
    while pos + 8 <= len(raw):
        kind, size = struct.unpack("<4sI", raw[pos : pos + 8])
        chunk = raw[pos : pos + 8 + size + (size & 1)]
        if kind == b"VP8X":
            chunk = chunk[:8] + bytes([chunk[8] & ~0b00001100]) + chunk[9:]  # clear the EXIF and XMP flags
        if kind not in (b"EXIF", b"XMP "):
            out.append(chunk)
        pos += 8 + size + (size & 1)
    body = b"WEBP" + b"".join(out)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _strip_office(raw: bytes) -> bytes:
    tags = r"cp:lastModifiedBy|dc:creator|meta:initial-creator|Manager|Company"
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src, zipfile.ZipFile(buf, "w") as dst:
        for info in src.infolist():
            data = src.read(info)
            if info.filename in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
                text = data.decode("utf-8")
                data = re.sub(rf"(<({tags})(?:\s[^>]*)?>)[^<]*(</\2>)", r"\1\3", text).encode("utf-8")
            if _OFFICE_MEDIA.match(info.filename):
                data = _strip_jpeg(data) if data[:2] == b"\xff\xd8" else _strip_png(data) if data[:4] == b"\x89PNG" else data
            dst.writestr(info, data, compress_type=info.compress_type)
    return buf.getvalue()
