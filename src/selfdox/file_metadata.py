"""Hidden metadata in committed photos and documents.

A photo can carry the GPS position of the desk it was taken on; an Office file carries the full name
of whoever saved it. Text scanners skip these files entirely. Pure stdlib, never raises on bad input.
"""

from __future__ import annotations

import html
import io
import re
import struct
import zipfile
import zlib

from .models import Finding

IMAGE_EXTENSIONS = (".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".heic", ".heif", ".avif", ".dng")
VIDEO_EXTENSIONS = (".mp4", ".mov", ".m4v", ".3gp")
TRACK_EXTENSIONS = (".gpx", ".tcx", ".kml")
OFFICE_EXTENSIONS = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp")
METADATA_EXTENSIONS = (*IMAGE_EXTENSIONS, *VIDEO_EXTENSIONS, *TRACK_EXTENSIONS, *OFFICE_EXTENSIONS, ".pdf")
MAX_METADATA_BYTES = 40_000_000

_GPS_IFD_TAG = 0x8825
_GENERIC_AUTHORS = re.compile(
    r"(?i)^(?:|user|admin|administrator|author|unknown|anonymous|microsoft office user|windows user|"
    r"python-docx|openpyxl|apache poi|latex.*|tex|pandoc|word|\(anonymous\)|root|un-named)$"
)


def has_metadata_support(rel_path: str) -> bool:
    return rel_path.lower().endswith(METADATA_EXTENSIONS)


def scan_metadata(rel_path: str, raw: bytes) -> list[Finding]:
    """Return findings for location or author metadata embedded in a file."""
    low = rel_path.lower()
    try:
        if low.endswith(IMAGE_EXTENSIONS):
            tiff = _exif_block(raw)
            found = _location(rel_path, "Photo contains", _gps_position(tiff) or _xmp_position(raw))
            serial = _exif_text(tiff, 0xA431) or _exif_text(tiff, 0xA435)
            if serial and len(serial) >= 4 and not set(serial) <= set("0 "):
                model = _exif_text(tiff, 0x0110, ifd0=True) or "camera"
                found.append(_finding(rel_path, "photo-camera-serial", "warning",
                                      f"Photo names the serial number of the {model}: {serial}",
                                      {"matched": f"{model} #{serial}"}))
            owner = _exif_owner(tiff) or _png_text(raw).get("author") or _png_text(raw).get("artist")
            if owner and not _GENERIC_AUTHORS.match(owner):
                found.append(_finding(rel_path, "photo-owner-metadata", "warning",
                                      f"Photo metadata names a person: {owner}", {"matched": owner}))
            return found
        if low.endswith(VIDEO_EXTENSIONS):
            return _location(rel_path, "Video contains", _video_position(raw))
        if low.endswith(TRACK_EXTENSIONS):
            found = _location(rel_path, "Route file starts at", _track_position(raw))
            if found and not _recorded(raw):
                # Places drawn on a map are data. A recorded track (with times) is where someone actually was.
                found[0].severity = "warning"
                found[0].message = found[0].message.replace("Route file starts at", "Map file has places, first")
            return found
        author = _office_author(raw) if low.endswith(OFFICE_EXTENSIONS) else (
            _pdf_author(raw) if low.endswith(".pdf") else None
        )
        inside = _location(rel_path, "A photo inside this document has", _embedded_photo_position(low, raw))
        company = _office_company(raw) if low.endswith(OFFICE_EXTENSIONS) else None
        if company:
            inside.append(_finding(rel_path, "document-company-metadata", "warning",
                                   f"Document metadata names a company: {company}", {"matched": company}))
    except (struct.error, IndexError, ValueError, KeyError, OSError, zipfile.BadZipFile, RuntimeError, zlib.error,
            NotImplementedError, EOFError):
        return []
    if author and not _GENERIC_AUTHORS.match(author):
        return [*inside, _finding(
            rel_path, "document-author-metadata", "warning",
            f"Document metadata names its author: {author}", {"matched": author},
        )]
    return inside


_OFFICE_MEDIA = re.compile(r"(?i)^(?:word|xl|ppt)/media/[^/]+\.(?:jpe?g|png|tiff?|webp)$|^Pictures/[^/]+\.(?:jpe?g|png|tiff?)$")


def _embedded_photo_position(low: str, raw: bytes) -> tuple[float, float] | None:
    """A CV or report often carries a phone photo that still knows where it was taken."""
    if low.endswith(OFFICE_EXTENSIONS):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist()[:2000]:
                if _OFFICE_MEDIA.match(info.filename) and info.file_size <= MAX_METADATA_BYTES:
                    position = _gps_position(_exif_block(zf.read(info)))
                    if position:
                        return position
    elif low.endswith(".pdf"):
        at = 0
        for _ in range(50):  # JPEG pictures are stored as-is inside a PDF
            at = raw.find(b"\xff\xd8\xff\xe1", at)
            if at < 0:
                break
            position = _gps_position(_exif_block(raw[at : at + 262_144]))
            if position:
                return position
            at += 4
    return None


def _finding(path: str, rule_id: str, severity: str, message: str, meta: dict[str, str]) -> Finding:
    return Finding(checker="file-metadata", rule_id=rule_id, severity=severity, file_path=path,
                   line_number=1, message=message, metadata=dict(meta))


def _recorded(raw: bytes) -> bool:
    """A GPS recording stores a time with each point; hand-made map files do not."""
    head = raw[:200_000]
    return head.count(b"<time>") + head.count(b"<Time>") + head.count(b"<when>") >= 3


def _location(path: str, what: str, position: tuple[float, float] | None) -> list[Finding]:
    if position is None or position == (0, 0) or abs(position[0]) > 90 or abs(position[1]) > 180:
        return []
    # One decimal (about 11 km) proves the point without repeating the leak in reports.
    near = f"{position[0]:.1f}, {position[1]:.1f}"
    return [_finding(path, "photo-gps-location", "error", f"{what} GPS coordinates (near {near})", {"matched": near})]


def _xmp_position(raw: bytes) -> tuple[float, float] | None:
    """Edited photos often keep the position only in Adobe XMP, as "48,51.4900N"."""
    values = []
    for axis in (b"Latitude", b"Longitude"):
        m = re.search(rb"exif:GPS" + axis + rb"(?:=\"|>)(\d{1,3}),(\d{1,2}(?:\.\d+)?)(?:,(\d{1,2}))?([NSEW])", raw)
        if not m:
            return None
        value = int(m[1]) + float(m[2]) / 60 + int(m[3] or 0) / 3600
        values.append(-value if m[4] in b"SW" else value)
    return values[0], values[1]


def _video_position(raw: bytes) -> tuple[float, float] | None:
    """Phones store ISO 6709 text such as "+48.8583+002.2945/" in the movie header."""
    m = re.search(rb"(?:\xa9xyz|ISO6709).{0,400}?([+-]\d{2}\.\d{2,8})([+-]\d{3}\.\d{2,8})", raw, re.DOTALL)
    return (float(m[1]), float(m[2])) if m else None


def _track_position(raw: bytes) -> tuple[float, float] | None:
    m = re.search(rb"<(?:trkpt|wpt)\b[^>]*?lat=[\"'](-?[\d.]+)[\"'][^>]*?lon=[\"'](-?[\d.]+)", raw)
    if not m:
        m = re.search(rb"<LatitudeDegrees>(-?[\d.]+)</LatitudeDegrees>\s*<LongitudeDegrees>(-?[\d.]+)", raw)
    if m:
        return float(m[1]), float(m[2])
    m = re.search(rb"<coordinates>\s*(-?[\d.]+),(-?[\d.]+)", raw)  # KML puts longitude first
    return (float(m[2]), float(m[1])) if m else None


def _exif_text(tiff: bytes | None, tag: int, *, ifd0: bool = False) -> str | None:
    """A text tag from IFD0 or the Exif IFD."""
    if not tiff or len(tiff) < 8:
        return None
    try:
        order = "<" if tiff[:2] == b"II" else ">"
        ifd = _read_ifd(tiff, order, struct.unpack(order + "I", tiff[4:8])[0])
        if not ifd0:
            if 0x8769 not in ifd:
                return None
            ifd = _read_ifd(tiff, order, struct.unpack(order + "I", ifd[0x8769][2])[0])
        entry = ifd.get(tag)
        if not entry or entry[0] != 2 or not 1 < entry[1] < 200:
            return None
        raw = entry[2][: entry[1]] if entry[1] <= 4 else tiff[(at := struct.unpack(order + "I", entry[2])[0]) : at + entry[1]]
    except (struct.error, IndexError):
        return None
    text = raw.split(b"\x00")[0].decode("utf-8", "ignore").strip()
    return text if text and text.isprintable() else None


def _exif_owner(tiff: bytes | None) -> str | None:
    """Artist (IFD0) or camera owner (Exif IFD)."""
    if not tiff or len(tiff) < 8:
        return None
    order = "<" if tiff[:2] == b"II" else ">"
    ifd = _read_ifd(tiff, order, struct.unpack(order + "I", tiff[4:8])[0])
    entries = [ifd.get(0x013B)]
    if 0x8769 in ifd:
        entries.append(_read_ifd(tiff, order, struct.unpack(order + "I", ifd[0x8769][2])[0]).get(0xA430))
    for entry in entries:
        if entry and entry[0] == 2 and 4 < entry[1] < 200:
            at = struct.unpack(order + "I", entry[2])[0]
            text = tiff[at : at + entry[1]].split(b"\x00")[0].decode("utf-8", "ignore").strip()
            if text and text.isprintable():
                return text
    return None


def _exif_block(raw: bytes) -> bytes | None:
    """Return the TIFF-structured EXIF payload of an image, if any."""
    if raw[:2] == b"\xff\xd8":  # JPEG
        pos = 2
        while pos + 4 <= len(raw) and raw[pos] == 0xFF:
            marker = raw[pos + 1]
            if marker in (0xDA, 0xD9):
                return None
            size = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
            body = raw[pos + 4 : pos + 2 + size]
            if marker == 0xE1 and body.startswith(b"Exif\x00\x00"):
                return body[6:]
            pos += 2 + size
        return None
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 8 <= len(raw):
            size, kind = struct.unpack(">I4s", raw[pos : pos + 8])
            if kind == b"eXIf":
                return raw[pos + 8 : pos + 8 + size]
            pos += 12 + size
        return None
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        pos = 12
        while pos + 8 <= len(raw):
            kind, size = struct.unpack("<4sI", raw[pos : pos + 8])
            if kind == b"EXIF":
                body = raw[pos + 8 : pos + 8 + size]
                return body[6:] if body.startswith(b"Exif\x00\x00") else body
            pos += 8 + size + (size & 1)
        return None
    if raw[4:8] == b"ftyp":  # HEIC and AVIF keep the same block somewhere in the item data
        at = raw.find(b"Exif\x00\x00")
        return raw[at + 6 :] if at >= 0 else None
    return raw if raw[:4] in (b"II*\x00", b"MM\x00*") else None


def _read_ifd(tiff: bytes, order: str, offset: int) -> dict[int, tuple[int, int, bytes]]:
    count = struct.unpack(order + "H", tiff[offset : offset + 2])[0]
    entries: dict[int, tuple[int, int, bytes]] = {}
    for i in range(min(count, 512)):
        start = offset + 2 + i * 12
        tag, kind, n = struct.unpack(order + "HHI", tiff[start : start + 8])
        entries[tag] = (kind, n, tiff[start + 8 : start + 12])
    return entries


def _gps_position(tiff: bytes | None) -> tuple[float, float] | None:
    if not tiff or len(tiff) < 8:
        return None
    order = "<" if tiff[:2] == b"II" else ">"
    ifd0 = _read_ifd(tiff, order, struct.unpack(order + "I", tiff[4:8])[0])
    if _GPS_IFD_TAG not in ifd0:
        return None
    gps = _read_ifd(tiff, order, struct.unpack(order + "I", ifd0[_GPS_IFD_TAG][2])[0])

    def degrees(tag: int) -> float:
        offset = struct.unpack(order + "I", gps[tag][2])[0]
        parts = struct.unpack(order + "6I", tiff[offset : offset + 24])
        d, m, s = (parts[i] / parts[i + 1] if parts[i + 1] else 0.0 for i in (0, 2, 4))
        return d + m / 60 + s / 3600

    if not {1, 2, 3, 4} <= gps.keys():
        return None
    lat = degrees(2) * (-1 if gps[1][2][:1] == b"S" else 1)
    lon = degrees(4) * (-1 if gps[3][2][:1] == b"W" else 1)
    if (lat == 0 and lon == 0) or abs(lat) > 90 or abs(lon) > 180:
        return None
    return lat, lon


# Computer makers fill in the company field on new Windows laptops; that says nothing about you.
_GENERIC_COMPANIES = re.compile(
    r"(?i)^(?:|-|\.|none|n/a|home|personal|private|company|my company|microsoft|microsoft corporation|organization|"
    r"hewlett-packard(?: company)?|hp(?: inc\.?)?|dell(?: inc\.?| computer corporation)?|lenovo|toshiba|acer|asus|sony|"
    r"samsung|fujitsu|gateway|packard bell|medion|microsoft china|grizli777|www\.\S+|example|xyz|abc)$"
)


def _png_text(raw: bytes) -> dict[str, str]:
    """Text chunks of a PNG (tEXt, zTXt, iTXt), keyed by lower-case keyword. Editors and screenshot tools fill them."""
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return {}
    out: dict[str, str] = {}
    pos = 8
    total = 0  # a picture can pack many compressed chunks: read at most 1 MB of text in all
    while pos + 8 <= len(raw) and len(out) < 64 and total < 1_000_000:
        size = int.from_bytes(raw[pos:pos + 4], "big")
        kind = raw[pos + 4:pos + 8]
        data = raw[pos + 8:pos + 8 + min(size, 1_000_000)]
        if kind == b"IEND" or pos + 12 + size > len(raw):
            break
        if kind in (b"tEXt", b"zTXt", b"iTXt") and b"\0" in data:
            key, rest = data.split(b"\0", 1)
            try:
                if kind == b"zTXt":
                    text = zlib.decompressobj().decompress(rest[1:], 1_000_000).decode("latin-1")
                elif kind == b"iTXt":
                    flag, _method, rest = rest[0], rest[1], rest[2:]
                    _lang, _translated, body = rest.split(b"\0", 2)
                    body = zlib.decompressobj().decompress(body, 1_000_000) if flag else body
                    text = body.decode("utf-8", "replace")
                else:
                    text = rest.decode("latin-1")
            except (ValueError, zlib.error):
                text = ""
            out[key.decode("latin-1", "replace").lower()] = text.strip()[:1_000_000 - total]
            total += len(text)
        pos += 12 + size
    return out


def embedded_text(rel_path: str, raw: bytes) -> str:
    """Words saved inside a picture (PNG text, JPEG comments) or a document (its pages, cells and slides), to be
    checked like any other text."""
    low = rel_path.lower()
    try:
        if low.endswith(".png"):
            return "\n".join(f"{k}: {v}" for k, v in _png_text(raw).items() if k not in ("author", "artist"))
        if low.endswith(".pdf"):
            return "\n".join([*(f"{k}: {v}" for k, v in _pdf_info(raw).items()), _pdf_text(raw)])
        if low.endswith(OFFICE_EXTENSIONS):
            return _office_text(raw)
        if low.endswith((".jpg", ".jpeg")):
            comments, pos = [], 2
            while pos + 4 <= len(raw) and raw[pos] == 0xFF and len(comments) < 16:
                marker, size = raw[pos + 1], int.from_bytes(raw[pos + 2:pos + 4], "big")
                if marker in (0xDA, 0xD9):  # image data starts: no more metadata
                    break
                if marker == 0xFE:
                    comments.append(raw[pos + 4:pos + 2 + size].decode("utf-8", "replace"))
                pos += 2 + size
            return "\n".join(comments)
    except (IndexError, ValueError, zipfile.BadZipFile, zlib.error, NotImplementedError, OSError, EOFError, RuntimeError):
        return ""
    return ""



_DOC_TEXT_BYTES = 8 * 1_048_576  # words read from one document, all parts together
_OFFICE_PARTS = re.compile(r"^(?:word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml|xl/sharedStrings\.xml"
                           r"|xl/worksheets/sheet\d+\.xml|ppt/(?:slides/slide|notesSlides/notesSlide)\d+\.xml|content\.xml)$")
_PARAGRAPH_END = re.compile(r"</(?:w:p|a:p|si|row|text:p|text:h)>|<(?:w:br|w:tab|a:br|text:tab|text:line-break)\b[^>]*/>")
_CELL_END = re.compile(r"</(?:c|table:table-cell)>")
_TAG = re.compile(r"<[^<>]{0,2000}>")


def _office_text(raw: bytes) -> str:
    """The words in a Word, Excel, PowerPoint or LibreOffice file: paragraphs, cells, slides, notes and comments."""
    out: list[str] = []
    left = _DOC_TEXT_BYTES
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for info in zf.infolist():
            if left <= 0 or not _OFFICE_PARTS.match(info.filename) or info.flag_bits & 0x1:
                continue
            with zf.open(info) as stream:
                xml = stream.read(left + 1)[:left].decode("utf-8", "ignore")  # never trust the declared size
            left -= len(xml)
            if info.filename.startswith("xl/worksheets/"):
                xml = re.sub(r"<v>[^<]*</v>", "", xml)  # numbers and shared-string indexes, not words
            xml = _CELL_END.sub("\t", _PARAGRAPH_END.sub("\n", xml))
            out.append(html.unescape(_TAG.sub("", xml)))
    return "\n".join(out)


_PDF_STREAM = re.compile(rb"<<((?:[^<>]|<<[^<>]*>>|<[^<>]*>){0,2000}?)>>\s*stream\r?\n")
# Lengths are capped: page strings are short, and an unclosed bracket must not send the search to the end of the page.
_PDF_TEXT_OP = re.compile(rb"\[((?:\\.|[^\\\[\]]){0,20000})\]\s*TJ|\(((?:\\.|[^\\()]|\((?:\\.|[^\\()]){0,10000}\)){0,10000})\)"
                          rb"\s*(?:Tj|'|\")|(T\*|ET|Td|TD)")
_PDF_STRING = re.compile(rb"\(((?:\\.|[^\\()]|\((?:\\.|[^\\()]){0,10000}\)){0,10000})\)")
_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


def _pdf_literal(s: bytes) -> str:
    s = re.sub(rb"\\([0-7]{1,3})", lambda m: bytes([int(m.group(1), 8) & 0xFF]), s)
    s = re.sub(rb"\\(.)", lambda m: _PDF_ESCAPES.get(m.group(1), m.group(1)), s, flags=re.S)
    if s.startswith(b"\xfe\xff"):
        return s[2:].decode("utf-16-be", "ignore")
    return s.decode("latin-1")


def _pdf_text(raw: bytes) -> str:
    """Text drawn on the pages of a PDF, from its plain and Flate-compressed content streams. Text in embedded fonts
    with private encodings (most CJK PDFs, some exporters) cannot be read without the font, and is skipped."""
    out: list[str] = []
    left = _DOC_TEXT_BYTES
    for m in _PDF_STREAM.finditer(raw):
        if left <= 0:
            break
        head = m.group(1)
        end = raw.find(b"endstream", m.end())
        if end < 0:
            break
        body = raw[m.end():end]
        if b"/Filter" in head:
            if not re.search(rb"/Filter\s*(?:/FlateDecode|\[\s*/FlateDecode\s*\])", head):
                continue  # images (DCT, JPX) and other encodings: no words
            try:
                d = zlib.decompressobj()
                body = d.decompress(body, left + 1)  # capped: a compression bomb stops here
            except zlib.error:
                continue
        if b"BT" not in body:
            continue
        line: list[str] = []
        for op in _PDF_TEXT_OP.finditer(body):
            if op.group(1) is not None:
                line.append("".join(_pdf_literal(s.group(1)) for s in _PDF_STRING.finditer(op.group(1))))
            elif op.group(2) is not None:
                line.append(_pdf_literal(op.group(2)))
            elif line:
                out.append("".join(line))
                line = []
        if line:
            out.append("".join(line))
        left -= len(body)
    return "\n".join(out)


def _office_company(raw: bytes) -> str | None:
    """The company Office was registered to, saved in every file it writes. On a work laptop: your employer."""
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        if "docProps/app.xml" in zf.namelist() and zf.getinfo("docProps/app.xml").file_size < 1_000_000:
            xml = zf.read("docProps/app.xml").decode("utf-8", "ignore")
            m = re.search(r"<Company>([^<]{1,120})</Company>", xml)
            if m and not _GENERIC_COMPANIES.match(m.group(1).strip()):
                return html.unescape(m.group(1).strip())
    return None


def _office_author(raw: bytes) -> str | None:
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for member in ("docProps/core.xml", "meta.xml"):
            if member in zf.namelist() and zf.getinfo(member).file_size < 1_000_000:
                xml = zf.read(member).decode("utf-8", "ignore")
                for tag in ("cp:lastModifiedBy", "dc:creator", "meta:initial-creator"):
                    m = re.search(rf"<{tag}(?:\s[^>]*)?>([^<]{{1,120}})</{tag}>", xml)
                    if m and not _GENERIC_AUTHORS.match(m.group(1).strip()):
                        return m.group(1).strip()
    return None


_PDF_INFO = re.compile(rb"/(Title|Subject|Keywords|Creator)\s*(?:\(((?:\\.|[^\\()]){1,400})\)|<([0-9A-Fa-f\s]{2,1600})>)")


def _pdf_string(literal: bytes | None, hexed: bytes | None) -> str:
    value = bytes.fromhex(re.sub(rb"\s", b"", hexed).decode()) if hexed else re.sub(rb"\\(.)", rb"\1", literal or b"")
    if value.startswith(b"\xfe\xff"):
        return value[2:].decode("utf-16-be", "ignore").strip()
    text = value.decode("latin-1").strip()
    return text if text.isprintable() else ""


def _pdf_info(raw: bytes) -> dict[str, str]:
    """Title, subject, keywords and creator of a PDF. Word often saves the full path of the original as the title."""
    out: dict[str, str] = {}
    for m in _PDF_INFO.finditer(raw[:MAX_METADATA_BYTES]):
        key = m.group(1).decode().lower()
        if key not in out:
            try:
                out[key] = _pdf_string(m.group(2), m.group(3))
            except ValueError:
                continue
        if len(out) == 4:
            break
    return {k: v for k, v in out.items() if v}


def _pdf_author(raw: bytes) -> str | None:
    m = re.search(rb"/Author\s*\(((?:\\.|[^\\()]){1,120})\)", raw)
    if not m:
        return None
    value = m.group(1)
    if value.startswith(b"\xfe\xff"):
        return value[2:].decode("utf-16-be", "ignore").strip()
    text = re.sub(rb"\\(.)", rb"\1", value).decode("latin-1").strip()
    return text if text.isprintable() else None
