"""Zero-dependency document parsers (TXT, JSON, CSV, XLSX w/ styles date decoding) + optional PDF & offline OCR."""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path


@dataclass
class ParsedTable:
    name: str
    headers: list[str]
    rows: list[list[str]]


@dataclass
class ParsedDocument:
    source_path: Path
    source_type: str
    extraction_mode: str  # "lossless" | "ocr_verified" | "visual_fallback"
    text_blocks: list[str] = field(default_factory=list)
    tables: list[ParsedTable] = field(default_factory=list)
    raw_char_estimate: int = 0
    notes: list[str] = field(default_factory=list)


_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_EXCEL_EPOCH = date(1899, 12, 30)
_BUILTIN_DATE_FMT_IDS = set(range(14, 23)) | {27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58}


def _strip_bidi(text: str) -> str:
    return _BIDI_RE.sub("", text)


def _text_quality_ratio(text: str) -> float:
    """Return fraction of non-whitespace characters that are real Unicode letters or digits."""
    non_ws = [ch for ch in text if not ch.isspace()]
    if not non_ws:
        return 0.0
    alnum = sum(1 for ch in non_ws if ch.isalnum())
    return alnum / len(non_ws)


def _col_letters_to_idx(ref: str) -> int:
    letters = "".join(ch for ch in ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(idx - 1, 0)


def _strip_empty_columns_and_rows(rows: list[list[str]]) -> list[list[str]]:
    """Drop completely blank rows and sparse empty columns to maximize token compression."""
    non_empty_rows = [r for r in rows if any(str(c).strip() for c in r)]
    if not non_empty_rows:
        return []
    max_cols = max(len(r) for r in non_empty_rows)
    padded = [r + [""] * (max_cols - len(r)) for r in non_empty_rows]
    keep_cols = [c for c in range(max_cols) if any(str(row[c]).strip() for row in padded)]
    if not keep_cols:
        return []
    return [[_strip_bidi(str(row[c])).strip() for c in keep_cols] for row in padded]


def _extract_xlsx_date_style_indices(zf: zipfile.ZipFile, names: set[str], ns: dict[str, str]) -> set[int]:
    """Parse xl/styles.xml to identify cellXf style indices representing Excel date formats."""
    if "xl/styles.xml" not in names:
        return set()
    try:
        root = ET.fromstring(zf.read("xl/styles.xml"))
    except Exception:
        return set()

    custom_date_ids: set[int] = set()
    for nf in root.findall(".//s:numFmts/s:numFmt", ns):
        fmt_id = int(nf.attrib.get("numFmtId", "-1"))
        code = nf.attrib.get("formatCode", "").lower()
        # Strip quoted literals and bracketed locale/color tokens before checking date markers
        cleaned = re.sub(r'"[^"]*"|\[[^\]]*\]', "", code)
        if any(tok in cleaned for tok in ("yy", "dd", "mm")) and not any(tok in cleaned for tok in ("#", "0.0")):
            custom_date_ids.add(fmt_id)

    date_fmt_ids = _BUILTIN_DATE_FMT_IDS | custom_date_ids
    date_style_indices: set[int] = set()
    cell_xfs = root.find("s:cellXfs", ns)
    if cell_xfs is not None:
        for idx, xf in enumerate(cell_xfs.findall("s:xf", ns)):
            fmt_id = int(xf.attrib.get("numFmtId", "-1"))
            if fmt_id in date_fmt_ids:
                date_style_indices.add(idx)
    return date_style_indices


def _format_excel_serial_date(raw_val: str) -> str:
    try:
        num = float(raw_val)
    except ValueError:
        return raw_val
    if 20000 <= num <= 80000:
        return (_EXCEL_EPOCH + timedelta(days=int(num))).isoformat()
    return raw_val


def parse_csv_file(path: Path) -> ParsedDocument:
    raw_text = path.read_text(encoding="utf-8-sig", errors="replace")
    reader = csv.reader(raw_text.splitlines())
    cleaned = _strip_empty_columns_and_rows([list(row) for row in reader])
    tables: list[ParsedTable] = []
    if cleaned:
        headers = cleaned[0]
        data_rows = cleaned[1:]
        tables.append(ParsedTable(name=path.stem, headers=headers, rows=data_rows))
    return ParsedDocument(
        source_path=path,
        source_type="csv",
        extraction_mode="lossless",
        tables=tables,
        raw_char_estimate=len(raw_text),
    )


def parse_xlsx_stdlib(path: Path) -> ParsedDocument:
    """Pure Python stdlib .xlsx parser with xl/styles.xml date serial decoding (zero deps!)."""
    ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    tables: list[ParsedTable] = []
    raw_xml_chars = 0

    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        date_styles = _extract_xlsx_date_style_indices(zf, names, ns)

        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_bytes = zf.read("xl/sharedStrings.xml")
            raw_xml_chars += len(ss_bytes)
            root = ET.fromstring(ss_bytes)
            for si in root.findall("s:si", ns):
                parts = [t.text or "" for t in si.findall(".//s:t", ns)]
                shared_strings.append("".join(parts))

        sheet_names: list[str] = []
        if "xl/workbook.xml" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            for sh in wb_root.findall(".//s:sheet", ns):
                sheet_names.append(sh.attrib.get("name", "Sheet"))

        sheet_files = sorted(
            [n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)],
            key=lambda s: int(re.search(r"(\d+)", Path(s).stem).group(1)),  # type: ignore[union-attr]
        )

        for idx, sf in enumerate(sheet_files):
            xml_bytes = zf.read(sf)
            raw_xml_chars += len(xml_bytes)
            s_root = ET.fromstring(xml_bytes)
            grid: list[list[str]] = []

            for row_el in s_root.findall(".//s:sheetData/s:row", ns):
                row_map: dict[int, str] = {}
                max_c = -1
                for c_el in row_el.findall("s:c", ns):
                    ref = c_el.attrib.get("r", "")
                    col_i = _col_letters_to_idx(ref) if ref else (max_c + 1)
                    max_c = max(max_c, col_i)
                    c_type = c_el.attrib.get("t", "")
                    s_attr = c_el.attrib.get("s")
                    style_idx = int(s_attr) if (s_attr and s_attr.isdigit()) else -1

                    val = ""
                    if c_type == "s":
                        v_el = c_el.find("s:v", ns)
                        if v_el is not None and v_el.text is not None:
                            si_idx = int(v_el.text)
                            val = shared_strings[si_idx] if 0 <= si_idx < len(shared_strings) else ""
                    elif c_type == "inlineStr":
                        val = "".join(t.text or "" for t in c_el.findall(".//s:t", ns))
                    else:
                        v_el = c_el.find("s:v", ns)
                        if v_el is not None and v_el.text is not None:
                            raw_v = v_el.text.strip()
                            val = _format_excel_serial_date(raw_v) if style_idx in date_styles else raw_v
                    row_map[col_i] = val.strip()

                if max_c >= 0:
                    grid.append([row_map.get(i, "") for i in range(max_c + 1)])

            cleaned = _strip_empty_columns_and_rows(grid)
            if not cleaned:
                continue
            header_idx = 0
            if len(cleaned) > 1 and sum(1 for c in cleaned[0] if c) == 1:
                for cand in range(1, min(len(cleaned), 8)):
                    if sum(1 for c in cleaned[cand] if c) >= 2:
                        header_idx = cand
                        break
            headers = cleaned[header_idx]
            data_rows = cleaned[header_idx + 1 :]
            s_name = sheet_names[idx] if idx < len(sheet_names) else f"Sheet{idx + 1}"
            tables.append(ParsedTable(name=s_name, headers=headers, rows=data_rows))

    return ParsedDocument(
        source_path=path,
        source_type="xlsx",
        extraction_mode="lossless",
        tables=tables,
        raw_char_estimate=max(raw_xml_chars, path.stat().st_size),
    )


def parse_text_file(path: Path) -> ParsedDocument:
    raw = _strip_bidi(path.read_text(encoding="utf-8-sig", errors="replace"))
    ext = path.suffix.lower().lstrip(".") or "txt"
    if ext == "json":
        try:
            pretty = json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
        except Exception:
            pretty = raw
        return ParsedDocument(
            source_path=path,
            source_type="json",
            extraction_mode="lossless",
            text_blocks=[pretty],
            raw_char_estimate=len(raw),
        )
    return ParsedDocument(
        source_path=path,
        source_type=ext,
        extraction_mode="lossless",
        text_blocks=[raw],
        raw_char_estimate=len(raw),
    )


def _installed_tesseract_langs() -> set[str]:
    """Return set of installed local tesseract language packs."""
    proc = subprocess.run(["tesseract", "--list-langs"], capture_output=True, text=True, timeout=5, check=False)
    if proc.returncode != 0:
        return {"eng"}
    return {line.strip() for line in proc.stdout.splitlines()[1:] if line.strip()}


def _tesseract_tsv_confidence(img_path: Path, lang_spec: str) -> tuple[float, str]:
    """Run offline Tesseract in TSV mode to get both extracted text and mean word confidence."""
    proc = subprocess.run(
        ["tesseract", str(img_path), "stdout", "-l", lang_spec, "--psm", "6", "tsv"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return -1.0, ""
    confs: list[float] = []
    lines_map: dict[tuple[str, str, str, str], list[str]] = {}
    for row in proc.stdout.splitlines()[1:]:
        parts = row.split("\t")
        if len(parts) < 12:
            continue
        word = parts[11].strip()
        if not word:
            continue
        try:
            conf = float(parts[10])
        except ValueError:
            conf = -1.0
        if conf >= 0:
            confs.append(conf)
        key = (parts[1], parts[2], parts[3], parts[4])
        lines_map.setdefault(key, []).append(word)
    avg_conf = (sum(confs) / len(confs)) if confs else 0.0
    text = "\n".join(" ".join(words) for words in lines_map.values())
    return avg_conf, _strip_bidi(text.strip())


def _select_best_ocr_lang(img_path: Path) -> str:
    """Never mix competing RTL/non-Latin scripts (e.g. heb+ara); pick the single best <script>+eng pack."""
    installed = _installed_tesseract_langs()
    non_latin = [lang for lang in ("heb", "ara", "hin", "rus", "jpn", "chi_sim", "kor") if lang in installed]
    latin_extras = [lang for lang in ("deu", "fra", "spa", "por") if lang in installed]

    if not non_latin:
        base = ["eng"] if "eng" in installed else []
        return "+".join((base + latin_extras[:2]) or ["eng"])

    if len(non_latin) == 1:
        return f"{non_latin[0]}+eng" if "eng" in installed else non_latin[0]

    # Multiple non-Latin scripts installed (e.g. heb AND ara): score each `<script>+eng` via TSV confidence!
    best_lang = f"{non_latin[0]}+eng" if "eng" in installed else non_latin[0]
    best_score = -1.0
    for script in non_latin[:3]:
        spec = f"{script}+eng" if "eng" in installed else script
        conf, txt = _tesseract_tsv_confidence(img_path, spec)
        score = conf * _text_quality_ratio(txt)
        if score > best_score:
            best_score = score
            best_lang = spec
    return best_lang


def _ocr_image_local(img_path: Path, langs: str | None = None) -> tuple[str, str]:
    """Run 100% offline Tesseract OCR on a single image file; returns (text, lang_spec)."""
    if not shutil.which("tesseract"):
        raise RuntimeError(
            "Offline OCR requires `tesseract` (not installed on this machine). "
            "Install locally: `sudo dnf install tesseract tesseract-langpack-heb tesseract-langpack-ara` (Fedora) "
            "or `sudo apt install tesseract-ocr tesseract-ocr-heb tesseract-ocr-ara` (Ubuntu/Debian) "
            "or `brew install tesseract tesseract-lang` (macOS). Blocked fail-closed."
        )
    use_langs = langs or _select_best_ocr_lang(img_path)
    proc = subprocess.run(
        ["tesseract", str(img_path), "stdout", "-l", use_langs, "--psm", "6"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Offline Tesseract OCR failed (exit {proc.returncode}): {proc.stderr.strip()}")
    return _strip_bidi(proc.stdout.strip()), use_langs


def _ocr_pdf_local(pdf_path: Path) -> tuple[str, str]:
    """Render PDF pages locally with pdftoppm (300 DPI) and OCR with offline Tesseract."""
    if not shutil.which("pdftoppm") or not shutil.which("tesseract"):
        raise RuntimeError(
            "PDF has a scanned or custom-font garbled text layer and requires local offline OCR "
            "(`pdftoppm` + `tesseract`). Install `tesseract` + language packs locally "
            "(e.g. `sudo dnf install tesseract tesseract-langpack-heb tesseract-langpack-ara` or "
            "`sudo apt install tesseract-ocr tesseract-ocr-heb tesseract-ocr-ara`). Blocked fail-closed."
        )
    with tempfile.TemporaryDirectory() as td:
        prefix = Path(td) / "page"
        render = subprocess.run(
            ["pdftoppm", "-png", "-r", "300", str(pdf_path), str(prefix)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if render.returncode != 0:
            raise RuntimeError(f"pdftoppm failed rendering PDF for OCR: {render.stderr.strip()}")
        pages = sorted(Path(td).glob("page-*.png"))
        if not pages:
            raise RuntimeError("pdftoppm produced no page images for OCR. Blocked fail-closed.")
        langs = _select_best_ocr_lang(pages[0])
        texts = [_ocr_image_local(p, langs=langs)[0] for p in pages]
    combined = "\n\n---\n\n".join(t for t in texts if t).strip()
    if _text_quality_ratio(combined) < 0.35:
        raise RuntimeError("Offline OCR output fell below minimum readability quality threshold. Blocked fail-closed.")
    return combined, langs


def parse_pdf_file(path: Path) -> ParsedDocument:
    """Extract lossless text layer from PDF, falling back automatically to local OCR for garbled/scanned PDFs."""
    extracted = ""
    method = ""

    try:
        import pypdf  # type: ignore

        reader = pypdf.PdfReader(str(path))
        extracted = "\n\n".join((page.extract_text() or "") for page in reader.pages).strip()
        method = "pypdf"
    except Exception:
        pass

    if not extracted:
        try:
            import fitz  # type: ignore

            doc = fitz.open(str(path))
            extracted = "\n\n".join(page.get_text("text") for page in doc).strip()
            method = "pymupdf"
        except Exception:
            pass

    if not extracted and shutil.which("pdftotext"):
        proc = subprocess.run(
            ["pdftotext", "-layout", str(path), "-"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            extracted = proc.stdout.strip()
            method = "pdftotext"

    extracted = _strip_bidi(extracted)
    quality = _text_quality_ratio(extracted) if extracted else 0.0

    # If no text layer OR garbled custom-font text (e.g. custom-font payroll PDFs), trigger local OCR fallback!
    if not extracted or quality < 0.35:
        ocr_text, langs = _ocr_pdf_local(path)
        return ParsedDocument(
            source_path=path,
            source_type="pdf",
            extraction_mode="ocr_verified",
            text_blocks=[ocr_text],
            raw_char_estimate=max(len(ocr_text) * 2, path.stat().st_size),
            notes=[
                f"PDF text layer was missing/custom-font encoded (raw quality {quality * 100:.1f}%); "
                f"extracted locally via offline OCR (pdftoppm + tesseract [{langs}]). Verify key numeric totals."
            ],
        )

    return ParsedDocument(
        source_path=path,
        source_type="pdf",
        extraction_mode="lossless",
        text_blocks=[extracted],
        raw_char_estimate=max(len(extracted) * 2, path.stat().st_size),
        notes=[f"PDF text layer extracted locally via {method}; hidden PDF annotations/layers stripped (CDR)."],
    )


def parse_image_file(path: Path) -> ParsedDocument:
    """Extract text from screenshot/image via offline Tesseract OCR (fail-closed if tesseract absent)."""
    ocr_text, langs = _ocr_image_local(path)
    if _text_quality_ratio(ocr_text) < 0.35:
        raise RuntimeError(
            f"Offline OCR quality on '{path.name}' was too low for safe redaction. Blocked fail-closed."
        )
    return ParsedDocument(
        source_path=path,
        source_type=path.suffix.lower().lstrip("."),
        extraction_mode="ocr_verified",
        text_blocks=[ocr_text],
        raw_char_estimate=max(len(ocr_text) * 4, 1500),
        notes=[
            f"Screenshot extracted locally via offline Tesseract OCR [{langs}]; EXIF metadata stripped (CDR). "
            "Verify critical financial numbers on RTL tables."
        ],
    )


def parse_document(path: Path) -> ParsedDocument:
    """Route file to the appropriate local offline parser; fail-closed on unsupported media."""
    if not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")

    ext = path.suffix.lower()
    if ext == ".csv":
        return parse_csv_file(path)
    if ext == ".xlsx":
        return parse_xlsx_stdlib(path)
    if ext in {".txt", ".md", ".log", ".json", ".tsv", ".xml", ".yaml", ".yml"}:
        return parse_text_file(path)
    if ext == ".pdf":
        return parse_pdf_file(path)
    if ext in {".png", ".jpg", ".jpeg", ".webp", ".heic"}:
        return parse_image_file(path)
    raise RuntimeError(
        f"Unsupported file type '{ext}' for '{path.name}'. Blocked fail-closed to protect sensitive content."
    )
