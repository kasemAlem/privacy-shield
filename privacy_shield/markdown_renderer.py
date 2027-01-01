"""Adaptive Markdown-First Content Disarm & Reconstruction (CDR) renderer.

- Small/medium docs & tables (<= threshold rows): single clean lossless `.sanitized.md`
- Large spreadsheets (> threshold rows): tiny ~300-token `.sanitized.md` summary + companion `.clean.csv`
- Preserves exact numeric checksums & reports token-savings receipt in YAML frontmatter.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .config import ShieldConfig, resolve_locales
from .detectors import PIIDetector
from .parsers import ParsedDocument, ParsedTable, parse_document
from .pseudonymizer import PseudonymVault


@dataclass
class SanitizeResult:
    source_path: Path
    markdown_path: Path
    companion_csv_paths: list[Path]
    masked_counts: dict[str, int]
    original_est_tokens: int
    sanitized_est_tokens: int
    token_savings_pct: float
    total_rows: int


def _estimate_tokens(char_count: int) -> int:
    return max(1, int(round(char_count / 3.8)))


def _escape_md_cell(val: str) -> str:
    return str(val).replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()


def _try_number(val: str) -> float | None:
    cleaned = str(val).strip().replace(",", "").replace("₪", "").replace("$", "").replace("€", "").replace("£", "")
    if not cleaned or not re.match(r"^-?\d+(\.\d+)?$", cleaned):
        return None
    # Skip 8+ digit integer-looking IDs/references so sums stay financial
    if "." not in cleaned and len(cleaned.lstrip("-")) >= 8:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _compute_table_checksums(headers: list[str], rows: list[list[str]]) -> dict[str, float]:
    """Compute column sums for numeric columns so user & AI can verify 100% lossless math."""
    sums: dict[str, float] = {}
    for col_i, hdr in enumerate(headers):
        col_vals = []
        for row in rows:
            if col_i < len(row):
                num = _try_number(row[col_i])
                if num is not None:
                    col_vals.append(num)
        if len(col_vals) >= max(2, int(len(rows) * 0.25)):
            label = hdr.strip() or f"col_{col_i + 1}"
            sums[label] = round(sum(col_vals), 2)
    return sums


def _sanitize_table(
    table: ParsedTable,
    detector: PIIDetector,
    vault: PseudonymVault,
) -> tuple[ParsedTable, Counter[str]]:
    counts: Counter[str] = Counter()
    col_entity_overrides = [detector.is_sensitive_column(h) for h in table.headers]

    clean_headers: list[str] = []
    for h in table.headers:
        mh, c = vault.mask_text(h, detector)
        counts.update(c)
        clean_headers.append(mh)

    clean_rows: list[list[str]] = []
    for row in table.rows:
        # Dynamic header-row detection for banner/multi-table stacked spreadsheets (e.g. bank/insurance exports)
        row_overrides = [detector.is_sensitive_column(str(cell)) for cell in row]
        non_empty_cells = sum(1 for cell in row if str(cell).strip())
        header_hits = sum(1 for ov in row_overrides if ov is not None)
        if header_hits >= 1 and non_empty_cells >= 3 and all(not _try_number(str(cell)) for cell in row if str(cell).strip()):
            col_entity_overrides = row_overrides
            out_hdr_row: list[str] = []
            for cell in row:
                mc, c = vault.mask_text(str(cell).strip(), detector)
                counts.update(c)
                out_hdr_row.append(mc)
            clean_rows.append(out_hdr_row)
            continue

        out_row: list[str] = []
        for i, cell in enumerate(row):
            val = str(cell).strip()
            override = col_entity_overrides[i] if i < len(col_entity_overrides) else None
            if override and val:
                out_row.append(vault.tokenize(val, override))
                counts[override] += 1
            else:
                mc, c = vault.mask_text(val, detector)
                counts.update(c)
                out_row.append(mc)
        clean_rows.append(out_row)

    return ParsedTable(name=table.name, headers=clean_headers, rows=clean_rows), counts


def _render_md_table(headers: list[str], rows: list[list[str]]) -> str:
    if not headers:
        return ""
    lines = [
        "| " + " | ".join(_escape_md_cell(h) for h in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for r in rows:
        padded = r + [""] * (len(headers) - len(r))
        lines.append("| " + " | ".join(_escape_md_cell(padded[i]) for i in range(len(headers))) + " |")
    return "\n".join(lines)


def sanitize_file(
    source_path: Path,
    output_dir: Path,
    cfg: ShieldConfig,
    detector: PIIDetector | None,
    vault: PseudonymVault,
) -> SanitizeResult:
    """Parse, pseudonymize (with optional auto-locale detection), and emit Adaptive Markdown-First CDR."""
    doc: ParsedDocument = parse_document(source_path)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Resolve auto-locale detection from parsed content if 'auto' is configured
    sample_chunks: list[str] = list(doc.text_blocks[:2])
    for t in doc.tables[:2]:
        sample_chunks.append(" ".join(t.headers))
        for r in t.rows[:15]:
            sample_chunks.append(" ".join(r))
    sample_text = "\n".join(sample_chunks)

    resolved_locales, auto_extras = resolve_locales(cfg.locales, sample_text)
    active_detector = (
        PIIDetector(cfg, resolved_locales=resolved_locales)
        if (detector is None or "auto" in cfg.locales)
        else detector
    )
    used_locales = active_detector.active_locales

    total_counts: Counter[str] = Counter()
    body_sections: list[str] = []
    companion_csvs: list[Path] = []
    verification: dict[str, object] = {}
    total_rows = 0

    # 1. Sanitize narrative text blocks
    for idx, block in enumerate(doc.text_blocks, start=1):
        masked_block, c = vault.mask_text(block, active_detector)
        total_counts.update(c)
        # Collapse excessive blank lines to save tokens
        compact = re.sub(r"\n{3,}", "\n\n", masked_block.strip())
        if compact:
            if len(doc.text_blocks) > 1:
                body_sections.append(f"## Section {idx}\n\n{compact}")
            else:
                body_sections.append(compact)

    # 2. Sanitize tables with adaptive small-vs-large routing
    for t_idx, raw_table in enumerate(doc.tables, start=1):
        clean_table, c = _sanitize_table(raw_table, active_detector, vault)
        total_counts.update(c)
        row_count = len(clean_table.rows)
        total_rows += row_count
        checksums = _compute_table_checksums(clean_table.headers, clean_table.rows)
        verification[clean_table.name] = {"rows": row_count, "numeric_sums": checksums}

        if row_count > cfg.large_table_row_threshold:
            csv_name = f"{source_path.stem}_s{t_idx}.clean.csv" if len(doc.tables) > 1 else f"{source_path.stem}.clean.csv"
            csv_path = output_dir / csv_name
            with csv_path.open("w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(clean_table.headers)
                writer.writerows(clean_table.rows)
            companion_csvs.append(csv_path)

            sample = clean_table.rows[: cfg.sample_rows]
            section = [
                f"## Table: {clean_table.name} ({row_count} rows — Large Table Mode)",
                f"> **Token-Saving Mode:** Full sanitized dataset written to `{csv_path.name}`.",
                "> **Agent Rule:** Do NOT load all CSV rows into context. Run deterministic Python/SQL analysis directly on the companion CSV.",
                "",
                f"**Columns ({len(clean_table.headers)}):** " + ", ".join(f"`{h}`" for h in clean_table.headers),
            ]
            if checksums:
                section.append("**Pre-Computed Column Sums (Lossless Checksum):** " + json.dumps(checksums, ensure_ascii=False))
            section.append("")
            section.append(f"### Sample (First {len(sample)} of {row_count} rows)")
            section.append(_render_md_table(clean_table.headers, sample))
            body_sections.append("\n".join(section))
        else:
            section = [f"## Table: {clean_table.name} ({row_count} rows)"]
            if checksums:
                section.append("> **Checksums:** " + json.dumps(checksums, ensure_ascii=False))
            section.append("")
            section.append(_render_md_table(clean_table.headers, clean_table.rows))
            body_sections.append("\n".join(section))

    body_text = "\n\n".join(body_sections).strip()
    orig_tokens = _estimate_tokens(max(doc.raw_char_estimate, len(body_text)))
    # Reserve rough frontmatter overhead (~110 tokens)
    san_tokens = _estimate_tokens(len(body_text) + 420)
    savings_pct = round(max(0.0, (1.0 - san_tokens / max(orig_tokens, 1)) * 100.0), 1)

    frontmatter_lines = [
        "---",
        "privacy_shield: v1",
        f"source_file: {json.dumps(source_path.name, ensure_ascii=False)}",
        f"source_type: {doc.source_type}",
        f"extraction_mode: {doc.extraction_mode}",
        f"locales: {json.dumps(used_locales)}",
        *(
            [f"auto_detected_locales: {json.dumps(auto_extras)}"]
            if auto_extras
            else []
        ),
        f"masked_summary: {json.dumps(dict(sorted(total_counts.items())), ensure_ascii=False)}",
        f"original_estimated_tokens: {orig_tokens}",
        f"sanitized_estimated_tokens: {san_tokens}",
        f"token_savings_pct: {savings_pct}",
    ]
    if verification:
        frontmatter_lines.append(f"verification: {json.dumps(verification, ensure_ascii=False)}")
    if companion_csvs:
        frontmatter_lines.append(
            f"companion_csv: {json.dumps([str(p.name) for p in companion_csvs], ensure_ascii=False)}"
        )
    frontmatter_lines.append("---")

    header_note = (
        f"# Sanitized Document: `{source_path.stem}`\n\n"
        "> Generated offline via **Privacy Shield CDR**. All detected PII was replaced with consistent "
        "pseudonym tokens (`[ID_01]`, `[ACCT_01]`, `[PERSON_01]`, etc.) while keeping dates, amounts, and rates intact.\n"
    )
    if doc.notes:
        header_note += "\n".join(f"> Note: {n}" for n in doc.notes) + "\n"

    full_md = "\n".join(frontmatter_lines) + "\n\n" + header_note + "\n" + body_text + "\n"
    md_path = output_dir / f"{source_path.stem}.sanitized.md"
    md_path.write_text(full_md, encoding="utf-8")
    vault.save()

    return SanitizeResult(
        source_path=source_path,
        markdown_path=md_path,
        companion_csv_paths=companion_csvs,
        masked_counts=dict(sorted(total_counts.items())),
        original_est_tokens=orig_tokens,
        sanitized_est_tokens=_estimate_tokens(len(full_md)),
        token_savings_pct=savings_pct,
        total_rows=total_rows,
    )
