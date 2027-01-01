"""Universal CLI for Privacy Shield (works standalone or with any AI agent)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import available_locale_packs, load_config, resolve_locales
from .detectors import PIIDetector
from .markdown_renderer import sanitize_file
from .pseudonymizer import PseudonymVault


def _cmd_sanitize(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve() if args.workspace else Path.cwd()
    cfg = load_config(ws, locales=args.locale)
    detector = PIIDetector(cfg)
    vault_path = Path(args.vault).resolve() if args.vault else (ws / cfg.vault_file)
    vault = PseudonymVault(vault_path)
    out_dir = Path(args.output).resolve() if args.output else (ws / cfg.sanitized_dir)

    targets: list[Path] = []
    for raw in args.paths:
        p = Path(raw).resolve()
        if p.is_dir():
            targets.extend(sorted(f for f in p.iterdir() if f.is_file() and not f.name.startswith(".")))
        else:
            targets.append(p)

    if not targets:
        print("No input files found.", file=sys.stderr)
        return 1

    results = []
    for src in targets:
        res = sanitize_file(src, out_dir, cfg, detector, vault)
        results.append(
            {
                "source": str(res.source_path),
                "markdown": str(res.markdown_path),
                "companion_csv": [str(p) for p in res.companion_csv_paths],
                "masked": res.masked_counts,
                "original_est_tokens": res.original_est_tokens,
                "sanitized_est_tokens": res.sanitized_est_tokens,
                "token_savings_pct": res.token_savings_pct,
                "rows": res.total_rows,
            }
        )

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            print(
                f"[OK] {Path(r['source']).name} -> {r['markdown']} | "
                f"masked={r['masked']} | tokens: {r['original_est_tokens']} -> {r['sanitized_est_tokens']} "
                f"(-{r['token_savings_pct']}%)"
            )
            for c in r["companion_csv"]:
                print(f"     companion CSV: {c}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve() if args.workspace else Path.cwd()
    cfg = load_config(ws, locales=args.locale)
    text = args.text if args.text is not None else sys.stdin.read()
    resolved, auto_extras = resolve_locales(cfg.locales, text)
    detector = PIIDetector(cfg, resolved_locales=resolved)
    hits = detector.detect(text)
    payload = {
        "has_pii": bool(hits),
        "count": len(hits),
        "locales_used": resolved,
        "auto_detected_locales": auto_extras,
        "types": sorted({h.entity_type for h in hits}),
        "rules": sorted({h.rule_id for h in hits}),
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if hits:
            print(f"[PII DETECTED] {len(hits)} item(s): {', '.join(payload['types'])}")
        else:
            print("[CLEAN] No PII detected.")
    return 2 if (hits and args.fail_on_pii) else 0


def _cmd_init(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve() if args.workspace else Path.cwd()
    cfg_path = ws / "privacy-shield.json"
    if cfg_path.exists() and not args.force:
        print(f"Already exists: {cfg_path} (use --force to overwrite)")
        return 0
    sample = {
        "locales": args.locale or ["auto"],
        "raw_dirs": ["private-inbox"],
        "sanitized_dir": ".sanitized",
        "vault_file": ".pii-vault.json",
        "large_table_row_threshold": 80,
        "sample_rows": 10,
        "custom_terms": {
            "PERSON": [],
            "EMPLOYER": [],
            "BANK": [],
        },
    }
    cfg_path.write_text(json.dumps(sample, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (ws / "private-inbox").mkdir(exist_ok=True)
    (ws / ".sanitized").mkdir(exist_ok=True)
    print(f"[OK] Initialized Privacy Shield config at {cfg_path}")
    print(f"     Drop raw files into: {ws / 'private-inbox'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="privacy-shield",
        description="Offline PII pseudonymization & Markdown CDR engine for ANY AI agent.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    s_san = sub.add_parser("sanitize", help="Sanitize file(s) or a folder into .sanitized.md (+ .clean.csv)")
    s_san.add_argument("paths", nargs="+", help="File(s) or directory to sanitize")
    s_san.add_argument("-o", "--output", help="Output directory (default: <workspace>/.sanitized)")
    s_san.add_argument("-w", "--workspace", help="Workspace root containing privacy-shield.json")
    s_san.add_argument("-l", "--locale", action="append", help="Locale pack(s): global, israel, eu-us, or JSON path")
    s_san.add_argument("--vault", help="Path to local pseudonym vault JSON")
    s_san.add_argument("--json", action="store_true", help="Emit JSON output")
    s_san.set_defaults(func=_cmd_sanitize)

    s_scan = sub.add_parser("scan", help="Scan text (or stdin) for raw PII / secrets")
    s_scan.add_argument("--text", help="Inline text to scan (reads stdin if omitted)")
    s_scan.add_argument("-w", "--workspace", help="Workspace root")
    s_scan.add_argument("-l", "--locale", action="append", help="Locale pack(s)")
    s_scan.add_argument("--fail-on-pii", action="store_true", help="Exit with code 2 when PII is found")
    s_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    s_scan.set_defaults(func=_cmd_scan)

    s_init = sub.add_parser("init", help="Initialize privacy-shield.json and private-inbox/ in a workspace")
    s_init.add_argument("-w", "--workspace", help="Workspace root")
    s_init.add_argument("-l", "--locale", action="append", help="Locale pack(s) to enable")
    s_init.add_argument("--force", action="store_true", help="Overwrite existing privacy-shield.json")
    s_init.set_defaults(func=_cmd_init)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
