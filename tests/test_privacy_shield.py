"""Comprehensive end-to-end tests for Privacy Shield (zero external dependencies)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from privacy_shield.config import ShieldConfig, auto_detect_locales, load_config
from privacy_shield.detectors import (
    PIIDetector,
    aadhaar_verhoeff_valid,
    brazil_cnpj_valid,
    brazil_cpf_valid,
    canadian_sin_valid,
    dutch_bsn_valid,
    french_nir_valid,
    german_steuer_id_valid,
    iban_valid,
    israeli_id_valid,
    luhn_valid,
    saudi_id_valid,
    spanish_dni_nie_valid,
)
from privacy_shield.markdown_renderer import sanitize_file
from privacy_shield.pseudonymizer import PseudonymVault


def _build_synthetic_xlsx(path: Path, rows: list[list[str]], sheet_name: str = "Transactions") -> None:
    """Create a real valid .xlsx file using pure Python stdlib zipfile + XML."""
    shared: list[str] = []
    shared_idx: dict[str, int] = {}

    def s_idx(val: str) -> int:
        if val not in shared_idx:
            shared_idx[val] = len(shared)
            shared.append(val)
        return shared_idx[val]

    def col_letter(i: int) -> str:
        return chr(ord("A") + i)

    row_xml = []
    for r_i, row in enumerate(rows, start=1):
        cells = []
        for c_i, val in enumerate(row):
            ref = f"{col_letter(c_i)}{r_i}"
            if val == "":
                continue
            try:
                float(val)
                cells.append(f'<c r="{ref}"><v>{val}</v></c>')
            except ValueError:
                idx = s_idx(val)
                cells.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
        row_xml.append(f'<row r="{r_i}">{"".join(cells)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml)}</sheetData></worksheet>'
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{s}</t></si>" for s in shared)
        + "</sst>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheets><sheet name="{sheet_name}" sheetId="1"/></sheets></workbook>'
    )

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        # Hidden metadata that CDR MUST destroy!
        zf.writestr("docProps/core.xml", "<coreProperties><dc:creator>SECRET_AUTHOR_PII</dc:creator></coreProperties>")


class PrivacyShieldTests(unittest.TestCase):
    def test_checksum_validators(self) -> None:
        # Global + Israel
        self.assertTrue(israeli_id_valid("123456782"))
        self.assertFalse(israeli_id_valid("123456789"))
        self.assertFalse(israeli_id_valid("111111111"))
        self.assertTrue(luhn_valid("4532-0151-1283-0366"))
        self.assertFalse(luhn_valid("4532-0151-1283-0367"))
        self.assertTrue(iban_valid("GB82 WEST 1234 5698 7654 32"))
        self.assertFalse(iban_valid("GB00 WEST 1234 5698 7654 32"))
        # Canada SIN
        self.assertTrue(canadian_sin_valid("046-454-286") is False)  # starts with 0 -> invalid
        self.assertTrue(canadian_sin_valid("130-692-544"))
        self.assertFalse(canadian_sin_valid("130-692-545"))
        # Saudi National ID / Iqama
        self.assertTrue(saudi_id_valid("1000000008"))
        self.assertFalse(saudi_id_valid("1000000009"))
        self.assertFalse(saudi_id_valid("3000000006"))
        # India Aadhaar (Verhoeff D5)
        self.assertTrue(aadhaar_verhoeff_valid("234123412346"))
        self.assertFalse(aadhaar_verhoeff_valid("234123412347"))
        self.assertFalse(aadhaar_verhoeff_valid("134123412345"))  # starts with 1
        # Brazil CPF & CNPJ (Mod-11)
        self.assertTrue(brazil_cpf_valid("529.982.247-25"))
        self.assertFalse(brazil_cpf_valid("529.982.247-26"))
        self.assertTrue(brazil_cnpj_valid("11.222.333/0001-81"))
        self.assertFalse(brazil_cnpj_valid("11.222.333/0001-82"))
        # France NIR (Mod-97), Netherlands BSN (11-proef), Spain DNI/NIE (Mod-23), Germany Steuer-ID
        self.assertTrue(french_nir_valid("1 85 05 78 006 084 91"))
        self.assertFalse(french_nir_valid("1 85 05 78 006 084 37"))
        self.assertTrue(dutch_bsn_valid("111222333"))
        self.assertFalse(dutch_bsn_valid("111222334"))
        self.assertTrue(spanish_dni_nie_valid("12345678Z"))
        self.assertFalse(spanish_dni_nie_valid("12345678A"))
        self.assertTrue(german_steuer_id_valid("86095742719"))
        self.assertFalse(german_steuer_id_valid("86095742710"))

    def test_auto_locale_detection_across_global_regions(self) -> None:
        samples = [
            ("eu", "Rechnung EUR € Steuer-ID 86095742719 DNI 12345678Z FR NIR 1 85 05 78 006 084 91", ["86095742719", "12345678Z", "1 85 05 78 006 084 91"]),
            ("mena", "فاتورة AED Emirates ID 784-1990-1234567-1 Saudi ID 1000000008", ["784-1990-1234567-1", "1000000008"]),
            ("india", "Salary ₹ 120000 INR Aadhaar 2341 2341 2346 PAN ABCDE1234F", ["2341 2341 2346", "ABCDE1234F"]),
            ("latam", "Pagamento R$ 4500 BRL CPF 529.982.247-25 CNPJ 11.222.333/0001-81", ["529.982.247-25", "11.222.333/0001-81"]),
            ("north-america", "W-2 Statement USD 95000 SSN 123-45-6789 SIN 130-692-544", ["123-45-6789", "130-692-544"]),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = ShieldConfig(locales=["auto"])
            for expected_loc, content, secrets in samples:
                self.assertIn(expected_loc, auto_detect_locales(content))
                p = root / f"{expected_loc}.txt"
                p.write_text(content, encoding="utf-8")
                res = sanitize_file(p, root / ".sanitized", cfg, None, PseudonymVault(root / ".pii-vault.json"))
                md = res.markdown_path.read_text(encoding="utf-8")
                self.assertIn(f'"{expected_loc}"', md)
                self.assertIn("auto_detected_locales:", md)
                for secret in secrets:
                    self.assertNotIn(secret, md)

    def test_consistent_pseudonymization_and_custom_terms(self) -> None:
        cfg = ShieldConfig(
            locales=["global", "israel"],
            custom_terms={"PERSON": ["Jane Doe"], "EMPLOYER": ["Acme Cloud"]},
        )
        det = PIIDetector(cfg)
        vault = PseudonymVault()
        text = "Jane Doe works at Acme Cloud. ID: 123456782, acct 10-999-11223, email jane@example.com. Again Jane Doe -> 10-999-11223."
        masked, counts = vault.mask_text(text, det)

        self.assertNotIn("Jane Doe", masked)
        self.assertNotIn("123456782", masked)
        self.assertNotIn("10-999-11223", masked)
        self.assertNotIn("jane@example.com", masked)
        self.assertEqual(masked.count("[PERSON_01]"), 2)
        self.assertEqual(masked.count("[ACCT_01]"), 2)
        self.assertEqual(counts["ID"], 1)
        self.assertEqual(vault.unmask_text(masked), text)

    def test_xlsx_stdlib_cdr_destroys_hidden_metadata_and_keeps_math(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xlsx = root / "bank.xlsx"
            rows = [
                ["Date", "Account Number", "", "Description", "Debit", "Balance"],
                ["2026-12-01", "10-999-11223", "", "Groceries", "1250.50", "15000.00"],
                ["2026-12-02", "10-999-11223", "", "Transfer to jane@example.com", "500.00", "14500.00"],
            ]
            _build_synthetic_xlsx(xlsx, rows)
            cfg = ShieldConfig(locales=["global", "israel"])
            res = sanitize_file(xlsx, root / ".sanitized", cfg, PIIDetector(cfg), PseudonymVault(root / ".pii-vault.json"))
            md = res.markdown_path.read_text(encoding="utf-8")

            self.assertNotIn("10-999-11223", md)
            self.assertNotIn("jane@example.com", md)
            self.assertNotIn("SECRET_AUTHOR_PII", md)  # CDR stripped hidden XML metadata!
            self.assertIn("1250.50", md)
            self.assertIn("1750.5", md)  # Lossless numeric checksum!
            self.assertIn("[ACCT_01]", md)
            self.assertEqual(res.companion_csv_paths, [])

    def test_large_table_splits_into_summary_md_and_clean_csv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            csv_in = root / "big_bank.csv"
            lines = ["Date,Account Number,Description,Debit,Balance"]
            for i in range(1, 121):
                lines.append(f"2026-11-{(i % 28) + 1:02d},10-999-11223,Merchant {i} ID 123456782,100.00,{20000 - i * 100:.2f}")
            csv_in.write_text("\n".join(lines) + "\n", encoding="utf-8")

            cfg = ShieldConfig(locales=["global", "israel"], large_table_row_threshold=80, sample_rows=5)
            res = sanitize_file(csv_in, root / ".sanitized", cfg, PIIDetector(cfg), PseudonymVault(root / ".pii-vault.json"))

            self.assertEqual(len(res.companion_csv_paths), 1)
            self.assertGreater(res.token_savings_pct, 75.0)
            md = res.markdown_path.read_text(encoding="utf-8")
            clean_csv = res.companion_csv_paths[0].read_text(encoding="utf-8")
            self.assertNotIn("123456782", md)
            self.assertNotIn("123456782", clean_csv)
            self.assertIn("12000.0", md)  # 120 * 100.00 exact checksum!

    def test_antigravity_pre_invocation_blocks_pii_and_passes_clean(self) -> None:
        hook = REPO_ROOT / "adapters" / "antigravity" / "hooks" / "pre_invocation_guard.py"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "privacy-shield.json").write_text(json.dumps({"locales": ["global", "israel"]}), encoding="utf-8")

            # 1. Raw PII prompt -> MUST terminate before model call
            payload = {"invocationNum": 0, "workspacePaths": [str(ws)], "lastUserInput": "My ID is 123456782"}
            proc = subprocess.run([sys.executable, str(hook)], input=json.dumps(payload), capture_output=True, text=True, check=True)
            out = json.loads(proc.stdout)
            self.assertEqual(out.get("terminationBehavior"), "terminate")

            # 2. Clean prompt -> allowed
            payload_ok = {"invocationNum": 0, "workspacePaths": [str(ws)], "lastUserInput": "Analyze .sanitized/budget.sanitized.md"}
            proc_ok = subprocess.run([sys.executable, str(hook)], input=json.dumps(payload_ok), capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(proc_ok.stdout), {})

    def test_antigravity_pre_tool_redirects_raw_and_blocks_vault(self) -> None:
        hook = REPO_ROOT / "adapters" / "antigravity" / "hooks" / "pre_tool_redirector.py"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "privacy-shield.json").write_text(json.dumps({"locales": ["global", "israel"]}), encoding="utf-8")
            raw_dir = ws / "private-inbox"
            raw_dir.mkdir()
            raw_file = raw_dir / "payslip.txt"
            raw_file.write_text("ID: 123456782 | Salary: 20000", encoding="utf-8")

            # 1. read_file on private-inbox/ -> transparently sanitized & overwritten!
            ev_read = {
                "workspacePaths": [str(ws)],
                "toolCall": {"id": "1", "name": "read_file", "args": {"Path": str(raw_file)}},
            }
            proc = subprocess.run([sys.executable, str(hook)], input=json.dumps(ev_read), capture_output=True, text=True, check=True)
            out = json.loads(proc.stdout)
            self.assertEqual(out["decision"], "allow")
            redirected = Path(out["overwrite"]["Path"])
            self.assertTrue(redirected.is_file())
            self.assertNotIn("123456782", redirected.read_text(encoding="utf-8"))

            # 2. read_file on .pii-vault.json -> HARD DENY
            ev_vault = {
                "workspacePaths": [str(ws)],
                "toolCall": {"id": "2", "name": "read_file", "args": {"Path": str(ws / ".pii-vault.json")}},
            }
            proc_v = subprocess.run([sys.executable, str(hook)], input=json.dumps(ev_vault), capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(proc_v.stdout)["decision"], "deny")

            # 3. run_command trying to cat private-inbox -> HARD DENY
            ev_sh = {
                "workspacePaths": [str(ws)],
                "toolCall": {"id": "3", "name": "run_command", "args": {"CommandLine": "cat private-inbox/payslip.txt"}},
            }
            proc_s = subprocess.run([sys.executable, str(hook)], input=json.dumps(ev_sh), capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(proc_s.stdout)["decision"], "deny")

            # 4. Fail-closed on unsupported PNG image inside private-inbox/
            png = raw_dir / "screen.png"
            png.write_bytes(b"\x89PNG\r\n\x1a\n")
            ev_png = {
                "workspacePaths": [str(ws)],
                "toolCall": {"id": "4", "name": "read_file", "args": {"Path": str(png)}},
            }
            proc_p = subprocess.run([sys.executable, str(hook)], input=json.dumps(ev_png), capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(proc_p.stdout)["decision"], "deny")

    def test_universal_mcp_server_stdio(self) -> None:
        server = REPO_ROOT / "adapters" / "mcp" / "server.py"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            raw = ws / "note.txt"
            raw.write_text("Contact: jane@example.com | ID: 123456782 | Total: 5400 NIS", encoding="utf-8")
            requests = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "sanitize_file", "arguments": {"file_path": str(raw), "locales": ["global", "israel"]}},
                        }
                    ),
                ]
            ) + "\n"
            env = {"PATH": "", "PRIVACY_SHIELD_WORKSPACE": str(ws)}
            proc = subprocess.run([sys.executable, str(server)], input=requests, capture_output=True, text=True, env=env, check=True)
            responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
            self.assertEqual(len(responses), 3)
            self.assertEqual(len(responses[1]["result"]["tools"]), 3)
            sanitized_md = responses[2]["result"]["content"][0]["text"]
            self.assertNotIn("123456782", sanitized_md)
            self.assertNotIn("jane@example.com", sanitized_md)
            self.assertIn("5400 NIS", sanitized_md)

    def test_stacked_banner_xlsx_masks_policy_numbers_and_bidi_quality_gate(self) -> None:
        from privacy_shield.parsers import _strip_bidi, _text_quality_ratio

        # 1. Garbled custom-font PDF text fails quality threshold (< 0.35)
        garbled = "* )! \"! # & ' ' ( & ##%* # #' ! &' & + $ * # ) , ! +, $ ) !"
        self.assertLess(_text_quality_ratio(garbled), 0.35)
        self.assertGreater(_text_quality_ratio(_strip_bidi("\u202bלכבוד:\u202c 1-123456782-1 50,000")), 0.6)

        # 2. Multi-banner stacked XLSX (like Har HaBituach) dynamically catches policy number column
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xlsx = root / "stacked.xlsx"
            rows = [
                ["", "Insurance Report", "", "30/12/2026"],
                ["תעודת זהות", "חברה", "פרמיה", "מספר פוליסה"],
                ["123456782", "Demo Ins", "250.00", "987654321"],
            ]
            _build_synthetic_xlsx(xlsx, rows)
            cfg = ShieldConfig(locales=["auto"])
            res = sanitize_file(xlsx, root / ".sanitized", cfg, None, PseudonymVault(root / ".pii-vault.json"))
            md = res.markdown_path.read_text(encoding="utf-8")
            self.assertNotIn("123456782", md)
            self.assertNotIn("987654321", md)
            self.assertIn("[REF_01]", md)
            self.assertIn("250.00", md)

    def test_xlsx_serial_date_decoding_and_hebrew_counterparty_masking(self) -> None:
        from privacy_shield.parsers import _format_excel_serial_date

        # Excel serial 46366 -> 2026-12-10
        self.assertEqual(_format_excel_serial_date("46366.0"), "2026-12-10")
        self.assertEqual(_format_excel_serial_date("46385"), "2026-12-29")

        # Test styles.xml date decoding inside a real stdlib .xlsx + לטובת & מזהה masking
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xlsx = root / "dated_bank.xlsx"
            rows = [
                ["תאריך", "הפעולה", "פרטים", "חובה", "לטובת", "עבור"],
                ["46366", "חברת ביטוח לדוגמה", "לטובת: משה שחר עבור: קניות", "1250.00", "דוד כהן", "יוסי לוי           מזהה 000000001"],
            ]
            _build_synthetic_xlsx(xlsx, rows)
            # Inject minimal xl/styles.xml marking style index 1 as built-in date format 14 & tag A2 with s="1"
            with zipfile.ZipFile(xlsx, "r") as zin:
                items = {name: zin.read(name) for name in zin.namelist()}
            sheet = items["xl/worksheets/sheet1.xml"].decode("utf-8").replace('<c r="A2">', '<c r="A2" s="1">')
            items["xl/worksheets/sheet1.xml"] = sheet.encode("utf-8")
            items["xl/styles.xml"] = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs>'
                "</styleSheet>"
            ).encode("utf-8")
            with zipfile.ZipFile(xlsx, "w", zipfile.ZIP_DEFLATED) as zout:
                for k, v in items.items():
                    zout.writestr(k, v)

            cfg = ShieldConfig(locales=["auto"])
            res = sanitize_file(xlsx, root / ".sanitized", cfg, None, PseudonymVault(root / ".pii-vault.json"))
            md = res.markdown_path.read_text(encoding="utf-8")
            self.assertIn("2026-12-10", md)
            self.assertNotIn("46366", md)
            self.assertNotIn("דוד כהן", md)
            self.assertNotIn("יוסי לוי", md)
            self.assertNotIn("משה שחר", md)
            self.assertIn("עבור: קניות", md)  # Payment memo preserved while recipient name is masked!
            self.assertIn("[PERSON_01]", md)
            self.assertIn("1250.00", md)

    def test_offline_ocr_fallback_for_garbled_pdf_and_screenshot(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_pdf = root / "custom_font_payslip.pdf"
            fake_pdf.write_bytes(b"%PDF-1.4\n%fake\n")

            def fake_which(cmd: str) -> str | None:
                return f"/usr/bin/{cmd}" if cmd in {"pdftotext", "pdftoppm", "tesseract"} else None

            def fake_run(cmd: list[str], **kwargs):
                exe = cmd[0]
                if exe == "pdftotext":
                    # Simulate garbled custom-font payroll PDF output (<35% alnum)
                    return subprocess.CompletedProcess(cmd, 0, stdout="* )! # & ' ( ##%* ! &' + $ *", stderr="")
                if exe == "tesseract" and "--list-langs" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="List of available languages:\neng\nheb\n", stderr="")
                if exe == "pdftoppm":
                    # Create a synthetic rendered PNG page in the temp dir passed as prefix
                    prefix = Path(cmd[-1])
                    (prefix.parent / f"{prefix.name}-1.png").write_bytes(b"\x89PNG\r\n\x1a\n")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if exe == "tesseract":
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=(
                            "תלוש שכר 09/2026\n"
                            "לכבוד: משה כהן\n"
                            "דוד לוי 99001122 נטו לתשלום 15,000\n"
                            "670 פרטי חשבון הבנק\n"
                            "חברה לדוגמה בעמ 54321\n"
                            "מספר זהות 12345678\n"
                            "הסוכן שלך: יוסי ישראלי © טלפון:\n"
                            "שכר נטו: 15,000 ₪\n"
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

            cfg = ShieldConfig(locales=["auto"])
            with patch("privacy_shield.parsers.shutil.which", side_effect=fake_which), patch(
                "privacy_shield.parsers.subprocess.run", side_effect=fake_run
            ):
                res = sanitize_file(fake_pdf, root / ".sanitized", cfg, None, PseudonymVault(root / ".pii-vault.json"))
                md = res.markdown_path.read_text(encoding="utf-8")
                self.assertNotIn("12345678", md)  # Even OCR-dropped 8-digit labeled ID is masked!
                self.assertNotIn("99001122", md)  # Employee number masked!
                self.assertNotIn("54321", md)     # Next-line bank account masked!
                self.assertNotIn("משה כהן", md)
                self.assertNotIn("דוד לוי", md)
                self.assertNotIn("יוסי ישראלי", md)
                self.assertIn("15,000", md)
                self.assertIn("extraction_mode: ocr_verified", md)
                self.assertIn("[ID_01]", md)
                self.assertIn("[ACCT_01]", md)
                self.assertIn("[PERSON_01]", md)

            # Without tesseract installed, PNG screenshot MUST fail closed with clear install guidance
            fake_png = root / "shot.png"
            fake_png.write_bytes(b"\x89PNG\r\n\x1a\n")
            with patch("privacy_shield.parsers.shutil.which", return_value=None):
                with self.assertRaises(RuntimeError) as ctx:
                    sanitize_file(fake_png, root / ".sanitized", cfg, None, PseudonymVault(root / ".pii-vault.json"))
                self.assertIn("tesseract", str(ctx.exception).lower())

    def test_installed_antigravity_plugin_hooks_end_to_end(self) -> None:
        """Install plugin into an isolated workspace via install.sh and verify BOTH installed hooks work standalone."""
        installer = REPO_ROOT / "scripts" / "install.sh"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            subprocess.run(["bash", str(installer), "--tool", "antigravity", "--target", str(ws)], check=True, capture_output=True, text=True)
            plugin_dir = ws / ".agents" / "plugins" / "privacy-shield"
            self.assertTrue((plugin_dir / "plugin.json").is_file())
            self.assertTrue((ws / "privacy-shield.json").is_file())

            # Test installed PreInvocation hook (runs from plugin_dir/hooks/ outside source repo!)
            pre_inv = plugin_dir / "hooks" / "pre_invocation_guard.py"
            proc_block = subprocess.run(
                [sys.executable, str(pre_inv)],
                input=json.dumps({"invocationNum": 0, "workspacePaths": [str(ws)], "lastUserInput": "Check SSN 123-45-6789 USD"}),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(json.loads(proc_block.stdout).get("terminationBehavior"), "terminate")

            # Test installed PreToolUse hook transparently sanitizes private-inbox/ file
            raw = ws / "private-inbox" / "bill.txt"
            raw.write_text("Email: alice@example.com | Total: 500 EUR", encoding="utf-8")
            pre_tool = plugin_dir / "hooks" / "pre_tool_redirector.py"
            proc_redir = subprocess.run(
                [sys.executable, str(pre_tool)],
                input=json.dumps({"workspacePaths": [str(ws)], "toolCall": {"id": "1", "name": "read_file", "args": {"Path": str(raw)}}}),
                capture_output=True,
                text=True,
                check=True,
            )
            out = json.loads(proc_redir.stdout)
            self.assertEqual(out["decision"], "allow")
            redir_path = Path(out["overwrite"]["Path"])
            self.assertTrue(redir_path.is_file())
            self.assertNotIn("alice@example.com", redir_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
