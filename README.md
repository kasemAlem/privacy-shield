# 🛡️ Privacy Shield — Offline PII Masking & Markdown CDR for Any AI Agent

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Core Dependencies](https://img.shields.io/badge/Core%20Dependencies-Zero%20(Stdlib)-10B981)](#why-privacy-shield)
[![Works With Any AI Agent](https://img.shields.io/badge/AI%20Agents-Antigravity%20%7C%20Claude%20%7C%20Cursor%20%7C%20MCP%20%7C%20CLI-6366F1)](#multi-agent-setup)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Hide sensitive data *before* any AI model sees it — and cut document token usage by 70%–95% at the same time.**

**Privacy Shield** is a lightweight, 100% offline, agent-agnostic middleware that intercepts sensitive local files (**Excel `.xlsx`, CSV, TXT, JSON, text-PDF**) and raw prompts, replaces PII with **consistent, math-safe pseudonyms** (`[ID_01]`, `[ACCT_01]`, `[CARD_01]`, `[PERSON_01]`), and reconstructs a clean, token-compressed **Markdown (`.sanitized.md`)** output — **before a single byte ever reaches a cloud LLM.**

---

## ✨ Why Privacy Shield?

Most privacy scripts either force heavy Docker/NLP installs, destroy financial math with `[REDACTED]`, or try to redact Excel/PDF files in place (leaving hidden XML metadata or selectable text underneath black boxes).

| Capability | Naive In-Place Redaction | Privacy Shield (Adaptive Markdown CDR) |
| :--- | :--- | :--- |
| **Hidden Metadata & XML Leaks** | ❌ Excel `docProps`, hidden sheets & PDF text layers can leak | ✅ **Content Disarm & Reconstruction (CDR):** fresh flat `.md` strips 100% of hidden metadata |
| **Token Cost** | ❌ Sparse 16-column Excel & PDF boilerplate waste tokens | ✅ **70%–95% fewer tokens** (empty columns stripped; large tables split to ~300-token `.md` + `.clean.csv`) |
| **Financial & Analytical Accuracy** | ❌ `[REDACTED]` merges accounts & breaks math | ✅ **Consistent pseudonyms** (`[CARD_01]` vs `[CARD_02]`) + pre-computed **lossless numeric checksums** |
| **Setup Weight** | ❌ 2–3 GB Docker + ML models | ✅ **Zero external dependencies** (pure Python stdlib parses TXT, JSON, CSV, and `.xlsx` natively!) |
| **Agent Compatibility** | ❌ Locked to one IDE | ✅ **Antigravity Plugin**, **Claude Code**, **Cursor**, **Universal MCP Server**, & **CLI** |
| **Hook Failure Safety** | ❌ Script crash fails open and leaks | ✅ **Explicit Fail-Closed Wrapper** (`deny`/`terminate` on any error or unsupported binary media) |

---

## 🏗️ How It Works

```mermaid
flowchart LR
    U["User drops raw files into private-inbox/"] --> H["Local Hook / MCP / CLI (100% Offline)"]
    H --> P["Zero-Dep Parser (XLSX, CSV, TXT, JSON, PDF)"]
    P --> D["Locale-Aware Detectors (Checksums & Custom Terms)"]
    D --> V["Consistent Pseudonymizer ([ID_01], [ACCT_01], [CARD_01])"]
    V -. "Local-only map (Blocked from AI)" .-> Vault[(".pii-vault.json (chmod 600)")]
    V --> R{"Row Count?"}
    R -- "Small/Med (<= 80 rows)" --> MD1["Clean .sanitized.md (Lossless + Checksums)"]
    R -- "Large (> 80 rows)" --> MD2["~300-token .sanitized.md + companion .clean.csv"]
    MD1 --> AI["Any AI Agent (Zero Raw PII + 70-95% Fewer Tokens)"]
    MD2 --> AI
```

### Before vs. After (Real Output Example)

**Raw Input (`sample_payslip.txt`):**
```text
Employee: Jane Doe | ID: 123456782 | Bank Account: 10-999-11223
Email: jane.doe@example.com | Gross: 24,500.00 | Net: 16,820.50
```

**Sanitized Output (`.sanitized/sample_payslip.sanitized.md`):**
```markdown
---
privacy_shield: v1
source_file: "sample_payslip.txt"
source_type: txt
extraction_mode: lossless
locales: ["global", "israel"]
masked_summary: {"ACCT": 1, "EMAIL": 1, "ID": 1, "PERSON": 1}
original_estimated_tokens: 95
sanitized_estimated_tokens: 58
token_savings_pct: 38.9
---

# Sanitized Document: `sample_payslip`

Employee: [PERSON_01] | ID: [ID_01] | Bank Account: [ACCT_01]
Email: [EMAIL_01] | Gross: 24,500.00 | Net: 16,820.50
```

---

## ⚡ 30-Second Quick Start

Requires only **Python 3.9+** (zero `pip install` needed for core TXT, CSV, JSON, and `.xlsx`!).

```bash
# 1. Clone the repository
git clone https://github.com/kasemAlem/privacy-shield.git
cd privacy-shield

# 2. Initialize your workspace (defaults to smart --locale auto + creates private-inbox/ & .sanitized/)
python3 -m privacy_shield init

# 3. Try it on the built-in synthetic examples (auto-detects regional pack locally!)
python3 -m privacy_shield sanitize examples/

# 4. Scan any text for PII across countries (auto-detects locale; exits 2 if PII detected)
python3 -m privacy_shield scan --text "Contact jane@example.com or ID 123456782 (NIS)" --fail-on-pii
```

---

## 🤖 Multi-Agent Setup (Works With Any AI Agent)

Use the 1-command installer or wire any adapter manually:

```bash
# Deploy directly into your target project workspace
./scripts/install.sh --tool antigravity --target /path/to/your-workspace
./scripts/install.sh --tool claude-code --target /path/to/your-workspace
./scripts/install.sh --tool cursor      --target /path/to/your-workspace
./scripts/install.sh --tool mcp         --target /path/to/your-workspace
```

### 1. Google Antigravity (Native Plugin — Transparent Auto-Redirect!)
Installs a complete Antigravity plugin into `<workspace>/.agents/plugins/privacy-shield/`:
- **`PreInvocation` Circuit Breaker:** Blocks accidental raw PII pastes or unscreened chat uploads **before** the cloud model is called (`terminationBehavior: "terminate"`).
- **`PreToolUse` Transparent Redirector:** Drop raw files into `private-inbox/` and simply tell Antigravity *"Analyze `private-inbox/statement.xlsx`"* — the hook intercepts `read_file`, sanitizes offline into `.sanitized/statement.sanitized.md`, and transparently rewrites the tool's `Path` via `overwrite`!
- **Vault Lock:** Blocks `read_file` and `run_command` from ever accessing `.pii-vault.json` or raw inbox files directly.

### 2. Universal MCP Server (Claude Desktop, Windsurf, Cline, Zed, OpenCode, Antigravity)
Zero-dependency JSON-RPC 2.0 stdio server at [`adapters/mcp/server.py`](adapters/mcp/server.py):
```json
{
  "mcpServers": {
    "privacy-shield": {
      "command": "python3",
      "args": ["/absolute/path/to/privacy-shield/adapters/mcp/server.py"],
      "env": {
        "PRIVACY_SHIELD_WORKSPACE": "/absolute/path/to/your-workspace"
      }
    }
  }
}
```
Exposes `sanitize_file`, `scan_text_pii`, and `list_sanitized` so **any MCP host** can analyze local documents without ever seeing raw PII.

### 3. Claude Code
Wire [`adapters/claude-code/settings.hooks.json`](adapters/claude-code/settings.hooks.json) into `.claude/settings.json` (`UserPromptSubmit` + `PreToolUse` hooks block raw reads/pastes with exit code `2` and auto-sanitize offline).

### 4. Cursor
Copy [`adapters/cursor/hooks.json`](adapters/cursor/hooks.json) and [`adapters/cursor/privacy-shield.mdc`](adapters/cursor/privacy-shield.mdc) into `.cursor/`.

### 5. ChatGPT / Gemini Web / Aider / Codex / Local LLMs
Run `python3 -m privacy_shield sanitize private-inbox/`, upload only `.sanitized/*.sanitized.md`, and paste [`adapters/universal/AGENT_INSTRUCTIONS.md`](adapters/universal/AGENT_INSTRUCTIONS.md) into Custom Instructions.

---

## 🌍 Global Coverage Matrix & Smart Auto-Locale (`--locale auto`)

To prevent cross-country numeric collisions (e.g., 9–11 digit IDs colliding with invoice numbers across countries), Privacy Shield uses a **3-tier global architecture** with **`--locale auto` enabled by default**:

- **How `--locale auto` works:** Locally inspects Unicode scripts (Arabic, Hebrew, Devanagari), currency symbols (`€`, `£`, `₹`, `R$`, `₪`), IBAN country prefixes (`DE`, `FR`, `SA`, `AE`, `IL`, etc.), and phone prefixes to automatically activate the matching checksum-verified regional pack — and logs `auto_detected_locales: [...]` transparently in the `.sanitized.md` frontmatter.

| Pack (`locales/`) | Regions Covered | Mathematically Checksummed & Verified Detectors |
| :--- | :--- | :--- |
| `global` *(always on)* | **Worldwide (80+ IBAN nations)** | Credit/Debit Cards (**Luhn**), IBAN (**ISO 13616 Mod-97**), Emails, `+CC` Intl Phones, IPv4, AWS/GitHub/OpenAI/Stripe/JWT Secrets |
| `eu` | **EU & UK** (DE, FR, ES, IT, NL, UK) | Germany Steuer-ID (**ISO 7064 Mod 11,10**), France NIR/INSEE (**Mod-97**), Spain DNI/NIE (**Mod-23**), Netherlands BSN (**11-proef**), Italy Codice Fiscale, UK NINO, multilingual EU headers |
| `north-america` | **USA & Canada** | US SSN, US EIN, Canada SIN (**Luhn**), NA Phones, payroll/routing headers |
| `mena` | **UAE, Saudi Arabia & MENA** | UAE Emirates ID (`784-YYYY-NNNNNNN-C`), Saudi National ID & Iqama (**Luhn**), Gulf/MENA phones, Arabic financial headers |
| `india` | **India** | 12-digit Aadhaar (**Verhoeff D5 checksum**), PAN Card, IFSC Bank Code, Indian Mobile |
| `latam` | **Brazil & Mexico** | Brazil CPF (**dual Mod-11**), Brazil CNPJ (**dual Mod-11**), Mexico CURP, PT/ES banking headers |
| `israel` | **Israel** | `Teudat Zehut` (**9-digit Luhn**), Bank-Branch-Account (`XX-XXX-XXXXX`), IL Phones, Hebrew/Arabic headers |

> **Honest Boundary on Free-Text Human Names & Street Addresses:** Regex + checksums accurately catch structured IDs, bank accounts, cards, emails, phones, and labeled columns across countries. For **unlabeled human names or street addresses in arbitrary free text**, add your own names in `custom_terms` inside `privacy-shield.json` (100% deterministic, zero dependencies), or enable the Phase-2 optional local multilingual NER adapter (GLiNER / Microsoft Presidio).

```json
{
  "locales": ["auto"],
  "custom_terms": {
    "PERSON": ["Jane Doe", "John Doe"],
    "EMPLOYER": ["Acme Corp"]
  }
}
```
Want to contribute another country pack (`apac.json`, `africa.json`, `nordics.json`)? Drop a JSON file into `locales/` — zero Python changes needed unless adding a new checksum algorithm!

---

## 🧪 Run the Test Suite

```bash
python3 -m unittest discover -s tests -v
```

---

## 🗺️ Roadmap

- [x] **Phase 1 (Complete):** Zero-dependency core engine (`TXT`, `CSV`, `JSON`, native stdlib `.xlsx` with `xl/styles.xml` ISO date decoding & stacked-header detection, lossless text-`PDF`), Adaptive Markdown-First CDR + large-table `.clean.csv` split, consistent pseudonym vault, **Global Tier-2 checksummed packs (`global`, `eu`, `north-america`, `mena`, `india`, `latam`, `israel`) + `--locale auto`**, Antigravity Plugin (`PreInvocation` + `PreToolUse` `overwrite`), Claude Code, Cursor, & Universal MCP Server.
- [x] **Phase 2a (Complete):** Automatic offline OCR fallback (`pdftoppm` + `tesseract` with auto-detected language packs) for scanned/custom-font PDFs and screenshots, with strict fail-closed quality gating.
- [ ] **Phase 2b:** Optional EXIF-stripped black-box image redactor (`Pillow`) + optional local multilingual NER adapter (`GLiNER` / `Presidio`) for unlabeled free-text names & addresses.
- [ ] **Phase 3:** APAC/Nordics/Africa packs + Antigravity Marketplace publishing.

---

## 🔒 Security Model & Honest Boundaries

- **100% Local Processing:** Privacy Shield never makes network requests. Your `.pii-vault.json` stays on your disk with `0600` permissions and is blocked from AI tool access.
- **Fail-Closed Design:** Unsupported binary formats (like un-OCR'd PNG screenshots) and hook runtime errors explicitly return `deny` / `terminate` rather than silently leaking raw files.
- **Important Note:** If you paste raw PII directly into a third-party web UI *without* a pre-invocation hook, Privacy Shield cannot retroactively erase cloud logs — always sanitize locally or use the `private-inbox/` workflow.

---

## 🤝 Contributing, Community & Contact

We welcome community contributions — especially new regional locale packs (`apac`, `nordics`, `africa`), new agent adapters, and parser improvements!

- **Feature Requests & Country Packs:** Open a GitHub Issue or start a thread in **GitHub Discussions** (see [CONTRIBUTING.md](CONTRIBUTING.md)).
- **Security & PII Bypass Reports:** See [SECURITY.md](SECURITY.md).
- **Direct Contact / Collaborations:** Kasem Alem — [kasem.alem@gmail.com](mailto:kasem.alem@gmail.com)
- **License:** [MIT](LICENSE)
