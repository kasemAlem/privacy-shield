# Contributing to Privacy Shield

Thank you for helping make AI agents safer, private-by-default, and cheaper to run!

## Quick Ways to Contribute

1. **Add a New Country / Regional Pack (`locales/<region>.json`)**
   - Drop a new JSON file into `locales/` (e.g. `apac.json`, `nordics.json`, `africa.json`).
   - Prefer **mathematically checksummed detectors** (or labeled prefix patterns) to keep false positives near zero.
   - Add synthetic test vectors (never real personal data!) in `tests/test_privacy_shield.py`.
2. **Add a New AI Agent Adapter (`adapters/<tool>/`)**
   - Wrap the zero-dependency core (`privacy_shield/`) with native hooks, rules, or MCP wiring.
   - Follow our **fail-closed rule**: hook runtime errors must always emit an explicit deny/terminate response rather than silently leaking raw files.
3. **Improve Document Parsers & Token Compression (`privacy_shield/parsers.py`, `markdown_renderer.py`)**
   - Keep the core engine **zero external dependencies (Python 3.9+ stdlib only)**. Optional dependencies (like `pypdf` or local `tesseract`) must degrade gracefully and fail closed when absent.

## Local Development & Testing

```bash
# Run the full zero-dependency test suite
python3 -m unittest discover -s tests -v

# Smoke-test CLI on synthetic examples
python3 -m privacy_shield sanitize examples/ --out /tmp/ps_out --vault /tmp/ps_vault.json
```

## Strict Privacy Rule for Pull Requests

- **NEVER commit real personal data** (real national IDs, real IBANs/account numbers, real bank exports, or real names).
- Use only synthetic checksum-valid test fixtures (such as `123456782`, `jane@example.com`, `10-999-11223`).

## Questions or Ideas?

- Open a **GitHub Discussion** or **Issue** for feature ideas, country pack requests, or questions.
- Reach the maintainer directly at **kasem.alem@gmail.com**.
