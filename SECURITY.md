# Security Policy

## Core Security Guarantees

Privacy Shield is designed around four non-negotiable guarantees:

1. **100% Offline Execution:** No network requests are ever made by Privacy Shield core, hooks, or the MCP server.
2. **Fail-Closed Hooks:** Unhandled hook exceptions, unreadable custom-font PDFs without local OCR, and unsupported binary media explicitly emit `deny` / `terminate` rather than silently passing raw files to a cloud LLM.
3. **Content Disarm & Reconstruction (CDR):** Fresh flat Markdown outputs strip hidden Excel XML metadata (`docProps`), hidden sheets, PDF annotations, and image EXIF headers.
4. **Vault Isolation:** `.pii-vault.json` stays local (`chmod 600`), is gitignored, and is blocked from AI tool access.

## Reporting a Vulnerability or PII Bypass

If you discover a PII detection bypass, a hook fail-open edge case, or any security issue:

- **Please do NOT open a public issue with real sensitive samples.**
- Email **kasem.alem@gmail.com** (or open a private **GitHub Security Advisory** on this repository) with a **synthetic** reproduction case.
- We will acknowledge reports promptly and ship a regression test with the fix.
