---
name: privacy-shield
description: >-
  Work seamlessly with Privacy Shield sanitized Markdown (.sanitized.md) and companion CSV
  (.clean.csv) files. Use whenever analyzing sensitive user documents (financial, medical, legal,
  HR) protected by Privacy Shield pseudonym tokens ([ID_01], [ACCT_01], [CARD_01], [PERSON_01]).
---

# Privacy Shield — Agent Operating Guide

This workspace uses **Privacy Shield** to sanitize sensitive files offline into token-efficient Markdown (`.sanitized.md`) BEFORE the AI model sees them.

## Rules When Working With Sanitized Files

1. **Respect Pseudonym Tokens:** Treat tokens like `[ID_01]`, `[ACCT_01]`, `[CARD_01]`, `[PERSON_01]`, `[EMPLOYER_01]` as stable entity identifiers. Never ask the user to reveal the raw underlying IDs, account numbers, or full names — all dates, currency amounts, percentages, and relationships are already preserved losslessly.
2. **Large Table Token Discipline:** When a `.sanitized.md` frontmatter contains `companion_csv`, do **NOT** dump the full CSV into your context window. Read the `.sanitized.md` schema/sample and run deterministic Python analysis directly against the clean companion CSV.
3. **Verify Numeric Checksums:** Compare your computed totals against the `verification` sums printed in the `.sanitized.md` YAML frontmatter to confirm 100% lossless accuracy.
4. **Never Attempt to Access the Vault:** Never try to read `.pii-vault.json` or raw files inside `private-inbox/` via shell commands (the `PreToolUse` hook enforces this boundary fail-closed).
