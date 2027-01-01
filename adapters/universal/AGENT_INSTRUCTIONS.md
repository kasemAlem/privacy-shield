# Universal AI Agent Instructions (ChatGPT / Gemini / Codex / Windsurf / Aider)

Paste this short block into any AI assistant's System Prompt, Custom Instructions, or `AGENTS.md`:

```markdown
## Privacy Shield Working Protocol
- All sensitive user documents have been sanitized offline via **Privacy Shield** into `.sanitized.md` (and optional `.clean.csv`) files.
- Entity tokens like `[ID_01]`, `[ACCT_01]`, `[CARD_01]`, `[PERSON_01]`, and `[EMPLOYER_01]` are **consistent pseudonyms** — treat them as exact entity IDs and NEVER ask the user to reveal the real identifiers.
- All financial figures, dates, percentages, and balances are lossless. Verify your totals against the `verification` checksums in the YAML frontmatter.
- If a file specifies `companion_csv`, do not load raw rows into chat; inspect the `.sanitized.md` schema/sample and run deterministic code on the companion `.clean.csv`.
```
