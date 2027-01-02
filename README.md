# security-skill

Mandatory security gate for coding agents that selects applicable security rules for each code change, drafts deterministic batches (up to 25 rules per batch), and tracks implementation with verified evidence.
Works with Antigravity, Claude Code, Codex, Cursor, Copilot, and Gemini CLI.

## Requirements

- Node.js 18+ (zero external dependencies)

## Install

Install into `.agents/skills/security-skill` (the folder name must be `security-skill`). Choose one:

```bash
git submodule add https://github.com/RASWIN17/security-skill.git .agents/skills/security-skill
```

or:

```bash
npx degit RASWIN17/security-skill .agents/skills/security-skill
```

Then initialize your repository from the project root:

```bash
node .agents/skills/security-skill/scripts/engine.mjs init
```

## How it works

1. **Gate:** Classify whether the task is security-relevant before editing code or config.
2. **Select:** Walk `categories.md` with a threat sketch and companion checks to build `.security/selection.json`.
3. **Batches:** Run the deterministic engine to filter by tier and CI/IaC profile and write `.security/BATCH_1..N.md`.
4. **Evidence:** Implement one batch at a time, record `DONE`, `ALREADY_MET`, or `NOT_APPLICABLE` with file/search proofs, and validate via `engine.mjs record`.
5. **Test:** Run `TestEngine.mjs` to create `TEST_1..M.md` and `TEST_STATUS.md`, execute each test (up to 3 attempts), and record `VERIFIED`, `FAILED`, or `BLOCKED` via `TestEngine.mjs record`.
6. **Cleanup:** Report outcomes, automatically remove run files via `engine.mjs clean --keep-batch-status --keep-test-status` (keeping `.security/profile.json`), and ask which of `.security/BATCH_STATUS.md` and `.security/TEST_STATUS.md` to keep.

## Files it creates

Nothing is committed automatically by the agent.

| Path | Writer | Kept on clean? |
|---|---|---|
| `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` block | `init` | yes |
| `.gitignore` (`.security/*` rules) | `init` | yes |
| `.security/profile.json` | agent (after asking the user) | **yes** |
| `.security/selection.json` | agent | no |
| `.security/manifest.json` | engine | no |
| `.security/BATCH_STATUS.md` | engine only | no, unless `--keep-batch-status` |
| `.security/BATCH_1.md … BATCH_N.md` | engine; agent fills Status/Evidence/Note | no |
| `.security/test-manifest.json` | `TestEngine` | no |
| `.security/TEST_STATUS.md` | `TestEngine` only | no, unless `--keep-test-status` |
| `.security/TEST_1.md … TEST_M.md` | `TestEngine`; agent fills Status/Attempts/Evidence/Note | no |

## Maintainers

To update the rule set:

1. Edit `SECURITY_RULES.txt`.
2. Regenerate `SECURITY_RULES_JSON.json`:

```bash
node scripts/build-rules.mjs
```

3. Validate and refresh `categories.md`:

```bash
node scripts/engine.mjs index --strict
```

## License

This repository uses **split licensing**:

- **Code & tooling** (`scripts/`, `SKILL.md`, and other original repository files): **MIT** — see [LICENSE](LICENSE).
- **Security rules & category index** (`SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, `categories.md`): **CC BY-SA 4.0** — see [LICENSE-RULES](LICENSE-RULES) and [NOTICE.md](NOTICE.md).

Using `security-skill` on your own project does **not** place your application code under CC BY-SA 4.0; ShareAlike applies only if you redistribute or adapt the rule files themselves.

### Attribution & Non-Endorsement

The rule dataset is adapted from five OWASP Foundation open-source works (OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications 2026, OWASP Top 10:2025, OWASP ASVS 5.0.0, and OWASP AISVS) — full copyright notices, source links, licenses, and a summary of modifications are listed in [NOTICE.md](NOTICE.md).

**Independent project:** `security-skill` is not affiliated with, sponsored by, or endorsed by the OWASP Foundation, Inc. `OWASP` is a registered trademark of the OWASP Foundation, Inc.
