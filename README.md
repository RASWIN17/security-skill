<div align="center">

# security-skill

**A deterministic, evidence-backed security gate for AI coding agents.**

Selects only the security rules relevant to your change, batches them into manageable steps (max 25 rules/batch), requires `file:line` proof for every rule, and verifies fixes with automated tests.

![Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square&logo=node.js&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-2ea44f?style=flat-square)
![971 Rules](https://img.shields.io/badge/rules-971-0969da?style=flat-square)
![Code: MIT](https://img.shields.io/badge/code-MIT-blue?style=flat-square)
![Rules: CC BY-SA 4.0](https://img.shields.io/badge/rules-CC%20BY--SA%204.0-orange?style=flat-square)

Works with **Antigravity** · **Claude Code** · **Codex** · **Cursor** · **GitHub Copilot** · **Gemini CLI**

</div>

---

## Before vs. After Using `security-skill`

| Dimension | Without `security-skill` | With `security-skill` |
|---|---|---|
| **When security runs** | Only when you remember to ask — usually *after* shipping | Mandatory **Phase 0 gate** before editing code or config |
| **Rule selection** | Vague prompt like *"make this secure"*; misses edge cases | Walks **92 categories / 149 subcategories** with a threat sketch & companion checks |
| **Context window** | Dumps giant checklists; agent skims, forgets, or hallucinates | Loads **one batch at a time** (max 25 rules); engine blocks dumping raw rules |
| **Proof of work** | Agent claims *"All security best practices applied!"* | Every rule requires `DONE`, `ALREADY_MET`, or `NOT_APPLICABLE` with `file:line` or search proof |
| **Verification** | Untested fixes; security regressions slip through silently | `TestEngine.mjs` runs **automated tests** (up to 3 attempts) and records `VERIFIED`, `FAILED`, or `BLOCKED` |
| **CI / IaC & risk tier** | Over-engineers MVPs with enterprise controls (or ignores CI/IaC) | Filters deterministically by **tier (`L1` / `L2` / `L3`)** and detected **CI/IaC profile** |
| **Interrupted sessions** | Loses track of what was finished across long sessions | Resumes cleanly from `.security/` manifests and status tables |
| **Auditability** | Disappears into chat history | Produces structured `BATCH_STATUS.md` & `TEST_STATUS.md` reports, then cleans up |

### A real-world example: *"Add password login and a Stripe webhook"*

```text
BEFORE (typical coding agent)
  ✗ Writes login + webhook handler in one pass
  ✗ Forgets raw-body HMAC verification, replay window, or idempotency
  ✗ Uses generic error leaks or skips rate limits / cookie flags
  ✗ Replies: "Done! Added secure login and Stripe webhook."
  ✗ Zero proof, zero negative tests

AFTER (with security-skill)
  ✓ Gate:     YES — touches auth, inbound webhooks, secrets, DB
  ✓ Select:   Picks exact subcategories (auth, cookies, session, webhooks, errors...)
              + verifies companion categories aren't missed
  ✓ Batch:    Filters to your tier (L1/L2/L3) & CI/IaC profile → ≤25 rules/batch
  ✓ Evidence: Marks every rule DONE / ALREADY_MET / NOT_APPLICABLE
              with exact file:line or search match count (validated by engine.mjs)
  ✓ Test:     Generates TEST_1..M.md & runs negative/unit checks via TestEngine.mjs
  ✓ Report:   Shows VERIFIED / FAILED / BLOCKED + untested count, cleans up .security/
```

---

## How It Works

```mermaid
flowchart LR
    Gate["0. Gate"] --> Profile["1. Profile & Sketch"]
    Profile --> Select["2. Select & Verify"]
    Select --> Batch["3. Draft Batches (<=25)"]
    Batch --> Impl["4. Implement + Proof"]
    Impl --> Test["5. Test (<=3 tries)"]
    Test --> Clean["6. Report & Clean"]
```

| Phase | Step | What happens |
|---|---|---|
| **0** | **Gate** | Classifies whether the task is security-relevant before touching code or config. |
| **1–2** | **Profile & Sketch** | Checks existing run state, tier (`L1`/`L2`/`L3`), CI/IaC files, and maps assets, entry points, actors, data, and third parties. |
| **3–4** | **Select & Verify** | Walks `categories.md` top to bottom, applies companion checks, and double-checks every selected and rejected area. |
| **5** | **Draft Batches** | Writes `.security/selection.json`; `engine.mjs` deterministically filters rules and writes `BATCH_1..N.md` (max 25 rules each). |
| **6** | **Implement + Proof** | Works one batch at a time, recording `DONE`, `ALREADY_MET`, or `NOT_APPLICABLE` with proof, validated via `engine.mjs record`. |
| **7** | **Test** | `TestEngine.mjs` creates `TEST_1..M.md`, runs executable checks (up to 3 attempts), and records `VERIFIED`, `FAILED`, or `BLOCKED`. |
| **8** | **Report & Clean** | Summarizes outcomes, skipped rules, blockers, and untested rules; cleans run artifacts via `engine.mjs clean` (keeps `profile.json`). |

> **Why agents can't cheat the workflow:** `SKILL.md` forbids reading the raw rule files directly, and only `engine.mjs` / `TestEngine.mjs` may write manifests and status files. Every batch is validated before advancing.

---

## What's Inside

**971 curated security rules** · **5 pillars** · **12 parents** · **92 categories** · **149 subcategories** · **613 `TEST:` clauses** · **52 cross-references**

### Coverage by Pillar

| Pillar | Focus | Rules |
|---|---|---:|
| **A · Build** | Secure design, supply chain, CI/CD, IaC, AI coding assistants & review bots | 81 |
| **B · Application** | Encoding, injection, validation, memory, uploads, web/API, auth, sessions, OAuth, RBAC, payments | 346 |
| **C · Data and Platform** | Databases, RLS, privacy, object storage, TLS, cryptography, secrets, cloud, containers, runtime | 135 |
| **D · Operate** | Backups, ransomware recovery, audit logging, security alerting, observability privacy | 39 |
| **E · AI** | LLM security, RAG, agents, MCP, inter-agent trust, models, training data, GPU/TEE & edge AI | 370 |

### Right-Sized Security Tiers

| Tier | Best for | Rules added | Total active |
|---|---|---:|---:|
| **`L1`** | MVP / prototype — no real users' money or sensitive data yet | 385 | **385** |
| **`L2`** | Production SaaS — real users, real data, or payments | 442 | **827** |
| **`L3`** | Enterprise / regulated — SOC 2, PCI DSS, HIPAA, or similar | 144 | **971** |

*By scope tag:* `code` **758** · `ci` **107** · `infra` **106**

---

## Quick Start

**Requirements:** Node.js **18+** (zero external dependencies).

Install into `.agents/skills/security-skill` *(the folder name must be `security-skill`)*:

```bash
git submodule add https://github.com/RASWIN17/security-skill.git .agents/skills/security-skill
```

Or without submodules:

```bash
npx degit RASWIN17/security-skill .agents/skills/security-skill
```

Initialize from your project root:

```bash
node .agents/skills/security-skill/scripts/engine.mjs init
```

That sets up the agent instructions block (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) and `.gitignore` rules for `.security/*`. Next time you ask your coding agent to build or change code, the security gate triggers automatically.

---

## Files It Creates

Nothing is committed automatically by the agent.

| Path | Writer | Kept on `clean`? |
|---|---|---|
| `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` block | `engine.mjs init` | Yes |
| `.gitignore` (`.security/*` rules) | `engine.mjs init` | Yes |
| `.security/profile.json` | Agent (after asking you once) | **Yes** |
| `.security/selection.json` | Agent | No |
| `.security/manifest.json` | `engine.mjs` | No |
| `.security/BATCH_STATUS.md` | `engine.mjs` only | Only with `--keep-batch-status` |
| `.security/BATCH_1.md … BATCH_N.md` | `engine.mjs` (agent fills Status/Evidence/Note) | No |
| `.security/test-manifest.json` | `TestEngine.mjs` | No |
| `.security/TEST_STATUS.md` | `TestEngine.mjs` only | Only with `--keep-test-status` |
| `.security/TEST_1.md … TEST_M.md` | `TestEngine.mjs` (agent fills Status/Attempts/Evidence/Note) | No |

---

## Maintainers

To update the rule set:

1. Edit `SECURITY_RULES.txt` *(do not add free-form comment headers — the parser validates strict syntax)*.
2. Regenerate `SECURITY_RULES_JSON.json`:
   ```bash
   node scripts/build-rules.mjs
   ```
3. Validate and refresh `categories.md`:
   ```bash
   node scripts/engine.mjs index --strict
   ```

---

## License

This repository uses **split licensing**:

- **Code & tooling** (`scripts/`, `SKILL.md`, and other original repository files): **MIT** — see [LICENSE](LICENSE).
- **Security rules & category index** (`SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, `categories.md`): **CC BY-SA 4.0** — see [LICENSE-RULES](LICENSE-RULES) and [NOTICE.md](NOTICE.md).

Using `security-skill` on your own project does **not** place your application code under CC BY-SA 4.0; ShareAlike applies only if you redistribute or adapt the rule files themselves.

### Attribution & Non-Endorsement

The rule dataset is adapted from five OWASP Foundation open-source works (OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications 2026, OWASP Top 10:2025, OWASP ASVS 5.0.0, and OWASP AISVS) — full copyright notices, source links, licenses, and a summary of modifications are listed in [NOTICE.md](NOTICE.md).

**Independent project:** `security-skill` is not affiliated with, sponsored by, or endorsed by the OWASP Foundation, Inc. `OWASP` is a registered trademark of the OWASP Foundation, Inc.
