---
name: security-skill
description: Mandatory security gate for every code change. Classifies the request, selects the exact security categories and subcategories with reasons and evidence, generates batched security rules (max 25 per batch) with a deterministic engine, drives implementation batch by batch with recorded evidence, and verifies implemented rules in batched tests with TestEngine.mjs. Use before writing or modifying any code, config, CI, infrastructure, or dependency - especially auth, payments, APIs, databases, uploads, secrets, webhooks, AI/LLM/agent features.
---

# Security Skill

`ENGINE` = `node <SKILL_DIR>/scripts/engine.mjs`, `TEST_ENGINE` = `node <SKILL_DIR>/scripts/TestEngine.mjs`, run from the project root. `<SKILL_DIR>` is the folder containing this file (the exact path is in the AGENTS.md security block).

## Hard rules (apply in every phase)
1. Run the phases in order. Never skip, merge, or reorder them.
2. Never read `SECURITY_RULES_JSON.json` or `SECURITY_RULES.txt`. Only `engine.mjs` and `TestEngine.mjs` read them.
3. Never write or edit `BATCH_STATUS.md`, `MANUAL_RULES.md`, `manifest.json`, `TEST_STATUS.md`, or `test-manifest.json`. `BATCH_STATUS.md`, `MANUAL_RULES.md`, and `manifest.json` are written only by `engine.mjs`; `TEST_STATUS.md` and `test-manifest.json` are written only by `TestEngine.mjs`.
4. Never imitate `engine.mjs` or `TestEngine.mjs`. If `node` is missing or older than v18, stop and ask the user to install Node.js 18+.
5. `engine.mjs` or `TestEngine.mjs` exit 1: if the message asks for user approval/input (tier question, resume vs. discard, corrupted manifest, stale/upgraded rules) or reports a lockout, stop and follow that instruction — otherwise fix every listed error and rerun. Exit 2: stop and show the output to the user.
6. Never `git add`, commit, or push anything in `.security/`. Never commit code unless the user asks.
7. Keep only one batch or test file in context at a time.
8. If unsure whether something is security-relevant, treat it as security-relevant.

## Phase 0 - Security gate
Unless excluded below, the task is security-relevant if it touches ANY of: authentication, sessions, tokens, roles or permissions; user-supplied input (forms, params, headers, files); rendering dynamic or user data in HTML; database, storage, or file access; secrets, keys, env vars; inbound or outbound HTTP, APIs, webhooks, queues, cron; money, billing, credits; email or SMS; dependencies or lockfiles; CI/CD, IaC, Docker, platform config; logging or telemetry of user data; cryptography; LLM, agent, MCP, or model features.
It is NOT security-relevant only if it is purely: styling, static copy, docs or comments, a rename/format with no behavior change outside security-sensitive files, or completely removing or deleting an existing feature, flow, or module with no replacement or new functionality added (if remaining routes, APIs, or data become public, briefly note that and confirm before deleting — do not enter Phase 1).
If the user asks to "continue" or "resume" and `.security/manifest.json` exists, treat the gate as YES and go to Phase 1.
Output exactly one line: `Security gate: YES - <reason>` or `Security gate: NO - <reason>`.
- NO: do the task normally. If the work later adds or modifies any trigger above beyond the excluded removal, return to Phase 0.
- YES: continue to Phase 1.

## Phase 1 - Profile and run state
1. If `.security/manifest.json` exists, read the top of `.security/BATCH_STATUS.md` (and top of `.security/TEST_STATUS.md` if it exists) to determine the run's phase:
   - `manifest.json` unreadable, or `BATCH_STATUS.md` missing/unreadable → ask the user before discarding via `ENGINE run --discard` (Phase 5); do not silently overwrite tracking.
   - Batches unfinished (neither `"All batches recorded"` nor `"No automatable rules (0 batches)"`) → **Phase 6** (Phase 6 resume steps).
   - `"No automatable rules (0 batches)"` → **Phase 6** (finish the 0-batch task → Phase 8), not Phase 7.
   - `"All batches recorded"` and neither `TEST_STATUS.md` nor `test-manifest.json` exists → **Phase 7** step 1 (`TEST_ENGINE create`).
   - `"All batches recorded"`, `TEST_STATUS.md` missing, and `test-manifest.json` exists → inspect `test-manifest.json` read-only (never edit it): if valid and unfinished → **Phase 7** (resume at the first unrecorded `TEST_k.md`; `TEST_ENGINE record k` regenerates `TEST_STATUS.md`); if valid and finished (all recorded or `0` test batches) → **Phase 8** (note `TEST_STATUS.md` is missing); if unreadable → ask the user before running `TEST_ENGINE create --discard`.
   - `"All batches recorded"` and `TEST_STATUS.md` unfinished (neither `"All test batches recorded"` nor `"No tests (0 test batches)"`) → **Phase 7** (Phase 7 resume steps).
   - `"All batches recorded"` and `TEST_STATUS.md` finished (`"All test batches recorded"` or `"No tests (0 test batches)"`) → **Phase 8** (Report and clean up).
   - Same task → jump straight to that phase.
   - Different task → ask the user: "A previous security run exists (<task>, <x>/<N> batches recorded[; <y>/<M> test batches recorded when `TEST_STATUS.md` or `test-manifest.json` exists]). Resume it (recommended) or discard it? (Discard only resets `.security/` tracking; code changes stay on disk.)" Resume jumps to whichever phase (6, 7, or 8) the previous run is in (not hardcoded to Phase 6); discard means using `ENGINE run --discard` in Phase 5 (never revert code changes automatically).
2. If `.security/profile.json` is missing, ask the user exactly this and WAIT for the answer:
   "Which security tier fits this repository? (asked once, saved to .security/profile.json)
   L1 - MVP / prototype: no real users' money or sensitive data yet.
   L2 - Production SaaS: real users, real data, or payments (includes L1).
   L3 - Enterprise / regulated: SOC 2, PCI DSS, HIPAA or similar customers (includes L1+L2)."
   Then write `{"schemaVersion":1,"tier":"<L1|L2|L3>","confirmedBy":"user","confirmedAt":"<YYYY-MM-DD>"}`. Never guess the tier. Change it only if the user asks.
3. Find CI files (`.github/workflows/*`, `.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`, `.circleci/config.yml`, `bitbucket-pipelines.yml`, ...) and IaC/platform files (`*.tf`, `Pulumi.yaml`, `cdk.json`, `*.bicep`, Helm/Kustomize, `Dockerfile`/`Dockerfile.*`/`*.dockerfile`/`Containerfile`, compose files, `serverless.yml`, `vercel.json`, `netlify.toml`, `fly.toml`, `wrangler.toml`, `firebase.json`, ...). For each of `ci` and `iac`: `repoHas` = files found (list them as `evidence`); `taskTouches` = this task will create or modify such files.

## Phase 2 - Understand the change
Read the code the task will touch. Write a threat sketch: `assets`, `entryPoints`, `actors`, `data`, `thirdParties`.

## Phase 3 - Select (first pass)
Open `<SKILL_DIR>/categories.md` and walk it top to bottom:
A. For each of the 12 parents (P01-P12): RELEVANT or REJECT, with a one-sentence reason tied to the threat sketch.
B. For each RELEVANT parent: decide every category in it.
C. For each selected category: decide every subcategory. Each selected subcategory needs a reason and evidence (a quote from the prompt or a repo path).
Use the "Select when" lines and the Companions section.

## Phase 4 - Verify the selection (second pass)
a. For each selected subcategory, name the exact code or flow in this task it governs. If you cannot, reject it.
b. For each rejected parent or category, name the most plausible attack on this change in that area. If it is plausible, reopen it and select.
c. For each selected category, apply its Companions line in `categories.md`: every listed companion category must end up either (1) selected, (2) rejected directly in `rejected` (when another category in its parent is selected), or (3) explicitly cited by individual ID (e.g., `C57`, not a range) with a reason inside its rejected parent's `reason` (never add a child category under an already-rejected parent).
d. Show the user a compact table of selected subcategories (id, name, reason), then continue without waiting.

## Phase 5 - Draft the batches
1. Write `.security/selection.json`:
   `{"schemaVersion":1,"task":"<prompt verbatim>","ci":{"repoHas":bool,"evidence":[...],"taskTouches":bool},"iac":{...same...},"threatSketch":{"assets":[...],"entryPoints":[...],"actors":[...],"data":[...],"thirdParties":[...]},"selected":[{"id":"<sub id>","reason":"...","evidence":"..."}],"rejected":[{"id":"<parent|category|sub id>","reason":"..."}]}`
   `rejected` must contain exactly the decision points you rejected: rejected parents, rejected categories inside relevant parents, and rejected subcategories inside selected categories. When a rejected parent covers triggered companion categories, cite each companion's individual `Cxx` ID with a reason inside that parent's `reason` instead of adding separate category entries.
2. Run `ENGINE run` (or `--discard` / `--append` as decided). Fix errors until it exits 0.

## Phase 6 - Execute, one batch at a time
If resuming an interrupted run (skipped Phases 2-5 from Phase 1), do this before writing new code (on a `"No automatable rules (0 batches)"` run, skip steps 3-4 — no `BATCH_k.md` or `ENGINE record` call exists):
1. Read `.security/selection.json` (to recover `threatSketch` and `thirdParties`) and the full `.security/BATCH_STATUS.md` (not just the top, to see everything already completed in earlier batches).
2. Run `git status` and `git diff` (if this is a Git repo) to inspect any uncommitted or half-finished code left behind by the previous session.
3. When opening the current `.security/BATCH_k.md`, never blindly trust rules already marked `DONE`, `ALREADY_MET`, or `NOT_APPLICABLE` — verify that the code at each referenced `file:line` is actually complete and line numbers have not shifted.
4. Finish any incomplete edits and the remaining `PENDING` rules in `BATCH_k.md`, then run `ENGINE record k` as normal.

Read `.security/BATCH_STATUS.md` first:
- If it says `"No automatable rules (0 batches)"`, skip the batch loop (no `BATCH_k.md` files or `ENGINE record` calls): implement the user's task normally, watch for scope growth below, verify the build/test commands pass, and continue to Phase 8.
- Otherwise, repeat until `BATCH_STATUS.md` says `"All batches recorded"`:
  1. Read `.security/BATCH_STATUS.md` and note the current batch k.
  2. Read only `.security/BATCH_k.md`.
  3. Implement the user's task together with every rule in this batch that applies to it.
     - Provider matching: when a rule lists multiple third-party providers or datastores (e.g., `Stripe`/`Razorpay`, `Supabase`/`Firebase`/`Convex`, `Postgres`/`MongoDB`), apply its universal security invariant using only the branch matching the provider(s) actually used in this repository (`threatSketch.thirdParties` and imports/configs) and ignore clauses for unused providers. If the repository uses a provider not named in the rule, enforce the same underlying invariant using that provider's official equivalent; never mark a rule `NOT_APPLICABLE` merely because the repo's provider is not listed as an example (use `NOT_APPLICABLE` only when the feature itself or the rule's explicit scope does not exist in this repo, e.g., a PostgreSQL-views-only rule in a Firestore-only repo).
  4. If this batch modified code or config and the project has fast check commands, run a quick build/typecheck and targeted tests for the changed files so the repo stays working at every batch checkpoint.
  5. For every rule in BATCH_k.md, set Status, Evidence, and Note following the instructions at the top of that file.
     - DONE: file:line of the code you wrote.
     - ALREADY_MET: file:line of the existing code that already satisfies it.
     - NOT_APPLICABLE: concrete proof (file:line or a `search:` with its exact match count) plus a Note containing "Applies if ...".
  6. Run `ENGINE record k`. Fix errors until it exits 0.
Scope growth: if the work reaches a security area you did not select (including during a 0-batch run), add it to `selection.json` (keep every previous selection, update `rejected`), run `ENGINE run --append`, and continue the batch loop for any newly created batches.
When all batches are finished, make sure the user's task is complete and the project's full existing build and test commands pass.

## Phase 7 - Test, one test batch at a time
If resuming an interrupted test run (skipped Phases 2-6 from Phase 1), skip step 1 (do not run `TEST_ENGINE create`) and do this first:
- Read only the top of `.security/TEST_STATUS.md` (if it exists, through the summary table before the outcome sections — avoids pulling prior `Rule:` and `Test:` texts into context) and note current test batch `k` (if `TEST_STATUS.md` is missing, get `k` from `test-manifest.json`).
- Run `git status` and `git diff` (if Git repo).
- Open current `.security/TEST_k.md`; never blindly trust entries already marked `VERIFIED`, `FAILED`, or `BLOCKED`; continue `PENDING` tests from their written `Attempts` count.
- Run `TEST_ENGINE record k`, then continue step 2 for any remaining test batches until `TEST_STATUS.md` says `"All test batches recorded"`, and finish with step 4.

1. If starting Phase 7 fresh (not resuming): run `TEST_ENGINE create` and fix errors until it exits `0`. If `TEST_STATUS.md` says `"No tests"`, go to Phase 8.
2. Repeat until `TEST_STATUS.md` says `"All test batches recorded"`:
   - Read the top of `.security/TEST_STATUS.md` (through the summary table, before the outcome sections — avoids pulling all prior `Rule:` and `Test:` texts into context on every batch) and note current test batch `k`.
   - Read only `.security/TEST_k.md`.
   - Run each test (max `3` attempts):
     - If an attempt fails, run `TEST_ENGINE rule <ruleId>` to look up the original rule before fixing the code and retrying.
     - Apply Phase 6's **provider matching** so unused providers do not cause false `BLOCKED`.
     - **Never weaken or remove assertions just to make a failing test pass.**
     - **External blockers (for both `code` and `ci` rules):** mark `BLOCKED` immediately without wasting retries (do not fake `VERIFIED` or burn 3 tries to mark `FAILED`) when a required dependency is genuinely absent from the local environment — including missing API keys, provider limits/quotas, missing local CI scanner binaries for `ci` test rules (e.g., `zizmor`, `actionlint`, `pinact`), or missing local runtimes/tooling/services required by `code` test rules (e.g., Playwright/Chromium or headless browser setup for E2E auth/UI flows, Docker, local database/queue, or a live HTTP/GraphQL/gRPC test server). Only use `BLOCKED` when the project genuinely lacks that tool/service locally (if an equivalent harness, mock, or local runner already exists in the repo, run it instead). Record concrete proof and state in `Note` exactly which key, quota, tool, runtime, or environment the user must provide or run in CI.
     - **If a Phase 7 test exposes a false `DONE` or `ALREADY_MET` from Phase 6:** because `TEST_k.md` only allows `VERIFIED`, `FAILED`, and `BLOCKED` (no `NOT_APPLICABLE`), never fake `VERIFIED` and never burn 3 retries to mark `FAILED`. Mark `BLOCKED` (`Attempts:` `1`–`3` — keep the actual attempt count so far; `1` if caught before retrying) with concrete proof (`file:line` or `search:` with exact match count) and a `Note` starting with `"False DONE/ALREADY_MET from Phase 6 — rule does not apply because ...; applies if ..."` so testing finishes and Phase 8 surfaces it clearly. Never go back to edit or re-record `BATCH_*.md` — Phase 6 batches are permanently locked once test files exist (`engine.mjs record` rejects it with exit `1`).
     - **Update `**Attempts:**` in `TEST_k.md` after every attempt** so an interrupted session continues from the saved count.
   - Fill `Status`, `Attempts`, `Evidence`, and `Note`.
   - Run `TEST_ENGINE record k` and fix errors until exit `0`.
3. **Scope is locked once test files are created:** never modify `selection.json`, never add categories or subcategories, never run `ENGINE run --append`, and never edit or re-record any `BATCH_*.md` during Phase 7 (`engine.mjs` rejects both `run --append` and `record` with exit `1`). Fix tests within the existing rules and tests only; if a failure genuinely requires a new security area outside the current selection, mark that test `FAILED` (after 3 attempts) or `BLOCKED` (per its cause) and report it in Phase 8 as requiring a follow-up run. (Only a full reset via `ENGINE run --discard` starts over from Phase 5.)
4. When all test batches are finished, if any code was edited during test retries, re-run the project's full build and test suite before going to Phase 8.

## Phase 8 - Report and clean up
1. **Before running cleanup**, read these files (so `BATCH_STATUS.md` is not deleted before its data is captured, and so resuming straight into Phase 8 from Phase 1 has everything):
   - `.security/BATCH_STATUS.md`: read the top through the batch summary table (sum the `DONE`, `ALREADY_MET`, and `NOT_APPLICABLE` columns — there is no totals line; for a 0-batch run, all three counts are `0`), plus search/jump directly to the `## ⏭️ Skipped by profile` section near the bottom (skip the verbose `DONE`/`ALREADY_MET`/`NOT_APPLICABLE` rule-by-rule lists sitting between them unless the user asks).
   - `.security/MANUAL_RULES.md`: read in full to list every manual rule (or note none if it says `"No manual rules for this selection."`).
   - `.security/TEST_STATUS.md` (if it exists): read from the top **through `## 🚧 BLOCKED` (stopping before `## ✅ VERIFIED`)** unless the user asks for passing tests or the full no-test list — the top `**Summary:**` line already contains `VERIFIED`, `FAILED`, `BLOCKED`, `NOT_APPLICABLE`, and `No executable test` counts.
   - Report the `DONE` / `ALREADY_MET` / `NOT_APPLICABLE` counts, every manual rule, and every skipped rule; if `TEST_STATUS.md` existed, also report the `VERIFIED` / `FAILED` / `BLOCKED` counts, every `FAILED` and `BLOCKED` test (including any flagged false `DONE`/`ALREADY_MET` from Phase 6), and the **`No executable test` count** with an explicit reminder that **"No executable test" means "not covered by Phase 7's automated test pass (relied on Phase 6 code evidence only)" — NOT low priority, untestable in real life, or safe to ignore** (it can include `infra`, `ci`, and `code` rules — including critical `L1_MVP` controls such as hashing password-reset/magic-link tokens and RLS column-level write protection).
2. **Only after step 1's reads and report data are complete**, run `ENGINE clean --keep-manual --keep-test-status` (keeps `profile.json`, `MANUAL_RULES.md`, and `TEST_STATUS.md` if present; deletes `BATCH_STATUS.md`, `BATCH_1..N.md`, `selection.json`, `manifest.json`, `TEST_1..M.md`, and `test-manifest.json`).
3. Ask which (if any) of the existing files — `MANUAL_RULES.md` and/or `TEST_STATUS.md` (only ask about `TEST_STATUS.md` if it exists; skip if neither exists) — to keep:
   - Keep both → leave them (never commit them).
   - Keep only `TEST_STATUS.md` → run `ENGINE clean --keep-test-status`.
   - Keep only `MANUAL_RULES.md` → run `ENGINE clean --keep-manual`.
   - Keep neither → run `ENGINE clean`.
