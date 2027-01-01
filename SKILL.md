---
name: security-skill
description: Mandatory security gate for every code change. Classifies the request, selects the exact security categories and subcategories with reasons and evidence, generates batched security rules (max 25 per batch) with a deterministic engine, and drives implementation batch by batch with recorded evidence. Use before writing or modifying any code, config, CI, infrastructure, or dependency - especially auth, payments, APIs, databases, uploads, secrets, webhooks, AI/LLM/agent features.
---

# Security Skill (Engine 1)

`ENGINE` = `node <SKILL_DIR>/scripts/engine.mjs`, run from the project root. `<SKILL_DIR>` is the folder containing this file (the exact path is in the AGENTS.md security block).

## Hard rules (apply in every phase)
1. Run the phases in order. Never skip, merge, or reorder them.
2. Never read `SECURITY_RULES_JSON.json` or `SECURITY_RULES.txt`. Only the engine reads them.
3. Never write or edit `BATCH_STATUS.md`, `MANUAL_RULES.md`, or `manifest.json`. Only the engine writes them.
4. Never imitate the engine. If `node` is missing or older than v18, stop and ask the user to install Node.js 18+.
5. Engine exit 1: fix every listed error, then rerun. Exit 2: stop and show the output to the user.
6. Never `git add`, commit, or push anything in `.security/`. Never commit code unless the user asks.
7. Keep only one batch file in context at a time.
8. If unsure whether something is security-relevant, treat it as security-relevant.

## Phase 0 - Security gate
The task is security-relevant if it touches ANY of: authentication, sessions, tokens, roles or permissions; user-supplied input (forms, params, headers, files); rendering dynamic or user data in HTML; database, storage, or file access; secrets, keys, env vars; inbound or outbound HTTP, APIs, webhooks, queues, cron; money, billing, credits; email or SMS; dependencies or lockfiles; CI/CD, IaC, Docker, platform config; logging or telemetry of user data; cryptography; LLM, agent, MCP, or model features.
It is NOT security-relevant only if it is purely: styling, static copy, docs or comments, or a rename/format with no behavior change outside security-sensitive files.
If the user asks to "continue" or "resume" and `.security/manifest.json` exists, treat the gate as YES and go to Phase 1.
Output exactly one line: `Security gate: YES - <reason>` or `Security gate: NO - <reason>`.
- NO: do the task normally. If the work later reaches any trigger above, return to Phase 0.
- YES: continue to Phase 1.

## Phase 1 - Profile and run state
1. If `.security/manifest.json` exists, read the top of `.security/BATCH_STATUS.md`. If it is the same task and unfinished, resume at Phase 6 (following the "If resuming an interrupted run" steps). Otherwise ask the user: "A previous security run exists (<task>, <x>/<N> batches recorded). Resume it or discard it? (Discard only resets `.security/` tracking; code changes stay on disk.)" Resume means jumping to Phase 6 (following the "If resuming an interrupted run" steps); discard means using `ENGINE run --discard` in Phase 5 (never revert code changes automatically).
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
If resuming an interrupted run (skipped Phases 2-5 from Phase 1), do this before writing new code:
1. Read `.security/selection.json` (to recover `threatSketch` and `thirdParties`) and the full `.security/BATCH_STATUS.md` (not just the top, to see everything already completed in earlier batches).
2. Run `git status` and `git diff` (if this is a Git repo) to inspect any uncommitted or half-finished code left behind by the previous session.
3. When opening the current `.security/BATCH_k.md`, never blindly trust rules already marked `DONE`, `ALREADY_MET`, or `NOT_APPLICABLE` — verify that the code at each referenced `file:line` is actually complete and line numbers have not shifted.
4. Finish any incomplete edits and the remaining `PENDING` rules in `BATCH_k.md`, then run `ENGINE record k` as normal.

Read `.security/BATCH_STATUS.md` first:
- If it says `"No automatable rules (0 batches)"`, skip the batch loop (no `BATCH_k.md` files or `ENGINE record` calls): implement the user's task normally, watch for scope growth below, verify the build/test commands pass, and continue to Phase 7.
- Otherwise, repeat until `BATCH_STATUS.md` says `"All batches recorded"`:
  1. Read `.security/BATCH_STATUS.md` and note the current batch k.
  2. Read only `.security/BATCH_k.md`.
  3. Implement the user's task together with every rule in this batch that applies to it. Use each Test line as the acceptance criterion.
     - Provider matching: when a rule lists multiple third-party providers or datastores (e.g., `Stripe`/`Razorpay`, `Supabase`/`Firebase`/`Convex`, `Postgres`/`MongoDB`), apply its universal security invariant using only the branch matching the provider(s) actually used in this repository (`threatSketch.thirdParties` and imports/configs) and ignore clauses for unused providers. If the repository uses a provider not named in the rule, enforce the same underlying invariant using that provider's official equivalent; never mark a rule `NOT_APPLICABLE` merely because the repo's provider is not listed as an example (use `NOT_APPLICABLE` only when the feature itself or the rule's explicit scope does not exist in this repo, e.g., a PostgreSQL-views-only rule in a Firestore-only repo).
  4. If this batch modified code or config and the project has fast check commands, run a quick build/typecheck and targeted tests for the changed files so the repo stays working at every batch checkpoint.
  5. For every rule in BATCH_k.md, set Status, Evidence, and Note following the instructions at the top of that file.
     - DONE: file:line of the code you wrote.
     - ALREADY_MET: file:line of the existing code that already satisfies it.
     - NOT_APPLICABLE: concrete proof (file:line or a `search:` with its exact match count) plus a Note containing "Applies if ...".
  6. Run `ENGINE record k`. Fix errors until it exits 0.
Scope growth: if the work reaches a security area you did not select (including during a 0-batch run), add it to `selection.json` (keep every previous selection, update `rejected`), run `ENGINE run --append`, and continue the batch loop for any newly created batches.
When all batches are finished, make sure the user's task is complete and the project's full existing build and test commands pass.

## Phase 7 - Report and clean up
1. Report the DONE / ALREADY_MET / NOT_APPLICABLE counts, every manual rule from `MANUAL_RULES.md` (the user must act on these), and the skipped rules.
2. Run `ENGINE clean --keep-manual` immediately to remove `BATCH_STATUS.md`, `BATCH_1..N.md`, `selection.json`, and `manifest.json` (`profile.json` and `MANUAL_RULES.md` are kept).
3. Ask: "Keep `.security/MANUAL_RULES.md`?"
   - Yes: leave it (never commit it).
   - No: run `ENGINE clean` to delete `MANUAL_RULES.md` as well.
