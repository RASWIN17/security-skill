# Execution Plan: Add `TestEngine.mjs` (`TEST_k.md` + `TEST_STATUS.md`)

## Execution Header
- **Target Executor:** Gemini Helium (`high` thinking level; `xhigh` optional only if debugging unexpected failures)
- **Workspace Root:** `c:\TOP_SKILL`
- **Runtime Requirement:** Node.js 18+ (zero external dependencies)
- **Execution Mode:** Sequential steps (`Step 1` → `Step 6`). Run each step's verification before marking it complete.

## Hard Scope Boundaries (Do Not Violate)
- **Modify only:** `scripts/build-rules.mjs`, `scripts/TestEngine.mjs` (new), `scripts/engine.mjs`, `SKILL.md`, `README.md`.
- **Do not touch:** `SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, `categories.md`, `.gitignore`, `cmdInit`, `cmdIndex`, or `STATUS_ALL_RECORDED` in `scripts/engine.mjs`. (In `cmdRecord`, add only the one-way `hasAnyTestFile()` lock guard.)
- **Do not write** to `.security/manifest.json` from `TestEngine.mjs` (read-only).
- **Do not add** any `--append` mode to `TestEngine.mjs`.
- **Never allow** adding categories/subcategories, running `engine.mjs run --append`, or re-recording `BATCH_*.md` via `engine.mjs record` once test files exist (enforced in both `engine.mjs` and `SKILL.md`).
- **Do not bundle** `TEST_STATUS.md` under `--keep-manual`; `--keep-test-status` must remain a separate combinable flag.
- **Do not include** `**Rule:**` lines inside `.security/TEST_k.md`.
- **Do not create** a 3rd script for rule lookup; `rule <ruleId>` lives inside `scripts/TestEngine.mjs`.
- **Do not make** `scripts/engine.mjs` importable or refactor it; copy required helpers verbatim into `scripts/TestEngine.mjs`.
- **Do not commit** anything unless asked.

---

## Verified Repository Facts

> [!IMPORTANT]
> **Tests are already removed from `BATCH_k.md`.** Commit `9c6e332` ("removed test from batches") already deleted `**Test:**` from `renderBatchMd`, `renderManualRulesMd`, `parseBatchMarkdown`, and `cmdRecord` in [engine.mjs](file:///c:/TOP_SKILL/scripts/engine.mjs). Do not re-edit `engine.mjs` to remove tests from batches.

| Fact | Verified Value |
|---|---|
| Total rules in `SECURITY_RULES_JSON.json` | `1048` |
| Automatable rules (`code` / `ci` / `infra`) | `971` |
| Automatable rules **with** `test` field | `613` (`597` `code` + `16` `ci`) |
| Rules **without** `test` field (intentionally stripped in `aaecb6f`) | `435` (`77` `human` + `358` automatable: `161` `code` + `91` `ci` + `106` `infra`; `230` CANNOT_EXECUTE + `205` PARTIAL_OR_CONDITIONAL — split from prior off-repo audit) |
| Current `sourceSha256` | `85573d5c97f14a2f2126091294f63e7e3fc0e3126515b70ca05fbe1bbbcd9527` |
| `scripts/engine.mjs` importable? | No — calls `main()` unconditionally at line `3483` |
| `.gitignore` coverage | `/.security/*` already ignores `TEST_*.md`, `TEST_STATUS.md`, and `test-manifest.json` |
| `STATUS_ALL_RECORDED` (`engine.mjs:142`) | `"All batches recorded — go to Phase 7"` (already valid when Test phase = Phase 7) |

## Issue-to-Step Mapping

| ID | Issue | Fix Location |
|---|---|---|
| B1 | `build-rules.mjs` `RE_RULE` requires ` TEST: ` on every rule line; 435 lines lack it, so `node scripts/build-rules.mjs --check` currently fails. | Step 1 |
| B2 | `SKILL.md:72` (Phase 6 step 3) still says *"Use each Test line as the acceptance criterion."* even though batch files no longer contain Test lines. | Step 4 |
| B3 | 435 rules intentionally have no `test` field (77 `human` + 358 automatable). | Step 2 (skip them; list under *No executable test* in `TEST_STATUS.md` with an explicit reminder that they relied on Phase 6 code evidence only) + Step 4 (Phase 8 wording) |
| B4 | `engine.mjs` `run`/`run --discard` and `clean` only delete `BATCH_*`, `BATCH_STATUS.md`, `MANUAL_RULES.md`, `manifest.json` (and `selection.json` on clean). Old `TEST_*` files would survive into a new run. | Step 3 |
| B5 | Single-writer ownership: `manifest.json` is written only by `engine.mjs` (Hard Rule 3). A second writer would break that, and `run --append` rebuilds `manifest.json` field by field. | Step 2 (`TestEngine.mjs` uses `.security/test-manifest.json`; reads `manifest.json` only) |
| B6 | If interrupted during testing, `BATCH_STATUS.md` already says `"All batches recorded"`, so current Phase 1 resume treats the run as finished. | Step 4 (`SKILL.md` text only: Phase 1 also reads top of `TEST_STATUS.md`) |
| B7 | Once test files are created, `engine.mjs run --append` (adding categories/subcategories) or re-recording an earlier batch (flipping `NOT_APPLICABLE` ↔ `DONE`) would desync `TEST_*.md` from `manifest.json`. | Step 3 (`hasAnyTestFile()` hard-blocks both `engine.mjs run --append` and `engine.mjs record` with exit `1` if `.security/test-manifest.json`, `TEST_STATUS.md`, or any `TEST_\d+.md` exists) + Step 2 (`TestEngine.mjs` has no `--append`; `record` keeps its staleness guard as defense-in-depth against manual edits/rule drift) + Step 4 (Phase 7 step 3 locks scope and forbids going back to `BATCH_*.md`) |

---

## Step 1: Fix `scripts/build-rules.mjs` (B1)

Apply these 4 edits to [build-rules.mjs](file:///c:/TOP_SKILL/scripts/build-rules.mjs):

- [ ] **Line 22 (`RE_RULE`):** make the ` TEST: ` clause optional:
  - From: `const RE_RULE = /^\[([A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2})\] \[(code|ci|infra|human)\] RULE: (.+?) TEST: (.+)$/;`
  - To: `const RE_RULE = /^\[([A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2})\] \[(code|ci|infra|human)\] RULE: (.+?)(?: TEST: (.+))?$/;`
- [ ] **Before line 274 (`seenRules.add(id)`) — dangling / whitespace-only `TEST:` guard:** reject malformed rule lines ending with a blank `TEST:`, `TEST: `, or `TEST:   ` (two or more trailing spaces slip past `ruleText` because `(.+)` captures the extra spaces into `testText`, which would otherwise emit whitespace-only `"test": "  "` and later crash `TestEngine.mjs` with exit `2`). Placing it before `seenRules.add(id)` prevents adding rejected rules to `seenRules` (matching the `continue;` guards right above it at lines 268 and 272). Confirmed 0 of 1,048 existing rules match `/(?:^|\s)TEST:(?:\s|$)/` or have whitespace-only `test`:
  - Add:
```js
      if (
        /(?:^|\s)TEST:(?:\s|$)/.test(ruleText) ||
        (testText !== undefined && testText.trim().length === 0)
      ) {
        errors.push(`Line ${lineNum}: rule ${id} has an empty or malformed TEST: clause`);
        continue;
      }
```
- [ ] **Line 283 (`refs` scan):** avoid interpolating `undefined` when `testText` is omitted:
  - From: ``for (const match of `${ruleText} ${testText}`.matchAll(RE_REF_GLOBAL)) {``
  - To: ``for (const match of `${ruleText} ${testText ?? ""}`.matchAll(RE_REF_GLOBAL)) {``
- [ ] **Line 304 (rule object):** emit `test` only when present, preserving exact key order `rule, test, refs` for the 613 rules with a test and omitting `test` for the 435 rules without one:
  - From: `test: testText,`
  - To: `...(testText !== undefined ? { test: testText } : {}),`

**Step 1 Acceptance:**
- `node scripts/build-rules.mjs --check` exits `0` and prints `OK`.
- `node scripts/build-rules.mjs` runs cleanly, and `git diff --exit-code SECURITY_RULES_JSON.json` exits `0` (byte-identical JSON, same `sourceSha256`).

---

## Step 2: Create `scripts/TestEngine.mjs` (Standalone)

Create [TestEngine.mjs](file:///c:/TOP_SKILL/scripts/TestEngine.mjs) as a standalone ESM Node 18+ script with zero external dependencies.

### 2.1 Helpers to Copy Unchanged from [engine.mjs](file:///c:/TOP_SKILL/scripts/engine.mjs)
Read only the referenced ranges in `engine.mjs` and copy these functions/constants cleanly:
- **Core utilities:** `sha256`, `writeAtomic`, `toPosix`, `fail`, `isPlainObject`, `cmpAsc`, `collapseNewlines`, `stripBom`, `normalizeForCompare`, `isEscapingRelPath`, `isInsideSecurityDirRel`, `matchesSkillRelCandidate`, `isInsideSkillDirRel` (`L172-L245`), plus `chunkArray` (`L410-L416`), `arraysEqual` (`L418-L424`), `assertWritableRunOutputs` (`L461-L475`), `deleteRunOutputFiles` (`L477-L497`, adapted as `deleteTestOutputFiles()` to delete only `TEST_\d+.md`, `TEST_STATUS.md`, and — only on `--discard` — `test-manifest.json`, case-insensitive on Windows), and `getEngineCommandPath` (`L1352-L1354`, adapted to return `scripts/TestEngine.mjs`).
- **Path validation:** `validateProjectRelPath` (`L246-L343`)
- **Rules loader & integrity:** `loadAndVerifyRules` (`L503-L655`) + `buildHierarchyMaps` (`L656-L709`) + `getRuleSubId`, `formatSubHeading` (`L1334-L1340`)
  - **Addition required in `TestEngine.mjs`:** during rule validation, verify that whenever `r.test !== undefined`, `typeof r.test === "string"` and `r.test.trim().length > 0` (fail exit `2` otherwise).
- **Read-only manifest loader:** `loadExistingManifest` (`L737-L834`)
- **Markdown/evidence parsing & validation:** `splitFileLines`, `hasExactBacktickRun`, `unwrapBackticks` (`L2378-L2421`), `splitEvidenceItems`, `parseEvidenceItem`, `countMatchingLinesInFile`, `findSkippedDirSegment`, `countSearchMatches`, `getFileLineCount`, `validateEvidenceField` (`L2498-L2869`)
  - **Change required in `TestEngine.mjs`:** at the end of `validateEvidenceField` (`engine.mjs:2865`), change `(status === "DONE" || status === "ALREADY_MET") && fileRefCount === 0` to `(status === "VERIFIED" || status === "FAILED") && fileRefCount === 0` so `VERIFIED` and `FAILED` actually enforce ≥ 1 `file:line` reference (while `BLOCKED` still allows `search:`-only evidence).
- **Path constants:** `SKILL_DIR`, `PROJECT_ROOT`, `SKILL_REL`, `SECURITY_DIR`, `IS_WIN`, `REAL_PROJECT_ROOT`, `REAL_SKILL_DIR`, `REAL_SKILL_REL` (`L47-L66`), `TEST_BATCH_SIZE = 15`, `ENGINE_VERSION = "1.0.0"`, `RULES_FILE = "SECURITY_RULES_JSON.json"`, `PROFILE_TIER_RANK`, `PROFILE_TIER_DESC` (`L41-L45`), `TIER_RANK`, `TIER_SHORT`, `RULE_ID_RE`, `VALID_TAGS`, `SEARCH_MAX_DEPTH`, `SEARCH_MAX_ENTRIES`, `SEARCH_MAX_FILE_BYTES`, `SCAN_SKIP_DIRS`.

### 2.2 Exit Codes
- `0` — command succeeded (note: recording `FAILED` or `BLOCKED` outcomes exits `0` because they are valid recorded results, not tool errors).
- `1` — caller/validation error (fix listed errors and rerun).
- `2` — integrity error (stop and show output to the user).

### 2.3 CLI Commands (`node <SKILL_DIR>/scripts/TestEngine.mjs <command>`)

- [ ] **`create`**
  - Preconditions (fail exit `1` on violation):
    1. `.security/manifest.json` exists and passes `loadExistingManifest`.
    2. **All batches recorded:** every batch in `manifest.batches` has `recorded === true` (otherwise exit `1` with message telling the agent to record `BATCH_<k>` first).
    3. `manifest.rulesSha256 === rulesSha256` of current `SECURITY_RULES_JSON.json`.
    4. `.security/test-manifest.json` must **not** exist (mirroring `engine.mjs:2138-2149`: if valid, exit `1` saying previous test run exists with `<recorded>/<total>` recorded — resume or run `create --discard`; if corrupted/unreadable, exit `1` saying `.security/test-manifest.json` is unreadable — run `create --discard` only).
  - Zero-batch handling: if `manifest.batches.length === 0` (or `eligible.length === 0`), produce `testBatches: []` and render `TEST_STATUS.md` with `No tests (0 test batches) — go to Phase 8`.
  - Eligible / excluded partitioning (shared helper used by `create` and `record`):
    - Walk `manifest.batches` in order.
    - For each rule ID:
      - If `!Object.hasOwn(manifest.outcomes, ruleId)` → fail exit `1` loudly (`manifest.json is missing outcome for <ruleId> in recorded BATCH_<n>` — never silently skip).
      - Else if `manifest.outcomes[ruleId].status === "NOT_APPLICABLE"` → add to `notApplicable`.
      - Else if `manifest.outcomes[ruleId].status` is `"DONE"` or `"ALREADY_MET"`:
        - If rule has a `test` field → add to `eligible`.
        - Else → add to `noTest`.
  - Chunk `eligible` into arrays of max `15` rules (`TEST_BATCH_SIZE = 15`).
  - Verify outputs are not directories (`assertWritableRunOutputs`) **before** deleting stray files (matching `engine.mjs:2334-2340`).
  - Clean stray files right before writing (matching `deleteRunOutputFiles()` in `engine.mjs`): remove any existing `TEST_\d+.md` and `TEST_STATUS.md` in `.security/` (in case `test-manifest.json` was manually deleted).
  - Write atomically: `.security/TEST_1.md` … `.security/TEST_M.md`, `.security/TEST_STATUS.md`, `.security/test-manifest.json`.
  - Print the exact 3-line summary (`printTestSummary`, mirroring `engine.mjs:1586-1606`):
```text
TestEngine <version> · tier <tier> · CI rules <ON|OFF> · IaC rules <ON|OFF>
eligible tests: <eligibleCount> · test batches: <M> [<sizes joined by ", ">] · not applicable: <notApplicableCount> · no executable test: <noTestCount>
NEXT: <No tests (0 test batches) — go to Phase 8 | All test batches recorded — go to Phase 8 | read .security/TEST_STATUS.md, then .security/TEST_<nextUnrecorded>.md>
```

- [ ] **`create --discard`**
  - Run all `create` preconditions **first** (`manifest.json` exists and passes `loadExistingManifest`, all batches in `manifest.batches` have `recorded === true`, `manifest.rulesSha256 === rulesSha256`, and outcome partitioning finds no missing outcomes), skipping only precondition #4 (`.security/test-manifest.json` must not exist).
  - Verify `assertWritableRunOutputs` for the new outputs and confirm no existing `TEST_\d+.md`, `TEST_STATUS.md`, or `test-manifest.json` is a directory **before** deleting anything.
  - Only immediately before atomically writing the new files, delete existing `TEST_\d+.md`, `TEST_STATUS.md`, and `test-manifest.json` from `.security/` (matching `engine.mjs` `cmdRun --discard`, so a failed precondition never wipes existing test progress).
  - Reject `--append`, unknown flags, or `--discard` passed to other commands with exit `1` and usage lines.

- [ ] **`record <k>`**
  - Validate `k` is a positive integer matching `/^[1-9]\d*$/` and `1 <= k <= testBatches.length`.
  - Preconditions (fail exit `1`):
    1. `.security/manifest.json` exists, is valid, and **every batch in `manifest.batches` is recorded**.
    2. `.security/test-manifest.json` exists and passes `loadExistingTestManifest` schema validation (shared with `create` precondition #4, mirroring `engine.mjs:737-834`):
       - Root is a plain object with `schemaVersion === 1`, non-empty string `rulesSha256`, and string `manifestTask`.
       - `eligible`, `notApplicable`, and `noTest` are arrays of unique valid rule ID strings (present in `maps.ruleById`), pairwise disjoint across the three arrays.
       - `testBatches` is an array where entry `i` is a plain object with `n === i + 1`, boolean `recorded`, and `rules` an array of unique valid rule ID strings (no duplicates across batches; flattened `testBatches` rule IDs match `eligible` in order via `arraysEqual`).
       - `outcomes` is a plain object where every key is a valid rule ID in `eligible` and every value is a plain object with `status` in `VERIFIED | FAILED | BLOCKED`, integer `attempts` in `1..3` (and strictly `3` when `status === "FAILED"`), string `evidence`, string `note`, and integer `testBatch` in `1..testBatches.length` pointing to the batch that contains that rule ID.
    3. **B7 staleness guard:** `testManifest.rulesSha256 === rulesSha256`, `testManifest.manifestTask === manifest.task`, and recomputing `{ eligible, notApplicable, noTest }` from current `manifest.json` still matches `testManifest.{ eligible, notApplicable, noTest }` (as sets/arrays). If any check fails (e.g., `manifest.json` was manually edited or rules/task changed), exit `1`:
       - If any test batch in `testManifest.testBatches` is already `recorded === true`, tell the agent to **ask the user before running `TestEngine.mjs create --discard`** (since discarding wipes recorded test outcomes).
       - Otherwise (0 test batches recorded yet), tell the agent to run `TestEngine.mjs create --discard`.
    4. All earlier test batches `1..k-1` have `recorded === true`.
    5. `.security/TEST_<k>.md` exists and is a regular file.
  - Parse `.security/TEST_<k>.md` (`parseTestMarkdown` mirroring `parseBatchMarkdown`):
    - Heading regex: `/^### ([A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2}) ·/`
    - Fields per block: `**Test:**`, `**Status:**`, `**Attempts:**`, `**Evidence:**`, `**Note:**`
    - Unwrap backticks on `**Status:**` via `unwrapBackticks(..., { allowInnerBackticks: false })` (matching `engine.mjs:2475-2477`).
    - Reject duplicate headings, unexpected rule IDs not in test batch `k`, missing headings, duplicate fields, and missing fields.
    - Reject if `**Test:**` text differs from `collapseNewlines(canonicalRule.test)` (do not edit Test text).
    - Do **not** expect or require a `**Rule:**` line.
  - Validate `Status`, `Attempts`, `Evidence`, `Note` using the matrix in Section 2.5. Collect all errors before calling `fail(1, errors)`.
  - On zero errors: merge outcomes into `testManifest.outcomes` (sorted by rule ID via `cmpAsc`), set `testBatches[k - 1].recorded = true`, re-render and atomically write `.security/TEST_STATUS.md` and `.security/test-manifest.json`.
  - Print summary line: `Recorded TEST_<k> (VERIFIED <n> · FAILED <n> · BLOCKED <n>). NEXT: <next step>`.

- [ ] **`rule <ruleId>`**
  - Validate exactly 1 argument matching `RULE_ID_RE` and present in `maps.ruleById` (otherwise exit `1` with clear error).
  - Print exactly 2 lines (no `**Test:**`, no unrelated rules, no `SECURITY_RULES_JSON.json` dumps):
```markdown
### <ruleId> · <L1|L2|L3> · <tag> · <subId> — <categoryName> › <subName>
**Rule:** <collapseNewlines(rule.rule)>
```
  - Purpose: lightweight on-demand lookup when an attempt fails, without violating Hard Rules 2 or 7.

### 2.4 File Formats & Schemas

- [ ] **`.security/test-manifest.json` schema:**
```json
{
  "schemaVersion": 1,
  "engineVersion": "1.0.0",
  "rulesSha256": "<sha256>",
  "manifestTask": "<manifest.task>",
  "eligible": ["<ruleId>"],
  "notApplicable": ["<ruleId>"],
  "noTest": ["<ruleId>"],
  "testBatches": [{ "n": 1, "rules": ["<ruleId>"], "recorded": false }],
  "outcomes": {
    "<ruleId>": {
      "status": "VERIFIED | FAILED | BLOCKED",
      "attempts": 1,
      "evidence": "...",
      "note": "...",
      "testBatch": 1
    }
  }
}
```

- [ ] **`.security/TEST_<k>.md` format (tests only — NO `**Rule:**` line):**
  - Top lines (mirroring `engine.mjs:1363-1364`):
```markdown
# TEST <k> of <M> — <task>
**Profile:** Tier <tier> · CI rules <ON|OFF> · IaC rules <ON|OFF> · **Tests in this batch:** <count>
```
  - Entry format (grouped under subcategory headings mirroring `engine.mjs:1379-1389`: emit `## <subId> · <categoryName> › <subName>` via `formatSubHeading(rule)` whenever `getRuleSubId(rule)` changes, and append ` (continued)` to the first heading of `TEST_<k>.md` when `k > 1` and `prevTestBatchLastSub === subId`):
```markdown
## <subId> · <categoryName> › <subName>
### <ruleId> · L1 · code · from BATCH_2
**Test:** <test text>
**Status:** PENDING
**Attempts:** 0
**Evidence:**
**Note:**
```
  - Header `"## How to complete this test batch"` must document:
    - Valid statuses (`VERIFIED`, `FAILED`, `BLOCKED`)
    - Max 3 attempts rule (update `**Attempts:**` after every attempt)
    - External blockers (mark `BLOCKED` immediately without wasting retries when genuinely unavailable locally: missing API key, provider limit/quota, missing CI scanner binary like `zizmor`/`actionlint`/`pinact`, or missing local runtime/environment such as Playwright/headless browser, Docker, database/queue, or live HTTP/GraphQL/gRPC server)
    - False `DONE`/`ALREADY_MET` from Phase 6 (since `TEST_k.md` has no `NOT_APPLICABLE` status: never fake `VERIFIED` or burn 3 retries to mark `FAILED`; mark `BLOCKED` with proof + explanation, or ask the user before re-recording the earlier `BATCH_k.md` and running `create --discard`)
    - On-demand lookup command for failed attempts: `node <SKILL_DIR>/scripts/TestEngine.mjs rule <ruleId>`
    - Evidence formats (same as `BATCH_k.md`: `path/to/file.ext:LINE`, `path/to/file.ext:START-END`, `search:"REGEX" in path/ -> N matches`, separated by `; `)
    - Do not edit `**Test:**` text
    - Command to run when done: `node <SKILL_DIR>/scripts/TestEngine.mjs record <k>`

- [ ] **`.security/TEST_STATUS.md` format (self-contained report — holds BOTH `Rule:` and `Test:` text, looked up from `maps.ruleById` so `test-manifest.json` stays compact; note that `BATCH_STATUS.md` itself does not store rule text, only `BATCH_k.md` does):**
  - Title: `# Security Test Status`
  - Notice line: ``> Generated by TestEngine <version>. Do not edit — run `record` to update.``
  - `**Task:** <manifestTask>`
  - `**Profile:** Tier <tier> (<L1 rules|L1+L2 rules|L1+L2+L3 rules>) · CI rules <ON|OFF> · IaC rules <ON|OFF>` (read from `manifest.json`, mirroring `engine.mjs:1502`)
  - `**Progress:** <recordedCount> / <totalTestBatches> test batches recorded · <resolvedCount> / <eligibleCount> tests resolved`
  - `**Summary:** VERIFIED <verifiedCount> · FAILED <failedCount> · BLOCKED <blockedCount> · NOT_APPLICABLE <notApplicableCount> · No executable test <noTestCount>`
  - `**▶ Current test batch:**` one of:
    - `No tests (0 test batches) — go to Phase 8`
    - `All test batches recorded — go to Phase 8`
    - `TEST_<n>.md (<count> tests)`
  - Summary table (when `totalTestBatches > 0`): `| Test batch | Tests | VERIFIED | FAILED | BLOCKED | State |`
  - Outcome sections (actionable sections first so Phase 8 can stop before `VERIFIED`; each section sorted ascending by `ruleId` via `cmpAsc`; each bullet formatted as `- **<ruleId>** · Test batch <testBatch> · <L1|L2|L3> · <tag> · Attempts <attempts>/3 — <subName>`, followed by indented `  - Rule: <collapseNewlines(rule.rule)>`, `  - Test: <collapseNewlines(rule.test)>`, `  - Evidence: <collapseNewlines(outcome.evidence)>`, and `  - Note: <collapseNewlines(outcome.note)>`):
    - `## ❌ FAILED (<count>)`
    - `## 🚧 BLOCKED (<count>)`
    - `## ✅ VERIFIED (<count>)`
  - `## Not tested`:
    - `### NOT_APPLICABLE (<count>)` — list sorted by `cmpAsc` as `- **<ruleId>** · <L1|L2|L3> · <tag> — <subName>` with indented `  - Rule: <collapseNewlines(rule.rule)>` and (only when `rule.test !== undefined`) `  - Test: <collapseNewlines(rule.test)>`, or `- none`
    - `### No executable test (<count>)` — immediately include this reminder line: `> Not covered by Phase 7's automated test pass (these rules have no executable test text in the rulebook and relied on Phase 6 code evidence only). This does NOT mean they are low priority, untestable in real life, or safe to ignore.` Then list sorted by `cmpAsc` as `- **<ruleId>** · <L1|L2|L3> · <tag> — <subName>` with indented `  - Rule: <collapseNewlines(rule.rule)>` (no `Test:` line, since none exists), or `- none`

### 2.5 Validation Rules in `TestEngine.mjs record <k>`

| Status | Attempts | Evidence | Note |
|---|---|---|---|
| `VERIFIED` (test passed) | Integer `1`–`3` | ≥ 1 `file:line` (test or code that passed) | ≥ 20 chars (command run and result) |
| `FAILED` (code itself still fails) | **Must be `3`** | ≥ 1 `file:line` (failing code) | ≥ 20 chars (failure output) |
| `BLOCKED` (external blocker: missing API key, provider limit/quota, or missing local tool/runtime/service — e.g., CI scanner binary, Playwright/browser, Docker, DB, or live test server — or a false `DONE`/`ALREADY_MET` from Phase 6) | Integer `1`–`3` (do not force 3 retries for a missing key, environment, or non-applicable rule) | ≥ 1 valid item (`file:line` or `search:`) | ≥ 20 chars (what the user must provide/run in CI, or why the Phase 6 rule does not apply) |

**Evidence status check:** `validateEvidenceField` must check `status === "VERIFIED" || status === "FAILED"` (not `DONE`/`ALREADY_MET` from `engine.mjs:2865`) when requiring `fileRefCount >= 1`.

**`Status` & `Attempts` parsing contract:**
- Unwrap backticks on both `**Status:**` (in `parseTestMarkdown`, matching `engine.mjs:2475-2477`) and `**Attempts:**` using `unwrapBackticks(..., { allowInnerBackticks: false })` so `` **Status:** `VERIFIED` `` and `` **Attempts:** `2` `` are accepted.
- If `Status === "PENDING"`, record the `PENDING` error and `continue` immediately (matching `engine.mjs:2989-2992`) so empty `Attempts`/`Evidence`/`Note` fields do not produce noisy follow-on errors.
- Strictly match integer values `1`, `2`, or `3` (`/^[1-3]$/`).
- Reject with exit `1`: `Status` = `PENDING`, invalid status, `Attempts` = `0`, negative numbers, non-integers (e.g. `2/3`), values > `3`, or `FAILED` with `Attempts` != `3`.

---

## Step 3: Surgical Updates to `scripts/engine.mjs` (B4 + `STATUS_NO_BATCHES`)

Apply only these edits to [engine.mjs](file:///c:/TOP_SKILL/scripts/engine.mjs):

- [ ] **`STATUS_NO_BATCHES` (`L140-L141`):** change `then go to Phase 7` → `then go to Phase 8`.
- [ ] **`USAGE_LINES` (`L159-L166`):** update `clean` line to document `[--keep-manual] [--keep-test-status]`.
- [ ] **File-name regexes & `isRunOutputName` (`L434-L443`):**
  - Add `TEST_FILE_RE` matching `/^TEST_\d+\.md$/i` on Windows and `/^TEST_\d+\.md$/` otherwise.
  - `isRunOutputName(name)` (used by fresh `run` and `run --discard`) must also return `true` for `TEST_FILE_RE`, `TEST_STATUS.md`, and `test-manifest.json` (case-insensitive on Windows).
- [ ] **`isCleanableRunFileName` (`L445-L459`):**
  - Signature: `function isCleanableRunFileName(name, { keepManual = false, keepTestStatus = false } = {})`.
  - Always return `false` for `profile.json`.
  - Always return `true` for `BATCH_FILE_RE`, `TEST_FILE_RE`, `BATCH_STATUS.md`, `selection.json`, `manifest.json`, and `test-manifest.json`.
  - Return `true` for `MANUAL_RULES.md` only when `!keepManual`.
  - Return `true` for `TEST_STATUS.md` only when `!keepTestStatus` (never silently kept by `--keep-manual`).
- [ ] **`cmdClean` (`L3078-L3182`):**
  - Accept `--keep-test-status` (combinable with `--keep-manual`; unknown flags still exit `1`).
  - Pass `{ keepManual, keepTestStatus }` into `isCleanableRunFileName`.
  - Track `let testStatusKept = false;` alongside `manualKept`, set it when skipping `TEST_STATUS.md`, and push `"TEST_STATUS.md"` to `kept` for the summary output.
- [ ] **One-way test-file lock helper (`hasAnyTestFile`) in `cmdRun --append` and `cmdRecord`:**
  - Add `hasAnyTestFile()` checking `.security/` for `test-manifest.json`, `TEST_STATUS.md` (both case-insensitive on Windows), or any file matching `TEST_FILE_RE` (already `/i` on Windows).
  - In `cmdRun` when `append` is `true`, fail exit `1`: `"Cannot use --append after test files have been created (.security/test-manifest.json, TEST_STATUS.md, or TEST_*.md exists). Scope is locked once Phase 7 testing starts — do not add categories or subcategories."`
  - In `cmdRecord`, right after confirming `manifest.json` exists, fail exit `1`: `"Cannot re-record BATCH_*.md after test files have been created (.security/test-manifest.json, TEST_STATUS.md, or TEST_*.md exists). Phase 6 batches are locked once Phase 7 testing starts — mark a false DONE/ALREADY_MET as BLOCKED in TEST_k.md instead (or start a fresh run with \`run --discard\`)."`
  - *(Phase 6 scope growth and batch re-recording before `TestEngine.mjs create` are unaffected. Fresh `run` and `run --discard` still delete all test files via `isRunOutputName`, and `run --discard` remains the full reset escape hatch.)*
- **Do not change:** `STATUS_ALL_RECORDED`, `.gitignore` / `cmdInit`, `cmdRun` batch generation, or `cmdIndex`.

---

## Step 4: Update `SKILL.md`

Edit [SKILL.md](file:///c:/TOP_SKILL/SKILL.md) with these exact updates:

- [ ] **Header (`L8`):** add `TEST_ENGINE` = `node <SKILL_DIR>/scripts/TestEngine.mjs` right next to `ENGINE`.
- [ ] **Hard Rules (`L12-L17`):**
  - **Rule 2 & Rule 4:** update *"the engine"* to cover both `engine.mjs` and `TestEngine.mjs`.
  - **Rule 3:** include `TEST_STATUS.md` and `test-manifest.json` (`BATCH_STATUS.md`, `MANUAL_RULES.md`, `manifest.json` written only by `engine.mjs`; `TEST_STATUS.md`, `test-manifest.json` written only by `TestEngine.mjs`).
  - **Rule 7:** change *"one batch file"* → *"one batch or test file"*.
- [ ] **Phase 1 step 1 (`L29`):** if `.security/manifest.json` exists, read the top of `.security/BATCH_STATUS.md` (and top of `.security/TEST_STATUS.md` if it exists) to determine the run's phase:
  - Batches unfinished (neither `"All batches recorded"` nor `"No automatable rules (0 batches)"`) → **Phase 6** (Phase 6 resume steps).
  - `"No automatable rules (0 batches)"` → **Phase 6** (finish the 0-batch task → Phase 8), not Phase 7.
  - `"All batches recorded"` and `TEST_STATUS.md` missing → **Phase 7** step 1 (`TEST_ENGINE create`).
  - `"All batches recorded"` and `TEST_STATUS.md` unfinished (neither `"All test batches recorded"` nor `"No tests (0 test batches)"`) → **Phase 7** (Phase 7 resume steps).
  - `"All batches recorded"` and `TEST_STATUS.md` finished (`"All test batches recorded"` or `"No tests (0 test batches)"`) → **Phase 8** (Report and clean up).
  - Same task → jump straight to that phase.
  - Different task → ask the user to resume or discard, showing current progress (`<x>/<N> batches recorded`; when `TEST_STATUS.md` or `test-manifest.json` exists, also show `<y>/<M> test batches recorded`); **Resume jumps to whichever phase (6, 7, or 8) the previous run is in** (not hardcoded to Phase 6); **Discard uses `ENGINE run --discard` in Phase 5**.
- [ ] **Phase 6 (`L68`, `L72`):**
  - 0-batch branch (`L68`): change `continue to Phase 7` → `continue to Phase 8`.
  - Step 3 (`L72`): remove the stale sentence `"Use each Test line as the acceptance criterion."` (B2).
  - Step 4 (quick build/test per batch): **leave unchanged**.
- [ ] **Insert new `## Phase 7 - Test, one test batch at a time`:**
  1. Run `TEST_ENGINE create` and fix errors until it exits `0`.
  2. If `TEST_STATUS.md` says `"No tests"`, go to Phase 8.
  3. Repeat until `TEST_STATUS.md` says `"All test batches recorded"`:
     - Read the top of `.security/TEST_STATUS.md` (through the summary table, before the outcome sections — avoids pulling all prior `Rule:` and `Test:` texts into context on every batch) and note current test batch `k`.
     - Read only `.security/TEST_k.md`.
     - Run each test (max `3` attempts):
       - If an attempt fails, run `TEST_ENGINE rule <ruleId>` to look up the original rule before fixing the code and retrying.
       - Apply Phase 6's **provider matching** so unused providers do not cause false `BLOCKED`.
       - **Never weaken or remove assertions just to make a failing test pass.**
       - **External blockers (for both `code` and `ci` rules):** mark `BLOCKED` immediately without wasting retries (do not fake `VERIFIED` or burn 3 tries to mark `FAILED`) when a required dependency is genuinely absent from the local environment — including missing API keys, provider limits/quotas, missing local CI scanner binaries for the `16` `ci` test rules (e.g., `zizmor`, `actionlint`, `pinact`), or missing local runtimes/tooling/services required by `code` test rules (e.g., Playwright/Chromium or headless browser setup for E2E auth/UI flows, Docker, local database/queue, or a live HTTP/GraphQL/gRPC test server). Only use `BLOCKED` when the project genuinely lacks that tool/service locally (if an equivalent harness, mock, or local runner already exists in the repo, run it instead). Record concrete proof and state in `Note` exactly which key, quota, tool, runtime, or environment the user must provide or run in CI.
       - **If a Phase 7 test exposes a false `DONE` or `ALREADY_MET` from Phase 6:** because `TEST_k.md` only allows `VERIFIED`, `FAILED`, and `BLOCKED` (no `NOT_APPLICABLE`), never fake `VERIFIED` and never burn 3 retries to mark `FAILED`. Mark `BLOCKED` (`Attempts:` `1`–`3` — keep the actual attempt count so far; `1` if caught before retrying) with concrete proof (`file:line` or `search:` with exact match count) and a `Note` starting with `"False DONE/ALREADY_MET from Phase 6 — rule does not apply because ...; applies if ..."` so testing finishes and Phase 8 surfaces it clearly. Never go back to edit or re-record `BATCH_*.md` — Phase 6 batches are permanently locked once test files exist (`engine.mjs record` rejects it with exit `1`).
       - **Update `**Attempts:**` in `TEST_k.md` after every attempt** so an interrupted session continues from the saved count.
     - Fill `Status`, `Attempts`, `Evidence`, and `Note`.
     - Run `TEST_ENGINE record k` and fix errors until exit `0`.
  4. **If resuming an interrupted test run** (mirror of Phase 6, except reading only the summary table):
     - Read only the top of `.security/TEST_STATUS.md` (through the summary table, before the outcome sections — avoids pulling prior `Rule:` and `Test:` texts into context) and note current test batch `k`.
     - Run `git status` and `git diff` (if Git repo).
     - Open current `.security/TEST_k.md`; never blindly trust entries already marked `VERIFIED`, `FAILED`, or `BLOCKED`; continue `PENDING` tests from their written `Attempts` count.
     - Run `TEST_ENGINE record k`.
  5. **Scope is locked once test files are created:** never modify `selection.json`, never add categories or subcategories, never run `ENGINE run --append`, and never edit or re-record any `BATCH_*.md` during Phase 7 (`engine.mjs` rejects both `run --append` and `record` with exit `1`). Fix tests within the existing rules and tests only; if a failure genuinely requires a new security area outside the current selection, mark that test `FAILED` (after 3 attempts) or `BLOCKED` (per its cause) and report it in Phase 8 as requiring a follow-up run. (Only a full reset via `ENGINE run --discard` starts over from Phase 5.)
  6. When all test batches are finished, if any code was edited during test retries, re-run the project's full build and test suite before going to Phase 8.
- [ ] **Renumber old Phase 7 → `## Phase 8 - Report and clean up`:**
  1. **Before running cleanup**, read these files (so `BATCH_STATUS.md` is not deleted before its data is captured, and so resuming straight into Phase 8 from Phase 1 has everything):
     - `.security/BATCH_STATUS.md`: read the top through the batch summary table (sum the `DONE`, `ALREADY_MET`, and `NOT_APPLICABLE` columns — there is no totals line; for a 0-batch run, all three counts are `0`), plus the `## ⏭️ Skipped by profile` section (skip the verbose `DONE`/`ALREADY_MET`/`NOT_APPLICABLE` rule-by-rule lists unless the user asks).
     - `.security/MANUAL_RULES.md`: read in full to list every manual rule (or note none if it says `"No manual rules for this selection."`).
     - `.security/TEST_STATUS.md` (if it exists): read from the top **through `## 🚧 BLOCKED` (stopping before `## ✅ VERIFIED`)** unless the user asks for passing tests or the full no-test list — the top `**Summary:**` line already contains `VERIFIED`, `FAILED`, `BLOCKED`, `NOT_APPLICABLE`, and `No executable test` counts.
     - Report the `DONE` / `ALREADY_MET` / `NOT_APPLICABLE` counts, every manual rule, and every skipped rule; if `TEST_STATUS.md` existed, also report the `VERIFIED` / `FAILED` / `BLOCKED` counts, every `FAILED` and `BLOCKED` test (including any flagged false `DONE`/`ALREADY_MET` from Phase 6), and the **`No executable test` count** with an explicit reminder that **"No executable test" means "not covered by Phase 7's automated test pass (relied on Phase 6 code evidence only)" — NOT low priority, untestable in real life, or safe to ignore** (this list includes all `106` `infra` rules plus `91` `ci` and `161` `code` rules, including critical `L1_MVP` controls such as hashing password-reset/magic-link tokens and RLS column-level write protection).
  2. **Only after step 1's reads and report data are complete**, run `ENGINE clean --keep-manual --keep-test-status` (keeps `profile.json`, `MANUAL_RULES.md`, and `TEST_STATUS.md` if present; deletes `BATCH_STATUS.md`, `BATCH_1..N.md`, `selection.json`, `manifest.json`, `TEST_1..M.md`, and `test-manifest.json`).
  3. Ask which (if any) of `MANUAL_RULES.md` and `TEST_STATUS.md` to keep:
     - Keep both → leave them (never commit them).
     - Keep only `TEST_STATUS.md` → run `ENGINE clean --keep-test-status`.
     - Keep only `MANUAL_RULES.md` → run `ENGINE clean --keep-manual`.
     - Keep neither → run `ENGINE clean`.

---

## Step 5: Update `README.md`

Edit [README.md](file:///c:/TOP_SKILL/README.md):

- [ ] **"How it works" section:** add a Test step (`TestEngine.mjs` creates `TEST_1..M.md` and `TEST_STATUS.md`, runs up to 3 attempts, records `VERIFIED`/`FAILED`/`BLOCKED`), and update the Cleanup line to mention `--keep-manual --keep-test-status`.
- [ ] **Files table:** add rows for:
  - `.security/test-manifest.json` | `TestEngine` | `no`
  - `.security/TEST_STATUS.md` | `TestEngine only` | `no, unless --keep-test-status`
  - `.security/TEST_1.md … TEST_M.md` | `TestEngine; agent fills Status/Attempts/Evidence/Note` | `no`

---

## Step 6: End-to-End Verification

Run each check and confirm expected exit code and output (on Windows PowerShell 5.1, run commands individually or chain with `;` rather than `&&`):

- [ ] **1. Syntax & build-rules parity:**
  - `node --check scripts/engine.mjs` → exit `0`
  - `node --check scripts/TestEngine.mjs` → exit `0`
  - `node scripts/build-rules.mjs --check` → exit `0`, prints `OK`
  - `node scripts/build-rules.mjs` then `git diff --exit-code SECURITY_RULES_JSON.json` → exit `0` (byte-identical JSON)
  - Verify `build-rules.mjs` rejects malformed `TEST:` lines (temporarily test dangling `TEST:`, single-space `TEST: `, and multi-space whitespace-only `TEST:   ` — restore `SECURITY_RULES.txt` immediately afterward, or run against an isolated temp copy of the script + txt): each must exit `1` with `"empty or malformed TEST: clause"`, leaving `SECURITY_RULES.txt` and `SECURITY_RULES_JSON.json` unchanged.
- [ ] **2. End-to-end flow in an isolated temp project:**
  - `engine.mjs init` → write `.security/profile.json` + `.security/selection.json` → `engine.mjs run`
  - Fill & `engine.mjs record` every batch (include ≥ 1 `NOT_APPLICABLE` rule and ≥ 1 rule with no `test` field)
  - Verify `TestEngine.mjs create` before all batches are recorded → exits `1`
  - Verify `engine.mjs run --append` works normally **before** `TestEngine.mjs create` (Phase 6 scope growth unaffected)
  - Finish recording all batches, then `TestEngine.mjs create` → exits `0`; verify:
    - `NOT_APPLICABLE` and no-test rules are excluded from `TEST_*.md` and listed in `TEST_STATUS.md` under `Not tested`
    - Every `TEST_k.md` contains ≤ `15` tests
    - No `TEST_k.md` contains a `**Rule:**` line
  - Verify `TestEngine.mjs create` a second time (without `--discard`) → exits `1`
  - Verify `TestEngine.mjs create --append` → exits `1` (unknown flag; no append mode)
  - Verify `engine.mjs run --append` **after** `TestEngine.mjs create` → exits `1` (scope locked once test files exist)
  - Verify `TestEngine.mjs rule <validId>` → exits `0` and prints exactly the 2-line format (`### <ruleId> · ...` and `**Rule:** ...`); `<invalidId>` → exits `1`
  - Verify `TestEngine.mjs create --discard` fails safely when `manifest.json` is invalid/missing or has an unrecorded batch while test files already exist → exits `1` and leaves existing `TEST_*.md`, `TEST_STATUS.md`, and `test-manifest.json` untouched.
  - Verify `TestEngine.mjs record` error paths (each must exit `1`):
    - `FAILED` with `Attempts: 2`
    - `Attempts: 0`
    - `Attempts: 4`
    - Non-integer `Attempts: 2/3`
    - `Status: PENDING` (emits only the `PENDING` error for that rule — no noisy follow-on `Attempts`/`Evidence`/`Note` errors)
    - Edited `**Test:**` text
    - Recording `TEST_2` before `TEST_1`
    - `VERIFIED` with `search:`-only evidence (no `file:line`)
    - `FAILED` (`Attempts: 3`) with `search:`-only evidence (no `file:line`)
  - Verify `TestEngine.mjs record` happy paths (exit `0`):
    - Mix of `VERIFIED`, `FAILED` (`Attempts: 3`), and `BLOCKED` (`Attempts: 1`, including `search:`-only evidence)
    - Backtick-wrapped `` **Status:** `VERIFIED` `` and `` **Attempts:** `2` `` accepted
    - `TEST_STATUS.md` top `**Summary:**` line contains all 5 counts (`VERIFIED`, `FAILED`, `BLOCKED`, `NOT_APPLICABLE`, `No executable test`), table and final status line match outcomes, and sections appear in order `FAILED` → `BLOCKED` → `VERIFIED` → `Not tested`
    - `TEST_STATUS.md` includes both `  - Rule:` and `  - Test:` lines matching `SECURITY_RULES_JSON.json` under every `VERIFIED`/`FAILED`/`BLOCKED` entry, `  - Rule:` (and `  - Test:` only when present) under `NOT_APPLICABLE`, and the Phase-6-evidence-only reminder line plus `  - Rule:` (with no `Test:` line) under `No executable test`
    - `TEST_STATUS.md` retains all `Rule:` and `Test:` text even after `engine.mjs clean --keep-test-status` (while `TEST_k.md` files still contain zero `**Rule:**` lines)
    - `TEST_k.md` header documents broadened external blockers (keys/quotas, CI scanners, Playwright/browsers, Docker, DBs, live servers) and the false `DONE`/`ALREADY_MET` handling rule
  - Verify one-way lock in `engine.mjs record` + B7 staleness guard in `TestEngine.mjs record`:
    - After `TestEngine.mjs create`: `engine.mjs record 1` exits `1` (both with all test files present and with only `TEST_STATUS.md` present); `engine.mjs run --append` also exits `1` with only `TEST_STATUS.md` present
    - Before any test batch is recorded: simulate manual `manifest.json` drift flipping an outcome between `NOT_APPLICABLE` and `DONE` → `TestEngine.mjs record 1` exits `1` (tells agent to run `create --discard`)
    - After `TEST_1` is already recorded: simulate manual `manifest.json` drift flipping an outcome → `TestEngine.mjs record 2` exits `1` (tells agent to **ask the user** before running `create --discard`)
  - Verify `engine.mjs clean` flag independence:
    - `clean --keep-manual` keeps `MANUAL_RULES.md` + `profile.json`, deletes `TEST_STATUS.md`, `TEST_*.md`, `test-manifest.json`
    - `clean --keep-test-status` keeps `TEST_STATUS.md` + `profile.json`, deletes `MANUAL_RULES.md`, `TEST_*.md`, `test-manifest.json`
    - `clean --keep-manual --keep-test-status` keeps `MANUAL_RULES.md`, `TEST_STATUS.md`, `profile.json`, deletes the rest
    - plain `clean` deletes both `MANUAL_RULES.md` and `TEST_STATUS.md` (keeps `profile.json`)
  - Verify `engine.mjs run --discard` deletes old `TEST_*.md`, `TEST_STATUS.md`, and `test-manifest.json`.
  - Verify **0-batch build run** (selection containing only `human` rules or no automatable rules for the profile): `engine.mjs run` writes `BATCH_STATUS.md` pointing to `Phase 8` (not `Phase 7`), and `engine.mjs record 1` exits `1` referencing `Phase 8`.
  - Verify **0-test-batch test run** (all recorded build rules are `NOT_APPLICABLE` or have no `test` field): `TestEngine.mjs create` exits `0`, creates zero `TEST_*.md` files, writes `test-manifest.json` with `testBatches: []`, and writes `TEST_STATUS.md` with `"No tests (0 test batches) — go to Phase 8"` (plus `Rule:` lines under `Not tested` and the Phase-6-evidence-only reminder under `No executable test`).
  - Clean up the temp project afterward.
- [ ] **3. Engine output regression check:**
  - Verify `engine.mjs` `BATCH_1..N.md` and non-zero `BATCH_STATUS.md` output remain byte-identical for the same selection (only 0-batch `STATUS_NO_BATCHES` changes `Phase 7` → `Phase 8`).

## Resolved Decisions Summary
1. **`TEST_STATUS.md` cleanup:** deleted by plain `clean` and by a new `run`/`run --discard`; kept only when `--keep-test-status` is passed (separate from `--keep-manual`; combinable).
2. **435 rules without test text:** intentionally stripped as non-executable; skipped like `NOT_APPLICABLE` and listed under `No executable test` in `TEST_STATUS.md` with an explicit reminder (both in `TEST_STATUS.md` and Phase 8) that they were **not covered by Phase 7's automated test pass (relied on Phase 6 code evidence only)** — not low priority, untestable in real life, or safe to ignore.
3. **`build-rules.mjs`:** fixed in Step 1; JSON output remains byte-identical.
4. **`.gitignore`:** unchanged; `/.security/*` already ignores all test files.
5. **One-way lock after test creation (no `--append`, no going back to `BATCH_*.md`):** `TestEngine.mjs` has no `--append` mode, `engine.mjs run --append` and `engine.mjs record` both exit `1` once `.security/test-manifest.json`, `TEST_STATUS.md`, or any `TEST_*.md` exists (case-insensitive on Windows), and `SKILL.md` forbids adding categories/subcategories or editing `BATCH_*.md` during Phase 7. Only a full reset via `engine.mjs run --discard` starts over from Phase 5. `TestEngine.mjs record` still keeps the B7 staleness guard as defense-in-depth against manual edits to `manifest.json` or rule drift.
6. **Rule lookup & self-contained `TEST_STATUS.md`:** active `TEST_k.md` checklists contain tests only (no `**Rule:**` line), and `TestEngine.mjs rule <ruleId>` fetches a single rule in a fixed 2-line format on demand when an attempt fails before retrying. `TEST_STATUS.md` stores **both** `Rule:` and `Test:` text (looked up from `maps.ruleById`, keeping `test-manifest.json` compact) under `FAILED`/`BLOCKED`/`VERIFIED`, `Rule:` (plus `Test:` when present) under `NOT_APPLICABLE`, and `Rule:` under `No executable test` — intentionally richer than `BATCH_STATUS.md` (which does not store rule text) so keeping `TEST_STATUS.md` after cleanup preserves full context. During Phase 7 iterations and when resuming, the agent reads only the top of `TEST_STATUS.md` (through the summary table) to avoid loading prior `Rule:`/`Test:` entries into context. `TEST_STATUS.md` puts all 5 counts in a top `**Summary:**` line and orders sections `FAILED` → `BLOCKED` → `VERIFIED` → `Not tested` so Phase 8 stops before `VERIFIED`.
7. **False `DONE`/`ALREADY_MET` in Phase 7:** since `TEST_k.md` has no `NOT_APPLICABLE` status and Phase 6 batches are permanently locked once test files exist (`engine.mjs record` exits `1`), never fake `VERIFIED`, never burn 3 retries to mark `FAILED`, and never go back to edit `BATCH_*.md`. Mark `BLOCKED` (`Attempts:` `1`–`3` — keep the actual attempt count so far; `1` if caught before retrying) with proof and a clear explanation starting with `"False DONE/ALREADY_MET from Phase 6 — ..."` so testing completes and Phase 8 flags it.
8. **Broadened external blockers:** immediate `BLOCKED` (1–3 attempts, no wasted retries) applies to **both** `ci` and `code` test rules when the required dependency is genuinely missing locally — API keys, provider quotas/limits, CI scanner binaries (`zizmor`, `actionlint`, `pinact`), Playwright/Chromium/headless browsers, Docker, databases/queues, or live HTTP/GraphQL/gRPC test servers — with concrete proof and a note naming what the user must provide or run in CI.
