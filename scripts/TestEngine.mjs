import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import process from "node:process";

// ============================================================================
// Constants
// ============================================================================

const ENGINE_VERSION = "1.0.0";
const TEST_BATCH_SIZE = 15;
const RULES_FILE = "SECURITY_RULES_JSON.json";

const TIER_RANK = {
  L1_MVP: 1,
  L2_PRODUCTION_SAAS: 2,
  L3_ENTERPRISE_REGULATED: 3,
};

const PROFILE_TIER_RANK = {
  L1: 1,
  L2: 2,
  L3: 3,
};

const VALID_TAGS = new Set(["code", "ci", "infra", "human"]);
const RULE_ID_RE = /^[A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2}$/;

const TIER_SHORT = {
  L1_MVP: "L1",
  L2_PRODUCTION_SAAS: "L2",
  L3_ENTERPRISE_REGULATED: "L3",
};

const PROFILE_TIER_DESC = {
  L1: "L1 rules",
  L2: "L1+L2 rules",
  L3: "L1+L2+L3 rules",
};

const SKILL_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PROJECT_ROOT = process.cwd();
const SKILL_REL = toPosix(path.relative(PROJECT_ROOT, SKILL_DIR));
const SECURITY_DIR = path.join(PROJECT_ROOT, ".security");
const IS_WIN = process.platform === "win32";
const REAL_PROJECT_ROOT = (() => {
  try {
    return fs.realpathSync(PROJECT_ROOT);
  } catch {
    return PROJECT_ROOT;
  }
})();
const REAL_SKILL_DIR = (() => {
  try {
    return fs.realpathSync(SKILL_DIR);
  } catch {
    return SKILL_DIR;
  }
})();
const REAL_SKILL_REL = toPosix(path.relative(REAL_PROJECT_ROOT, REAL_SKILL_DIR));

const SEARCH_MAX_DEPTH = 16;
const SEARCH_MAX_ENTRIES = 20000;
const SEARCH_MAX_FILE_BYTES = 1024 * 1024;
const VALID_TEST_STATUSES = new Set(["VERIFIED", "FAILED", "BLOCKED"]);
const SCAN_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "vendor",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  "coverage",
  ".security",
]);

const STATUS_NO_TESTS = "No tests (0 test batches) — go to Phase 8";
const STATUS_ALL_TEST_RECORDED = "All test batches recorded — go to Phase 8";
const TEST_FILE_RE = IS_WIN ? /^TEST_\d+\.md$/i : /^TEST_\d+\.md$/;
const ATTEMPTS_RE = /^[1-3]$/;

const NO_EXECUTABLE_TEST_REMINDER =
  "> Not covered by Phase 7's automated test pass (these rules have no executable test text in the rulebook and relied on Phase 6 code evidence only). This does NOT mean they are low priority, untestable in real life, or safe to ignore.";

const USAGE_LINES = [
  "node <SKILL_DIR>/scripts/TestEngine.mjs <command> [flags]",
  "  create [--discard]   create TEST_1..M.md + TEST_STATUS.md from recorded batches",
  "  record <k>           validate TEST_k outcomes, update TEST_STATUS",
  "  rule <ruleId>        print single rule text on demand (2 lines)",
];

// ============================================================================
// Core Utils (copied verbatim from scripts/engine.mjs)
// ============================================================================

function sha256(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function writeAtomic(filePath, text) {
  const tmpPath = `${filePath}.tmp`;
  try {
    fs.writeFileSync(tmpPath, text, "utf8");
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure
    }
    fail(1, [`Failed to write ${toPosix(path.relative(PROJECT_ROOT, filePath))}: ${err.message}`]);
  }
}

function toPosix(p) {
  return String(p).replace(/\\/g, "/");
}

function fail(code, lines) {
  for (const line of lines) {
    process.stderr.write(`${line}\n`);
  }
  process.exit(code);
}

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function cmpAsc(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function collapseNewlines(text) {
  return String(text).replace(/[\r\n\u2028\u2029]+/g, " ").trim();
}

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function normalizeForCompare(relPosix) {
  return IS_WIN ? relPosix.toLowerCase() : relPosix;
}

function isEscapingRelPath(relPosix) {
  return relPosix === ".." || relPosix.startsWith("../") || path.isAbsolute(relPosix);
}

function isInsideSecurityDirRel(relPosix) {
  const norm = normalizeForCompare(relPosix);
  return norm === ".security" || norm.startsWith(".security/");
}

function matchesSkillRelCandidate(relPosix, candidate) {
  if (candidate === "") return true;
  if (isEscapingRelPath(candidate)) return false;
  const normPath = normalizeForCompare(relPosix);
  const normSkill = normalizeForCompare(candidate);
  return normPath === normSkill || normPath.startsWith(`${normSkill}/`);
}

function isInsideSkillDirRel(relPosix) {
  return (
    matchesSkillRelCandidate(relPosix, SKILL_REL) ||
    matchesSkillRelCandidate(relPosix, REAL_SKILL_REL)
  );
}

function validateProjectRelPath(rawPath, { requireFile = false, allowDot = false } = {}) {
  if (typeof rawPath !== "string" || rawPath.trim().length === 0) {
    return { ok: false, error: "path must be a non-empty string" };
  }
  if (rawPath !== rawPath.trim()) {
    return { ok: false, error: `path must not have leading or trailing whitespace: ${JSON.stringify(rawPath)}` };
  }
  if (/[\x00-\x1f]/.test(rawPath)) {
    return { ok: false, error: `path contains control character: ${JSON.stringify(rawPath)}` };
  }
  if (/^[a-zA-Z]:/.test(rawPath) || rawPath.startsWith("/") || rawPath.startsWith("\\")) {
    return { ok: false, error: `path must be project-relative (not absolute): ${rawPath}` };
  }
  if (IS_WIN && rawPath.includes(":")) {
    return { ok: false, error: `path contains invalid character ":": ${rawPath}` };
  }
  if (requireFile && /[\\/]$/.test(rawPath)) {
    return { ok: false, error: `path must refer to a file, not a directory: ${rawPath}` };
  }

  const posixRaw = toPosix(rawPath);
  const rawSegments = posixRaw.split("/");
  if (rawSegments.includes("..")) {
    return { ok: false, error: `path must not contain "..": ${rawPath}` };
  }
  if (IS_WIN) {
    for (const seg of rawSegments) {
      if (seg !== "" && seg !== "." && (seg.endsWith(" ") || seg.endsWith("."))) {
        return { ok: false, error: `path segment has trailing dot or space: ${rawPath}` };
      }
    }
  }

  const normalized = path.posix.normalize(posixRaw).replace(/\/+$/, "");
  if (isEscapingRelPath(normalized) || normalized.startsWith("/")) {
    return { ok: false, error: `path must stay within project root: ${rawPath}` };
  }
  if (!allowDot && (normalized === "" || normalized === ".")) {
    return { ok: false, error: `path must refer to a path inside the project: ${rawPath}` };
  }
  if (isInsideSecurityDirRel(normalized)) {
    return { ok: false, error: `path must not be under .security/: ${rawPath}` };
  }
  if (isInsideSkillDirRel(normalized)) {
    return { ok: false, error: `path must not be under skill directory (${SKILL_REL}): ${rawPath}` };
  }

  const absPath = path.resolve(PROJECT_ROOT, normalized);
  if (!fs.existsSync(absPath)) {
    return { ok: false, error: `path does not exist: ${normalized}` };
  }

  let realTarget;
  try {
    realTarget = fs.realpathSync(absPath);
  } catch (err) {
    return { ok: false, error: `cannot resolve path ${normalized}: ${err.message}` };
  }

  const relReal = toPosix(path.relative(REAL_PROJECT_ROOT, realTarget));
  if (isEscapingRelPath(relReal) || (!allowDot && relReal === "")) {
    return { ok: false, error: `path escapes project root: ${rawPath}` };
  }
  if (isInsideSecurityDirRel(relReal)) {
    return { ok: false, error: `path resolves inside .security/: ${rawPath}` };
  }

  const relToSkill = toPosix(path.relative(REAL_SKILL_DIR, realTarget));
  if (relToSkill === "" || !isEscapingRelPath(relToSkill)) {
    return { ok: false, error: `path resolves inside skill directory: ${rawPath}` };
  }

  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch (err) {
    return { ok: false, error: `cannot stat path ${normalized}: ${err.message}` };
  }
  if (requireFile && !stat.isFile()) {
    return { ok: false, error: `path must be a file, not a directory: ${normalized}` };
  }
  if (/[\\/]$/.test(rawPath) && !stat.isDirectory()) {
    return { ok: false, error: `path ends with slash but is not a directory: ${rawPath}` };
  }
  if (!stat.isFile() && !stat.isDirectory()) {
    return { ok: false, error: `path must be a regular file or directory: ${normalized}` };
  }

  return {
    ok: true,
    relPath: normalized,
    absPath,
    realPath: realTarget,
    relReal,
    isDir: stat.isDirectory(),
  };
}

function chunkArray(items, size) {
  const chunks = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

function arraysEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function isTestOutputName(name, { includeManifest = false } = {}) {
  if (TEST_FILE_RE.test(name)) return true;
  if (IS_WIN) {
    const low = name.toLowerCase();
    if (low === "test_status.md") return true;
    return includeManifest && low === "test-manifest.json";
  }
  if (name === "TEST_STATUS.md") return true;
  return includeManifest && name === "test-manifest.json";
}

function assertWritableRunOutputs(outputNames) {
  if (!fs.existsSync(SECURITY_DIR)) return;
  for (const name of outputNames) {
    const full = path.join(SECURITY_DIR, name);
    if (!fs.existsSync(full)) continue;
    try {
      const stat = fs.lstatSync(full);
      if (stat.isDirectory()) {
        fail(1, [`.security/${name} is a directory; remove it before running`]);
      }
    } catch (err) {
      fail(1, [`Cannot access .security/${name}: ${err.message}`]);
    }
  }
}

function assertNoExistingTestOutputDirs({ includeManifest = false } = {}) {
  if (!fs.existsSync(SECURITY_DIR)) return;
  let entries;
  try {
    entries = fs.readdirSync(SECURITY_DIR, { withFileTypes: true });
  } catch (err) {
    fail(1, [`Cannot read .security/: ${err.message}`]);
  }
  for (const entry of entries) {
    const name = entry.name;
    if (!isTestOutputName(name, { includeManifest })) continue;
    if (entry.isDirectory()) {
      fail(1, [`.security/${name} is a directory; remove it before running`]);
    }
  }
}

function deleteTestOutputFiles({ includeManifest = false } = {}) {
  if (!fs.existsSync(SECURITY_DIR)) return;
  let entries;
  try {
    entries = fs.readdirSync(SECURITY_DIR, { withFileTypes: true });
  } catch (err) {
    fail(1, [`Cannot read .security/: ${err.message}`]);
  }
  for (const entry of entries) {
    const name = entry.name;
    if (!isTestOutputName(name, { includeManifest })) continue;
    if (entry.isDirectory()) {
      fail(1, [`.security/${name} is a directory; remove it before running`]);
    }
    try {
      fs.unlinkSync(path.join(SECURITY_DIR, name));
    } catch (err) {
      fail(1, [`Cannot remove .security/${name}: ${err.message}`]);
    }
  }
}

// ============================================================================
// Rules Loader + Integrity
// ============================================================================

function loadAndVerifyRules() {
  const rulesPath = path.join(SKILL_DIR, RULES_FILE);
  let rawBuf;
  try {
    rawBuf = fs.readFileSync(rulesPath);
  } catch (err) {
    fail(2, [`Integrity error: cannot read ${RULES_FILE}: ${err.message}`]);
  }

  const rulesSha256 = sha256(rawBuf);

  let data;
  try {
    data = JSON.parse(rawBuf.toString("utf8"));
  } catch (err) {
    fail(2, [`Integrity error: invalid JSON in ${RULES_FILE}: ${err.message}`]);
  }

  const errors = [];

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    fail(2, [`Integrity check failed: ${RULES_FILE} root must be an object`]);
  }

  if (data.schemaVersion !== 1) {
    errors.push(`schemaVersion must be 1 (got ${JSON.stringify(data.schemaVersion)})`);
  }

  if (!Array.isArray(data.rules) || !data.stats || data.rules.length !== data.stats.totalRules) {
    errors.push(
      `rules.length (${data.rules?.length}) !== stats.totalRules (${data.stats?.totalRules})`
    );
  }

  if (
    errors.length > 0 ||
    !Array.isArray(data.rules) ||
    !isPlainObject(data.hierarchy) ||
    !Array.isArray(data.hierarchy.pillars) ||
    !Array.isArray(data.hierarchy.parents) ||
    !Array.isArray(data.hierarchy.categories) ||
    !Array.isArray(data.hierarchy.subcategories)
  ) {
    if (!isPlainObject(data.hierarchy)) {
      errors.push("hierarchy must be an object");
    } else {
      for (const k of ["pillars", "parents", "categories", "subcategories"]) {
        if (!Array.isArray(data.hierarchy[k])) {
          errors.push(`hierarchy.${k} must be an array`);
        }
      }
    }
    fail(2, [`Integrity check failed for ${RULES_FILE}:`, ...errors]);
  }

  const pillarIds = new Set();
  for (const p of data.hierarchy.pillars) {
    if (!isPlainObject(p) || typeof p.id !== "string") {
      errors.push("hierarchy.pillars contains invalid entry");
    } else {
      pillarIds.add(p.id);
    }
  }

  const parentIds = new Set();
  for (const p of data.hierarchy.parents) {
    if (!isPlainObject(p) || typeof p.id !== "string" || !pillarIds.has(p.pillar)) {
      errors.push(`hierarchy.parents contains invalid entry: ${JSON.stringify(p?.id)}`);
    } else {
      parentIds.add(p.id);
    }
  }

  const catFullIds = new Set();
  for (const c of data.hierarchy.categories) {
    if (
      !isPlainObject(c) ||
      typeof c.id !== "string" ||
      typeof c.pillar !== "string" ||
      !parentIds.has(c.parent)
    ) {
      errors.push(`hierarchy.categories contains invalid entry: ${JSON.stringify(c?.id)}`);
    } else {
      catFullIds.add(`${c.pillar}-${c.parent}-${c.id}`);
    }
  }

  const subFullIds = new Set();
  for (const s of data.hierarchy.subcategories) {
    if (
      !isPlainObject(s) ||
      typeof s.fullId !== "string" ||
      !catFullIds.has(`${s.pillar}-${s.parent}-${s.category}`)
    ) {
      errors.push(`hierarchy.subcategories contains invalid entry: ${JSON.stringify(s?.fullId)}`);
    } else {
      subFullIds.add(s.fullId);
    }
  }

  const ruleIds = new Set();

  for (const r of data.rules) {
    if (!isPlainObject(r) || typeof r.id !== "string" || !RULE_ID_RE.test(r.id)) {
      errors.push(`invalid rule id: ${JSON.stringify(r?.id)}`);
      continue;
    }

    if (ruleIds.has(r.id)) {
      errors.push(`duplicate rule id: ${r.id}`);
    }
    ruleIds.add(r.id);

    const subId = `${r.pillar}-${r.parent}-${r.category}-${r.sub}`;
    const idPrefix = r.id.slice(0, r.id.lastIndexOf("-"));
    if (subId !== idPrefix) {
      errors.push(`rule ${r.id}: ${subId} !== ID prefix ${idPrefix}`);
    }
    if (!subFullIds.has(subId)) {
      errors.push(`rule ${r.id}: subcategory ${subId} not in hierarchy.subcategories`);
    }

    if (!Object.hasOwn(TIER_RANK, r.tier)) {
      errors.push(`rule ${r.id}: invalid tier ${JSON.stringify(r.tier)}`);
    }
    if (!VALID_TAGS.has(r.tag)) {
      errors.push(`rule ${r.id}: invalid tag ${JSON.stringify(r.tag)}`);
    }
    if (r.test !== undefined && (typeof r.test !== "string" || r.test.trim().length === 0)) {
      errors.push(`rule ${r.id}: test must be a non-empty string when present`);
    }
    if (r.refs !== undefined && !Array.isArray(r.refs)) {
      errors.push(`rule ${r.id}: refs must be an array`);
    }
  }

  for (const r of data.rules) {
    if (!isPlainObject(r) || !Array.isArray(r.refs)) continue;
    for (const refId of r.refs) {
      if (typeof refId !== "string" || !ruleIds.has(refId)) {
        errors.push(`rule ${r.id}: broken ref ${JSON.stringify(refId)}`);
      }
    }
  }

  if (errors.length > 0) {
    fail(2, [`Integrity check failed for ${RULES_FILE}:`, ...errors]);
  }

  return { data, rulesSha256 };
}

// ============================================================================
// Hierarchy Maps
// ============================================================================

function buildHierarchyMaps(data) {
  const pillarById = new Map();
  for (const p of data.hierarchy.pillars) {
    pillarById.set(p.id, p);
  }

  const parentToCategories = new Map();
  for (const p of data.hierarchy.parents) {
    parentToCategories.set(p.id, []);
  }

  const categoryToSubs = new Map();
  const categoryByFullId = new Map();
  const categoryByShortId = new Map();
  for (const c of data.hierarchy.categories) {
    const fullId = `${c.pillar}-${c.parent}-${c.id}`;
    const entry = { ...c, fullId };
    categoryToSubs.set(fullId, []);
    categoryByFullId.set(fullId, entry);
    categoryByShortId.set(c.id, entry);
    parentToCategories.get(c.parent).push(entry);
  }

  const subById = new Map();
  const subToRules = new Map();
  for (const s of data.hierarchy.subcategories) {
    subById.set(s.fullId, s);
    subToRules.set(s.fullId, []);
    const catFullId = `${s.pillar}-${s.parent}-${s.category}`;
    categoryToSubs.get(catFullId).push(s);
  }

  const ruleById = new Map();
  for (const r of data.rules) {
    const subFullId = `${r.pillar}-${r.parent}-${r.category}-${r.sub}`;
    ruleById.set(r.id, r);
    subToRules.get(subFullId).push(r);
  }

  return {
    pillarById,
    subById,
    parentToCategories,
    categoryToSubs,
    categoryByFullId,
    categoryByShortId,
    subToRules,
    ruleById,
  };
}

function getRuleSubId(rule) {
  return `${rule.pillar}-${rule.parent}-${rule.category}-${rule.sub}`;
}

function formatSubHeading(rule) {
  return `${getRuleSubId(rule)} · ${rule.categoryName} › ${rule.subName}`;
}

function getEngineCommandPath() {
  return SKILL_REL ? `${SKILL_REL}/scripts/TestEngine.mjs` : "scripts/TestEngine.mjs";
}

// ============================================================================
// Read-Only Build Manifest & Test Manifest Loaders
// ============================================================================

function loadExistingManifest(manifestPath, maps) {
  let raw;
  try {
    raw = fs.readFileSync(manifestPath, "utf8");
  } catch (err) {
    return { ok: false, error: `cannot read manifest.json: ${err.message}` };
  }

  let manifest;
  try {
    manifest = JSON.parse(stripBom(raw));
  } catch (err) {
    return { ok: false, error: `invalid JSON in manifest.json: ${err.message}` };
  }

  if (
    !isPlainObject(manifest) ||
    manifest.schemaVersion !== 1 ||
    typeof manifest.task !== "string" ||
    typeof manifest.tier !== "string" ||
    !Object.hasOwn(PROFILE_TIER_RANK, manifest.tier) ||
    typeof manifest.hasCI !== "boolean" ||
    typeof manifest.hasIaC !== "boolean" ||
    !Array.isArray(manifest.selected) ||
    !Array.isArray(manifest.batches) ||
    !Array.isArray(manifest.manual) ||
    !Array.isArray(manifest.skipped) ||
    !isPlainObject(manifest.viaRef) ||
    !isPlainObject(manifest.outcomes) ||
    (manifest.categoriesSha256 !== undefined && typeof manifest.categoriesSha256 !== "string")
  ) {
    return { ok: false, error: "manifest.json has invalid schema" };
  }

  for (const subId of manifest.selected) {
    if (typeof subId !== "string" || !maps.subById.has(subId)) {
      return { ok: false, error: `manifest.json has invalid selected subcategory: ${JSON.stringify(subId)}` };
    }
  }

  for (let i = 0; i < manifest.batches.length; i += 1) {
    const b = manifest.batches[i];
    if (
      !isPlainObject(b) ||
      b.n !== i + 1 ||
      !Array.isArray(b.rules) ||
      typeof b.recorded !== "boolean"
    ) {
      return { ok: false, error: "manifest.json has invalid batch entry" };
    }
    for (const rId of b.rules) {
      if (typeof rId !== "string" || !maps.ruleById.has(rId)) {
        return { ok: false, error: `manifest.json batch ${b.n} has invalid rule ID: ${JSON.stringify(rId)}` };
      }
    }
  }

  for (const rId of manifest.manual) {
    if (typeof rId !== "string" || !maps.ruleById.has(rId)) {
      return { ok: false, error: `manifest.json manual has invalid rule ID: ${JSON.stringify(rId)}` };
    }
  }

  for (const entry of manifest.skipped) {
    if (
      !isPlainObject(entry) ||
      typeof entry.id !== "string" ||
      !maps.ruleById.has(entry.id) ||
      typeof entry.reason !== "string"
    ) {
      return { ok: false, error: "manifest.json has invalid skipped entry" };
    }
  }

  for (const [k, v] of Object.entries(manifest.viaRef)) {
    if (!maps.ruleById.has(k) || typeof v !== "string" || !maps.ruleById.has(v)) {
      return { ok: false, error: `manifest.json has invalid viaRef entry: ${JSON.stringify(k)}` };
    }
  }

  const validStatuses = new Set(["DONE", "ALREADY_MET", "NOT_APPLICABLE"]);
  for (const [rId, outcome] of Object.entries(manifest.outcomes)) {
    if (
      !maps.ruleById.has(rId) ||
      !isPlainObject(outcome) ||
      typeof outcome.status !== "string" ||
      !validStatuses.has(outcome.status) ||
      typeof outcome.evidence !== "string" ||
      typeof outcome.note !== "string" ||
      typeof outcome.batch !== "number"
    ) {
      return { ok: false, error: `manifest.json has invalid outcome for ${JSON.stringify(rId)}` };
    }
  }

  return { ok: true, manifest };
}

function loadExistingTestManifest(testManifestPath, maps) {
  let raw;
  try {
    raw = fs.readFileSync(testManifestPath, "utf8");
  } catch (err) {
    return { ok: false, error: `cannot read test-manifest.json: ${err.message}` };
  }

  let testManifest;
  try {
    testManifest = JSON.parse(stripBom(raw));
  } catch (err) {
    return { ok: false, error: `invalid JSON in test-manifest.json: ${err.message}` };
  }

  if (
    !isPlainObject(testManifest) ||
    testManifest.schemaVersion !== 1 ||
    typeof testManifest.rulesSha256 !== "string" ||
    testManifest.rulesSha256.length === 0 ||
    typeof testManifest.manifestTask !== "string" ||
    !Array.isArray(testManifest.eligible) ||
    !Array.isArray(testManifest.notApplicable) ||
    !Array.isArray(testManifest.noTest) ||
    !Array.isArray(testManifest.testBatches) ||
    !isPlainObject(testManifest.outcomes)
  ) {
    return { ok: false, error: "test-manifest.json has invalid schema" };
  }

  const seenAcrossPartition = new Set();
  for (const [fieldName, arr] of [
    ["eligible", testManifest.eligible],
    ["notApplicable", testManifest.notApplicable],
    ["noTest", testManifest.noTest],
  ]) {
    const seenInField = new Set();
    for (const rId of arr) {
      if (typeof rId !== "string" || !maps.ruleById.has(rId)) {
        return {
          ok: false,
          error: `test-manifest.json ${fieldName} has invalid rule ID: ${JSON.stringify(rId)}`,
        };
      }
      if (seenInField.has(rId)) {
        return {
          ok: false,
          error: `test-manifest.json ${fieldName} has duplicate rule ID: ${rId}`,
        };
      }
      if (seenAcrossPartition.has(rId)) {
        return {
          ok: false,
          error: `test-manifest.json rule ID ${rId} appears in multiple partition lists`,
        };
      }
      seenInField.add(rId);
      seenAcrossPartition.add(rId);
    }
  }

  const eligibleSet = new Set(testManifest.eligible);
  const seenInBatches = new Set();
  const flattenedBatchRules = [];
  const batchByRuleId = new Map();

  for (let i = 0; i < testManifest.testBatches.length; i += 1) {
    const b = testManifest.testBatches[i];
    if (
      !isPlainObject(b) ||
      b.n !== i + 1 ||
      !Array.isArray(b.rules) ||
      typeof b.recorded !== "boolean"
    ) {
      return { ok: false, error: "test-manifest.json has invalid testBatches entry" };
    }
    for (const rId of b.rules) {
      if (typeof rId !== "string" || !maps.ruleById.has(rId)) {
        return {
          ok: false,
          error: `test-manifest.json test batch ${b.n} has invalid rule ID: ${JSON.stringify(rId)}`,
        };
      }
      if (seenInBatches.has(rId)) {
        return {
          ok: false,
          error: `test-manifest.json test batch ${b.n} has duplicate rule ID: ${rId}`,
        };
      }
      seenInBatches.add(rId);
      flattenedBatchRules.push(rId);
      batchByRuleId.set(rId, b.n);
    }
  }

  if (!arraysEqual(flattenedBatchRules, testManifest.eligible)) {
    return {
      ok: false,
      error: "test-manifest.json flattened testBatches rules do not match eligible in order",
    };
  }

  for (const [rId, outcome] of Object.entries(testManifest.outcomes)) {
    if (!eligibleSet.has(rId)) {
      return {
        ok: false,
        error: `test-manifest.json outcome ${JSON.stringify(rId)} is not in eligible`,
      };
    }
    if (
      !isPlainObject(outcome) ||
      typeof outcome.status !== "string" ||
      !VALID_TEST_STATUSES.has(outcome.status) ||
      !Number.isInteger(outcome.attempts) ||
      outcome.attempts < 1 ||
      outcome.attempts > 3 ||
      (outcome.status === "FAILED" && outcome.attempts !== 3) ||
      typeof outcome.evidence !== "string" ||
      typeof outcome.note !== "string" ||
      !Number.isInteger(outcome.testBatch) ||
      outcome.testBatch < 1 ||
      outcome.testBatch > testManifest.testBatches.length ||
      batchByRuleId.get(rId) !== outcome.testBatch
    ) {
      return {
        ok: false,
        error: `test-manifest.json has invalid outcome for ${JSON.stringify(rId)}`,
      };
    }
  }

  return { ok: true, testManifest };
}

function partitionBuildRules(manifest, maps) {
  const eligible = [];
  const notApplicable = [];
  const noTest = [];

  for (const batch of manifest.batches) {
    for (const ruleId of batch.rules) {
      if (!Object.hasOwn(manifest.outcomes, ruleId)) {
        return {
          ok: false,
          error: `manifest.json is missing outcome for ${ruleId} in recorded BATCH_${batch.n}`,
        };
      }
      const status = manifest.outcomes[ruleId].status;
      if (status === "NOT_APPLICABLE") {
        notApplicable.push(ruleId);
      } else if (status === "DONE" || status === "ALREADY_MET") {
        const rule = maps.ruleById.get(ruleId);
        if (rule.test !== undefined) {
          eligible.push(ruleId);
        } else {
          noTest.push(ruleId);
        }
      }
    }
  }

  return { ok: true, eligible, notApplicable, noTest };
}

// ============================================================================
// Renderers
// ============================================================================

function renderTestBatchMd(
  { testBatchNumber, totalTestBatches, ruleIds, prevTestBatchLastSub, manifest },
  { maps }
) {
  const taskLine = collapseNewlines(manifest.task);
  const ciText = manifest.hasCI ? "ON" : "OFF";
  const iacText = manifest.hasIaC ? "ON" : "OFF";
  const enginePath = getEngineCommandPath();
  const recordCmd = `node ${enginePath} record ${testBatchNumber}`;
  const ruleLookupCmd = `node ${enginePath} rule <ruleId>`;

  const lines = [
    `# TEST ${testBatchNumber} of ${totalTestBatches} — ${taskLine}`,
    `**Profile:** Tier ${manifest.tier} · CI rules ${ciText} · IaC rules ${iacText} · **Tests in this batch:** ${ruleIds.length}`,
    "",
    "## How to complete this test batch",
    "1. Run every test below (max `3` attempts per test) and update `**Attempts:**` after every attempt.",
    "2. Valid statuses: `VERIFIED` (test passed; Attempts `1`–`3`), `FAILED` (code still fails; Attempts must be `3`), `BLOCKED` (external blocker or false `DONE`/`ALREADY_MET` from Phase 6; Attempts `1`–`3`).",
    `3. If an attempt fails, look up the original rule before fixing code and retrying: \`${ruleLookupCmd}\``,
    "4. External blockers: mark `BLOCKED` immediately without wasting retries when genuinely unavailable locally (missing API key, provider limit/quota, missing CI scanner binary like `zizmor`/`actionlint`/`pinact`, or missing local runtime/environment such as Playwright/headless browser, Docker, database/queue, or live HTTP/GraphQL/gRPC server).",
    "5. False `DONE`/`ALREADY_MET` from Phase 6 (`TEST_k.md` has no `NOT_APPLICABLE` status): never fake `VERIFIED` or burn 3 retries to mark `FAILED`. Mark `BLOCKED` with concrete proof + explanation starting with `\"False DONE/ALREADY_MET from Phase 6 — ...\"`. Never go back to edit or re-record `BATCH_*.md` (locked once test files exist).",
    "6. Evidence items, separated by `; `:",
    "   - `path/to/file.ext:LINE` or `path/to/file.ext:START-END` (project-relative, forward slashes)",
    "   - `search:\"REGEX\" in path/ -> N matches` (case-insensitive; N = number of matching lines)",
    "   - `VERIFIED` / `FAILED` need at least one `file:line`. `BLOCKED` allows `file:line` or `search:`. Note must be at least 20 characters.",
    `7. Do not edit \`**Test:**\` text. Then run: \`${recordCmd}\``,
    "",
    "---",
  ];

  let currentSubId = null;

  for (let i = 0; i < ruleIds.length; i += 1) {
    const rule = maps.ruleById.get(ruleIds[i]);
    const subId = getRuleSubId(rule);

    if (subId !== currentSubId) {
      if (i > 0) lines.push("");
      const continued =
        i === 0 && testBatchNumber > 1 && prevTestBatchLastSub === subId ? " (continued)" : "";
      lines.push(`## ${formatSubHeading(rule)}${continued}`);
      currentSubId = subId;
    }

    const fromBatch = manifest.outcomes[rule.id].batch;

    lines.push("");
    lines.push(`### ${rule.id} · ${TIER_SHORT[rule.tier]} · ${rule.tag} · from BATCH_${fromBatch}`);
    lines.push(`**Test:** ${collapseNewlines(rule.test)}`);
    lines.push("**Status:** PENDING");
    lines.push("**Attempts:** 0");
    lines.push("**Evidence:**");
    lines.push("**Note:**");
  }

  return `${lines.join("\n")}\n`;
}

function renderTestStatusMd(testManifest, manifest, { maps }) {
  const taskLine = collapseNewlines(testManifest.manifestTask);
  const ciText = manifest.hasCI ? "ON" : "OFF";
  const iacText = manifest.hasIaC ? "ON" : "OFF";

  const totalTestBatches = testManifest.testBatches.length;
  const recordedCount = testManifest.testBatches.filter((b) => b.recorded).length;
  const eligibleCount = testManifest.eligible.length;
  const currentBatch = testManifest.testBatches.find((b) => !b.recorded) || null;

  const failedEntries = [];
  const blockedEntries = [];
  const verifiedEntries = [];
  const batchCounts = new Map();

  let resolvedCount = 0;

  for (const batch of testManifest.testBatches) {
    if (!batch.recorded) continue;
    let verified = 0;
    let failed = 0;
    let blocked = 0;

    for (const ruleId of batch.rules) {
      if (!Object.hasOwn(testManifest.outcomes, ruleId)) continue;
      const outcome = testManifest.outcomes[ruleId];
      resolvedCount += 1;
      const entry = { ruleId, outcome };
      if (outcome.status === "VERIFIED") {
        verified += 1;
        verifiedEntries.push(entry);
      } else if (outcome.status === "FAILED") {
        failed += 1;
        failedEntries.push(entry);
      } else if (outcome.status === "BLOCKED") {
        blocked += 1;
        blockedEntries.push(entry);
      }
    }

    batchCounts.set(batch.n, { verified, failed, blocked });
  }

  failedEntries.sort((a, b) => cmpAsc(a.ruleId, b.ruleId));
  blockedEntries.sort((a, b) => cmpAsc(a.ruleId, b.ruleId));
  verifiedEntries.sort((a, b) => cmpAsc(a.ruleId, b.ruleId));

  const notApplicableSorted = [...testManifest.notApplicable].sort(cmpAsc);
  const noTestSorted = [...testManifest.noTest].sort(cmpAsc);

  let currentBatchText;
  if (totalTestBatches === 0) {
    currentBatchText = STATUS_NO_TESTS;
  } else if (currentBatch === null) {
    currentBatchText = STATUS_ALL_TEST_RECORDED;
  } else {
    currentBatchText = `TEST_${currentBatch.n}.md (${currentBatch.rules.length} tests)`;
  }

  const lines = [
    "# Security Test Status",
    `> Generated by TestEngine ${ENGINE_VERSION}. Do not edit — run \`record\` to update.`,
    "",
    `**Task:** ${taskLine}`,
    `**Profile:** Tier ${manifest.tier} (${PROFILE_TIER_DESC[manifest.tier]}) · CI rules ${ciText} · IaC rules ${iacText}`,
    `**Progress:** ${recordedCount} / ${totalTestBatches} test batches recorded · ${resolvedCount} / ${eligibleCount} tests resolved`,
    `**Summary:** VERIFIED ${verifiedEntries.length} · FAILED ${failedEntries.length} · BLOCKED ${blockedEntries.length} · NOT_APPLICABLE ${notApplicableSorted.length} · No executable test ${noTestSorted.length}`,
    `**▶ Current test batch:** ${currentBatchText}`,
  ];

  if (totalTestBatches > 0) {
    lines.push("");
    lines.push("| Test batch | Tests | VERIFIED | FAILED | BLOCKED | State |");
    lines.push("|---|---|---|---|---|---|");
    for (const batch of testManifest.testBatches) {
      if (batch.recorded) {
        const c = batchCounts.get(batch.n) || { verified: 0, failed: 0, blocked: 0 };
        lines.push(
          `| ${batch.n} | ${batch.rules.length} | ${c.verified} | ${c.failed} | ${c.blocked} | ✅ recorded |`
        );
      } else {
        const state = currentBatch && batch.n === currentBatch.n ? "▶ current" : "pending";
        lines.push(`| ${batch.n} | ${batch.rules.length} | – | – | – | ${state} |`);
      }
    }
  }

  function appendOutcomeSection(heading, entries) {
    lines.push("");
    lines.push(`${heading} (${entries.length})`);
    if (entries.length === 0) {
      lines.push("- none");
      return;
    }
    for (const { ruleId, outcome } of entries) {
      const rule = maps.ruleById.get(ruleId);
      lines.push(
        `- **${ruleId}** · Test batch ${outcome.testBatch} · ${TIER_SHORT[rule.tier]} · ${rule.tag} · Attempts ${outcome.attempts}/3 — ${rule.subName}`
      );
      lines.push(`  - Rule: ${collapseNewlines(rule.rule)}`);
      lines.push(`  - Test: ${collapseNewlines(rule.test)}`);
      lines.push(`  - Evidence: ${collapseNewlines(outcome.evidence)}`);
      lines.push(`  - Note: ${collapseNewlines(outcome.note)}`);
    }
  }

  appendOutcomeSection("## ❌ FAILED", failedEntries);
  appendOutcomeSection("## 🚧 BLOCKED", blockedEntries);
  appendOutcomeSection("## ✅ VERIFIED", verifiedEntries);

  lines.push("");
  lines.push("## Not tested");
  lines.push("");
  lines.push(`### NOT_APPLICABLE (${notApplicableSorted.length})`);
  if (notApplicableSorted.length === 0) {
    lines.push("- none");
  } else {
    for (const ruleId of notApplicableSorted) {
      const rule = maps.ruleById.get(ruleId);
      lines.push(`- **${ruleId}** · ${TIER_SHORT[rule.tier]} · ${rule.tag} — ${rule.subName}`);
      lines.push(`  - Rule: ${collapseNewlines(rule.rule)}`);
      if (rule.test !== undefined) {
        lines.push(`  - Test: ${collapseNewlines(rule.test)}`);
      }
    }
  }

  lines.push("");
  lines.push(`### No executable test (${noTestSorted.length})`);
  lines.push(NO_EXECUTABLE_TEST_REMINDER);
  if (noTestSorted.length === 0) {
    lines.push("- none");
  } else {
    for (const ruleId of noTestSorted) {
      const rule = maps.ruleById.get(ruleId);
      lines.push(`- **${ruleId}** · ${TIER_SHORT[rule.tier]} · ${rule.tag} — ${rule.subName}`);
      lines.push(`  - Rule: ${collapseNewlines(rule.rule)}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

function printTestSummary(testManifest, manifest) {
  const batchSizes = testManifest.testBatches.map((b) => b.rules.length).join(", ");
  const ciText = manifest.hasCI ? "ON" : "OFF";
  const iacText = manifest.hasIaC ? "ON" : "OFF";

  let nextLine;
  if (testManifest.testBatches.length === 0) {
    nextLine = `NEXT: ${STATUS_NO_TESTS}`;
  } else {
    const currentBatch = testManifest.testBatches.find((b) => !b.recorded);
    if (!currentBatch) {
      nextLine = `NEXT: ${STATUS_ALL_TEST_RECORDED}`;
    } else {
      nextLine = `NEXT: read .security/TEST_STATUS.md, then .security/TEST_${currentBatch.n}.md`;
    }
  }

  process.stdout.write(
    `TestEngine ${ENGINE_VERSION} · tier ${manifest.tier} · CI rules ${ciText} · IaC rules ${iacText}\n`
  );
  process.stdout.write(
    `eligible tests: ${testManifest.eligible.length} · test batches: ${testManifest.testBatches.length} [${batchSizes}] · not applicable: ${testManifest.notApplicable.length} · no executable test: ${testManifest.noTest.length}\n`
  );
  process.stdout.write(`${nextLine}\n`);
}

// ============================================================================
// Record Helpers (copied/adapted from scripts/engine.mjs)
// ============================================================================

function splitFileLines(text) {
  if (text.length === 0) return [];
  const normalized = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function hasExactBacktickRun(str, len) {
  let i = 0;
  while (i < str.length) {
    if (str[i] === "`") {
      let j = i;
      while (j < str.length && str[j] === "`") j += 1;
      if (j - i === len) return true;
      i = j;
    } else {
      i += 1;
    }
  }
  return false;
}

function unwrapBackticks(str, { allowInnerBackticks = false } = {}) {
  let lead = 0;
  while (lead < str.length && str[lead] === "`") lead += 1;
  if (lead === 0) return str;

  let trail = 0;
  while (trail < str.length && str[str.length - 1 - trail] === "`") trail += 1;
  if (lead !== trail || lead * 2 >= str.length) return str;

  let inner = str.slice(lead, str.length - trail);
  if (!allowInnerBackticks) {
    if (lead === 1 ? inner.includes("`") : hasExactBacktickRun(inner, lead)) {
      return str;
    }
  }
  if (inner.length >= 2 && inner.startsWith(" ") && inner.endsWith(" ") && /[^ ]/.test(inner)) {
    inner = inner.slice(1, -1);
  }
  return inner;
}

function parseTestMarkdown(text) {
  const normalized = stripBom(text).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  const headingRe = /^### ([A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2}) ·/;

  const parsed = new Map();
  const duplicateIds = [];
  let currentId = null;
  let currentBlock = null;

  function finishBlock() {
    if (!currentId || !currentBlock) return;
    if (parsed.has(currentId)) {
      duplicateIds.push(currentId);
    } else {
      parsed.set(currentId, currentBlock);
    }
    currentId = null;
    currentBlock = null;
  }

  for (const line of lines) {
    const hMatch = headingRe.exec(line);
    if (hMatch) {
      finishBlock();
      currentId = hMatch[1];
      currentBlock = {
        test: undefined,
        status: undefined,
        attempts: undefined,
        evidence: undefined,
        note: undefined,
        duplicateFields: [],
      };
      continue;
    }

    if (!currentBlock) continue;

    if (line.startsWith("## ")) {
      finishBlock();
      continue;
    }

    if (line.startsWith("**Test:**")) {
      if (currentBlock.test !== undefined) {
        currentBlock.duplicateFields.push("**Test:**");
      } else {
        currentBlock.test = line.slice("**Test:**".length).trim();
      }
    } else if (line.startsWith("**Status:**")) {
      if (currentBlock.status !== undefined) {
        currentBlock.duplicateFields.push("**Status:**");
      } else {
        currentBlock.status = unwrapBackticks(line.slice("**Status:**".length).trim(), {
          allowInnerBackticks: false,
        });
      }
    } else if (line.startsWith("**Attempts:**")) {
      if (currentBlock.attempts !== undefined) {
        currentBlock.duplicateFields.push("**Attempts:**");
      } else {
        currentBlock.attempts = unwrapBackticks(line.slice("**Attempts:**".length).trim(), {
          allowInnerBackticks: false,
        });
      }
    } else if (line.startsWith("**Evidence:**")) {
      if (currentBlock.evidence !== undefined) {
        currentBlock.duplicateFields.push("**Evidence:**");
      } else {
        currentBlock.evidence = line.slice("**Evidence:**".length).trim();
      }
    } else if (line.startsWith("**Note:**")) {
      if (currentBlock.note !== undefined) {
        currentBlock.duplicateFields.push("**Note:**");
      } else {
        currentBlock.note = line.slice("**Note:**".length).trim();
      }
    }
  }

  finishBlock();
  return { parsed, duplicateIds };
}

function splitEvidenceItems(rawEvidence) {
  const input = unwrapBackticks(rawEvidence, { allowInnerBackticks: false });
  const items = [];
  let i = 0;
  const n = input.length;

  while (i <= n) {
    const start = i;
    let bt = 0;
    while (i + bt < n && input[i + bt] === "`") bt += 1;
    let searchPos = i + bt;
    if (bt >= 1 && searchPos < n && input[searchPos] === " ") {
      searchPos += 1;
    }

    if (input.startsWith('search:"', searchPos)) {
      let j = searchPos + 8;
      let closed = false;
      while (j < n) {
        if (input[j] === "\\" && j + 1 < n) {
          j += 2;
          continue;
        }
        if (input[j] === '"') {
          closed = true;
          j += 1;
          break;
        }
        j += 1;
      }
      if (!closed) {
        items.push(input.slice(start));
        break;
      }
      const sepIdx = input.indexOf("; ", j);
      if (sepIdx === -1) {
        items.push(input.slice(start));
        break;
      }
      items.push(input.slice(start, sepIdx));
      i = sepIdx + 2;
    } else {
      const sepIdx = input.indexOf("; ", i);
      if (sepIdx === -1) {
        items.push(input.slice(start));
        break;
      }
      items.push(input.slice(start, sepIdx));
      i = sepIdx + 2;
    }
  }

  return items;
}

function parseEvidenceItem(rawItemStr) {
  if (rawItemStr.length === 0) {
    return { ok: false, error: 'empty evidence item (check "; " separators)' };
  }

  let itemStr = rawItemStr;
  const candAllow = unwrapBackticks(itemStr, { allowInnerBackticks: true });
  if (candAllow !== itemStr && candAllow.startsWith('search:"')) {
    itemStr = candAllow;
  } else {
    itemStr = unwrapBackticks(itemStr, { allowInnerBackticks: false });
  }

  if (itemStr.startsWith('search:"')) {
    let j = 8;
    let closed = false;
    while (j < itemStr.length) {
      if (itemStr[j] === "\\" && j + 1 < itemStr.length) {
        j += 2;
        continue;
      }
      if (itemStr[j] === '"') {
        closed = true;
        break;
      }
      j += 1;
    }
    if (!closed) {
      return {
        ok: false,
        error: `malformed search evidence (unclosed quote): ${rawItemStr}`,
      };
    }
    const regexStr = itemStr.slice(8, j);
    const tail = itemStr.slice(j + 1);
    const tailMatch = /^ in (.+) -> (\d+) match(?:es)?$/.exec(tail);
    if (!tailMatch) {
      return {
        ok: false,
        error: `malformed search evidence (expected 'search:"REGEX" in path -> N matches'): ${rawItemStr}`,
      };
    }
    const rawPath = unwrapBackticks(tailMatch[1], { allowInnerBackticks: false });
    if (rawPath.includes("`")) {
      return {
        ok: false,
        error: `malformed search evidence (expected 'search:"REGEX" in path -> N matches'): ${rawItemStr}`,
      };
    }
    const claimed = Number(tailMatch[2]);
    if (!Number.isSafeInteger(claimed) || claimed < 0) {
      return { ok: false, error: `invalid match count in search evidence: ${rawItemStr}` };
    }
    return {
      ok: true,
      kind: "SEARCH",
      regexStr,
      rawPath,
      claimed,
    };
  }

  if (itemStr.startsWith("search:")) {
    return {
      ok: false,
      error: `malformed search evidence (expected 'search:"REGEX" in path -> N matches'): ${rawItemStr}`,
    };
  }

  const fileMatch = /^(.+):(\d+)(?:-(\d+))?$/.exec(itemStr);
  if (!fileMatch) {
    return {
      ok: false,
      error: `invalid evidence item (expected 'path/to/file:LINE[-END]' or 'search:"REGEX" in path -> N matches'): ${rawItemStr}`,
    };
  }

  const startLine = Number(fileMatch[2]);
  const endLine = fileMatch[3] !== undefined ? Number(fileMatch[3]) : startLine;
  if (!Number.isSafeInteger(startLine) || !Number.isSafeInteger(endLine)) {
    return { ok: false, error: `invalid line number in file reference: ${rawItemStr}` };
  }

  const rawPath = unwrapBackticks(fileMatch[1], { allowInnerBackticks: false });

  return {
    ok: true,
    kind: "FILEREF",
    rawPath,
    startLine,
    endLine,
  };
}

function countMatchingLinesInFile(absFilePath, regex) {
  let stat;
  try {
    stat = fs.statSync(absFilePath);
  } catch {
    return 0;
  }
  if (!stat.isFile() || stat.size > SEARCH_MAX_FILE_BYTES) return 0;

  let buf;
  try {
    buf = fs.readFileSync(absFilePath);
  } catch {
    return 0;
  }
  if (buf.length > SEARCH_MAX_FILE_BYTES || buf.includes(0)) return 0;

  const lines = splitFileLines(buf.toString("utf8"));
  let count = 0;
  for (const line of lines) {
    if (regex.test(line)) count += 1;
  }
  return count;
}

function findSkippedDirSegment(relPosix, isDir) {
  if (!relPosix || relPosix === ".") return null;
  const segs = relPosix.split("/");
  const dirSegs = isDir ? segs : segs.slice(0, -1);
  for (const seg of dirSegs) {
    if (SCAN_SKIP_DIRS.has(IS_WIN ? seg.toLowerCase() : seg)) {
      return seg;
    }
  }
  return null;
}

function countSearchMatches(absTarget, relRealTarget, regex) {
  let stat;
  try {
    stat = fs.statSync(absTarget);
  } catch {
    return { ok: true, count: 0 };
  }

  if (stat.isFile()) {
    return { ok: true, count: countMatchingLinesInFile(absTarget, regex) };
  }
  if (!stat.isDirectory()) return { ok: true, count: 0 };

  let total = 0;
  let visited = 0;
  let abortResult = null;

  function walk(absDir, relPrefix, depth) {
    if (abortResult) return;

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => cmpAsc(a.name, b.name));

    for (const entry of entries) {
      if (abortResult) return;

      visited += 1;
      if (visited > SEARCH_MAX_ENTRIES) {
        abortResult = {
          ok: false,
          reason: "entries",
          limit: SEARCH_MAX_ENTRIES,
          atPath: relPrefix || ".",
        };
        return;
      }

      const name = entry.name;
      const relPosix = relPrefix ? `${relPrefix}/${name}` : name;

      if (isInsideSkillDirRel(relPosix)) continue;

      if (entry.isDirectory()) {
        if (SCAN_SKIP_DIRS.has(IS_WIN ? name.toLowerCase() : name)) continue;
        if (depth >= SEARCH_MAX_DEPTH) {
          abortResult = {
            ok: false,
            reason: "depth",
            limit: SEARCH_MAX_DEPTH,
            atPath: relPosix,
          };
          return;
        }
        walk(path.join(absDir, name), relPosix, depth + 1);
        if (abortResult) return;
      } else if (entry.isFile()) {
        total += countMatchingLinesInFile(path.join(absDir, name), regex);
      } else if (entry.isSymbolicLink()) {
        const symCheck = validateProjectRelPath(relPosix, { requireFile: true });
        if (symCheck.ok && !findSkippedDirSegment(symCheck.relReal, false)) {
          total += countMatchingLinesInFile(symCheck.realPath, regex);
        }
      }
    }
  }

  walk(absTarget, relRealTarget === "." ? "" : relRealTarget, 0);
  if (abortResult) return abortResult;
  return { ok: true, count: total };
}

function getFileLineCount(absPath, lineCountCache) {
  if (lineCountCache.has(absPath)) {
    return lineCountCache.get(absPath);
  }
  const buf = fs.readFileSync(absPath);
  const count = splitFileLines(buf.toString("utf8")).length;
  lineCountCache.set(absPath, count);
  return count;
}

function validateEvidenceField(ruleId, status, evidenceStr, lineCountCache, errors) {
  if (!evidenceStr || evidenceStr.length === 0) {
    errors.push(`${ruleId}: Evidence is required (at least 1 valid item)`);
    return;
  }

  const rawItems = splitEvidenceItems(evidenceStr);
  let fileRefCount = 0;

  for (const rawItem of rawItems) {
    const parsedItem = parseEvidenceItem(rawItem);
    if (!parsedItem.ok) {
      errors.push(`${ruleId}: ${parsedItem.error}`);
      continue;
    }

    if (parsedItem.kind === "FILEREF") {
      fileRefCount += 1;
      const pathCheck = validateProjectRelPath(parsedItem.rawPath, {
        requireFile: true,
        allowDot: false,
      });
      if (!pathCheck.ok) {
        errors.push(`${ruleId}: invalid file reference "${parsedItem.rawPath}" (${pathCheck.error})`);
        continue;
      }

      let lineCount;
      try {
        lineCount = getFileLineCount(pathCheck.absPath, lineCountCache);
      } catch (err) {
        errors.push(`${ruleId}: cannot read file "${pathCheck.relPath}" (${err.message})`);
        continue;
      }

      const { startLine, endLine } = parsedItem;
      if (startLine < 1 || endLine < startLine || endLine > lineCount) {
        errors.push(
          `${ruleId}: line range ${startLine}${endLine !== startLine ? `-${endLine}` : ""} out of bounds for ${pathCheck.relPath} (file has ${lineCount} lines)`
        );
      }
    } else if (parsedItem.kind === "SEARCH") {
      if (parsedItem.regexStr.length === 0) {
        errors.push(`${ruleId}: search regex must be non-empty`);
        continue;
      }

      let regex;
      try {
        regex = new RegExp(parsedItem.regexStr, "i");
      } catch (err) {
        errors.push(`${ruleId}: invalid search regex "${parsedItem.regexStr}" (${err.message})`);
        continue;
      }

      const pathCheck = validateProjectRelPath(parsedItem.rawPath, {
        requireFile: false,
        allowDot: true,
      });
      if (!pathCheck.ok) {
        errors.push(`${ruleId}: invalid search path "${parsedItem.rawPath}" (${pathCheck.error})`);
        continue;
      }

      const skippedSeg =
        findSkippedDirSegment(pathCheck.relPath, pathCheck.isDir) ||
        findSkippedDirSegment(pathCheck.relReal, pathCheck.isDir);
      if (skippedSeg) {
        errors.push(
          `${ruleId}: invalid search path "${parsedItem.rawPath}" (path is inside skipped directory "${skippedSeg}")`
        );
        continue;
      }

      const searchResult = countSearchMatches(pathCheck.realPath, pathCheck.relReal, regex);
      if (!searchResult.ok) {
        if (searchResult.reason === "depth") {
          errors.push(
            `${ruleId}: search in ${pathCheck.relPath} exceeded max directory depth (${searchResult.limit}) at "${searchResult.atPath}" — narrow the search path (e.g., src/ instead of .)`
          );
        } else {
          errors.push(
            `${ruleId}: search in ${pathCheck.relPath} exceeded max scanned entries (${searchResult.limit}) — narrow the search path (e.g., src/ instead of .)`
          );
        }
        continue;
      }
      if (searchResult.count !== parsedItem.claimed) {
        errors.push(
          `${ruleId}: search "${parsedItem.regexStr}" in ${pathCheck.relPath} found ${searchResult.count} matches, claimed ${parsedItem.claimed}`
        );
      }
    }
  }

  if ((status === "VERIFIED" || status === "FAILED") && fileRefCount === 0) {
    errors.push(`${ruleId}: ${status} requires at least 1 file:line reference in Evidence`);
  }
}

// ============================================================================
// Commands
// ============================================================================

function cmdCreate(args, ctx) {
  let discard = false;
  for (const arg of args) {
    if (arg === "--discard") {
      discard = true;
    } else {
      fail(1, [`Unknown flag for create: ${arg}`, ...USAGE_LINES]);
    }
  }

  const manifestPath = path.join(SECURITY_DIR, "manifest.json");
  if (!fs.existsSync(manifestPath)) {
    fail(1, ["Missing .security/manifest.json — run engine.mjs run and record all batches first."]);
  }

  const loadedManifest = loadExistingManifest(manifestPath, ctx.maps);
  if (!loadedManifest.ok) {
    fail(1, [`Cannot read valid .security/manifest.json (${loadedManifest.error}).`]);
  }
  const manifest = loadedManifest.manifest;

  const unrecordedBatch = manifest.batches.find((b) => !b.recorded);
  if (unrecordedBatch) {
    fail(1, [
      `Cannot create test batches: BATCH_${unrecordedBatch.n} is not yet recorded. Record BATCH_${unrecordedBatch.n} first.`,
    ]);
  }

  if (manifest.rulesSha256 !== ctx.rulesSha256) {
    fail(1, [
      `manifest.json rulesSha256 does not match current ${RULES_FILE}. Re-run engine.mjs run --discard if rules were intentionally upgraded.`,
    ]);
  }

  const testManifestPath = path.join(SECURITY_DIR, "test-manifest.json");
  if (!discard && fs.existsSync(testManifestPath)) {
    const loadedTest = loadExistingTestManifest(testManifestPath, ctx.maps);
    if (loadedTest.ok) {
      const tm = loadedTest.testManifest;
      const recordedCount = tm.testBatches.filter((b) => b.recorded).length;
      fail(1, [
        `A previous test run exists (${recordedCount}/${tm.testBatches.length} test batches recorded). Resume, or run create --discard.`,
      ]);
    }
    fail(1, [
      `.security/test-manifest.json is unreadable (${loadedTest.error}). Run create --discard.`,
    ]);
  }

  const partitioned = partitionBuildRules(manifest, ctx.maps);
  if (!partitioned.ok) {
    fail(1, [partitioned.error]);
  }
  const { eligible, notApplicable, noTest } = partitioned;

  const chunks = chunkArray(eligible, TEST_BATCH_SIZE);
  const testBatches = chunks.map((rules, idx) => ({
    n: idx + 1,
    rules,
    recorded: false,
  }));

  const testManifest = {
    schemaVersion: 1,
    engineVersion: ENGINE_VERSION,
    rulesSha256: ctx.rulesSha256,
    manifestTask: manifest.task,
    eligible,
    notApplicable,
    noTest,
    testBatches,
    outcomes: {},
  };

  assertWritableRunOutputs([
    ...testBatches.map((b) => `TEST_${b.n}.md`),
    "TEST_STATUS.md",
    "test-manifest.json",
  ]);
  assertNoExistingTestOutputDirs({ includeManifest: discard });
  deleteTestOutputFiles({ includeManifest: discard });

  const totalTestBatches = testBatches.length;
  for (let idx = 0; idx < totalTestBatches; idx += 1) {
    const batch = testBatches[idx];
    let prevTestBatchLastSub = null;
    if (idx > 0) {
      const prevRules = testBatches[idx - 1].rules;
      if (prevRules.length > 0) {
        prevTestBatchLastSub = getRuleSubId(ctx.maps.ruleById.get(prevRules[prevRules.length - 1]));
      }
    }
    const testMd = renderTestBatchMd(
      {
        testBatchNumber: batch.n,
        totalTestBatches,
        ruleIds: batch.rules,
        prevTestBatchLastSub,
        manifest,
      },
      ctx
    );
    writeAtomic(path.join(SECURITY_DIR, `TEST_${batch.n}.md`), testMd);
  }

  writeAtomic(
    path.join(SECURITY_DIR, "TEST_STATUS.md"),
    renderTestStatusMd(testManifest, manifest, ctx)
  );
  writeAtomic(testManifestPath, `${JSON.stringify(testManifest, null, 2)}\n`);

  printTestSummary(testManifest, manifest);
}

function cmdRecord(args, ctx) {
  if (args.length !== 1 || !/^[1-9]\d*$/.test(args[0])) {
    fail(1, [
      "Usage: record <k> (k must be a positive integer test batch number)",
      ...USAGE_LINES,
    ]);
  }

  const k = Number(args[0]);
  if (!Number.isSafeInteger(k)) {
    fail(1, [`Invalid test batch number: ${args[0]}`]);
  }

  const manifestPath = path.join(SECURITY_DIR, "manifest.json");
  if (!fs.existsSync(manifestPath)) {
    fail(1, ["Missing .security/manifest.json — run engine.mjs run and record all batches first."]);
  }

  const loadedManifest = loadExistingManifest(manifestPath, ctx.maps);
  if (!loadedManifest.ok) {
    fail(1, [`Cannot read valid .security/manifest.json (${loadedManifest.error}).`]);
  }
  const manifest = loadedManifest.manifest;

  const unrecordedBatch = manifest.batches.find((b) => !b.recorded);
  if (unrecordedBatch) {
    fail(1, [
      `Cannot record TEST_${k}: build batch BATCH_${unrecordedBatch.n} is not yet recorded. Record BATCH_${unrecordedBatch.n} first.`,
    ]);
  }

  const testManifestPath = path.join(SECURITY_DIR, "test-manifest.json");
  if (!fs.existsSync(testManifestPath)) {
    fail(1, ["Missing .security/test-manifest.json — run `create` first."]);
  }

  const loadedTest = loadExistingTestManifest(testManifestPath, ctx.maps);
  if (!loadedTest.ok) {
    fail(1, [
      `Cannot record into corrupted .security/test-manifest.json (${loadedTest.error}). Run create --discard.`,
    ]);
  }
  const testManifest = loadedTest.testManifest;

  const partitioned = partitionBuildRules(manifest, ctx.maps);
  if (!partitioned.ok) {
    fail(1, [partitioned.error]);
  }

  const driftReasons = [];
  if (testManifest.rulesSha256 !== ctx.rulesSha256) {
    driftReasons.push(`${RULES_FILE} changed since test batches were created`);
  }
  if (testManifest.manifestTask !== manifest.task) {
    driftReasons.push("manifest.json task changed since test batches were created");
  }
  if (
    !arraysEqual(partitioned.eligible, testManifest.eligible) ||
    !arraysEqual(partitioned.notApplicable, testManifest.notApplicable) ||
    !arraysEqual(partitioned.noTest, testManifest.noTest)
  ) {
    driftReasons.push("manifest.json outcomes no longer match test-manifest.json");
  }
  if (driftReasons.length > 0) {
    const anyRecorded = testManifest.testBatches.some((b) => b.recorded);
    const remediation = anyRecorded
      ? "Ask the user before running TestEngine.mjs create --discard (discarding wipes already-recorded test outcomes)."
      : "Run TestEngine.mjs create --discard to regenerate test batches.";
    fail(1, [`Stale test run: ${driftReasons.join("; ")}. ${remediation}`]);
  }

  const totalTestBatches = testManifest.testBatches.length;
  if (totalTestBatches === 0) {
    fail(1, [`No test batches to record — ${STATUS_NO_TESTS}.`]);
  }
  if (k < 1 || k > totalTestBatches) {
    fail(1, [`Invalid test batch number ${k}: must be between 1 and ${totalTestBatches}`]);
  }

  const missingEarlier = [];
  for (let i = 0; i < k - 1; i += 1) {
    if (!testManifest.testBatches[i].recorded) {
      missingEarlier.push(testManifest.testBatches[i].n);
    }
  }
  if (missingEarlier.length > 0) {
    fail(1, [
      `Cannot record TEST_${k}: earlier test batch(es) not yet recorded (${missingEarlier.map((n) => `TEST_${n}`).join(", ")}). Record TEST_${missingEarlier[0]} first.`,
    ]);
  }

  const batch = testManifest.testBatches[k - 1];
  const testPath = path.join(SECURITY_DIR, `TEST_${k}.md`);
  if (!fs.existsSync(testPath)) {
    fail(1, [`Missing .security/TEST_${k}.md`]);
  }

  let testText;
  try {
    const stat = fs.statSync(testPath);
    if (!stat.isFile()) {
      fail(1, [`.security/TEST_${k}.md is not a regular file`]);
    }
    testText = fs.readFileSync(testPath, "utf8");
  } catch (err) {
    fail(1, [`Cannot read .security/TEST_${k}.md: ${err.message}`]);
  }

  const { parsed, duplicateIds } = parseTestMarkdown(testText);
  const errors = [];
  const expectedSet = new Set(batch.rules);

  for (const dupId of duplicateIds) {
    errors.push(`${dupId}: duplicate heading in TEST_${k}.md`);
  }
  for (const foundId of parsed.keys()) {
    if (!expectedSet.has(foundId)) {
      errors.push(`${foundId}: unexpected rule heading in TEST_${k}.md (not in test batch ${k})`);
    }
  }

  const lineCountCache = new Map();
  const batchOutcomes = new Map();

  for (const ruleId of batch.rules) {
    const block = parsed.get(ruleId);
    if (!block) {
      errors.push(`${ruleId}: missing heading in TEST_${k}.md`);
      continue;
    }

    for (const dupField of block.duplicateFields) {
      errors.push(`${ruleId}: duplicate ${dupField} line`);
    }

    const canonicalRule = ctx.maps.ruleById.get(ruleId);
    const expectedTest = collapseNewlines(canonicalRule.test);

    if (block.test === undefined) {
      errors.push(`${ruleId}: missing **Test:** line`);
    } else if (block.test !== expectedTest) {
      errors.push(
        `${ruleId}: **Test:** line does not match ${RULES_FILE} (do not edit Test text)`
      );
    }

    let missingField = false;
    if (block.status === undefined) {
      errors.push(`${ruleId}: missing **Status:** line`);
      missingField = true;
    }
    if (block.attempts === undefined) {
      errors.push(`${ruleId}: missing **Attempts:** line`);
      missingField = true;
    }
    if (block.evidence === undefined) {
      errors.push(`${ruleId}: missing **Evidence:** line`);
      missingField = true;
    }
    if (block.note === undefined) {
      errors.push(`${ruleId}: missing **Note:** line`);
      missingField = true;
    }
    if (missingField) continue;

    const { status, attempts, evidence, note } = block;

    if (status === "PENDING") {
      errors.push(`${ruleId}: Status is PENDING (replace with VERIFIED, FAILED, or BLOCKED)`);
      continue;
    }

    const statusValid = VALID_TEST_STATUSES.has(status);
    if (!statusValid) {
      if (status.length === 0) {
        errors.push(`${ruleId}: Status is empty (must be VERIFIED, FAILED, or BLOCKED)`);
      } else {
        errors.push(
          `${ruleId}: invalid Status "${status}" (must be VERIFIED, FAILED, or BLOCKED)`
        );
      }
    }

    const attemptsValid = ATTEMPTS_RE.test(attempts);
    let attemptsNum = 0;
    if (!attemptsValid) {
      errors.push(`${ruleId}: Attempts must be an integer 1, 2, or 3 (got "${attempts}")`);
    } else {
      attemptsNum = Number(attempts);
      if (status === "FAILED" && attemptsNum !== 3) {
        errors.push(`${ruleId}: FAILED requires Attempts to be 3 (got ${attemptsNum})`);
      }
    }

    if (note.length < 20) {
      errors.push(`${ruleId}: Note must be at least 20 characters (got ${note.length})`);
    }

    validateEvidenceField(ruleId, status, evidence, lineCountCache, errors);

    batchOutcomes.set(ruleId, {
      status,
      attempts: attemptsNum,
      evidence,
      note,
      testBatch: k,
    });
  }

  if (errors.length > 0) {
    fail(1, errors);
  }

  const mergedOutcomes = new Map(Object.entries(testManifest.outcomes));
  for (const [ruleId, outcome] of batchOutcomes.entries()) {
    mergedOutcomes.set(ruleId, outcome);
  }
  testManifest.outcomes = Object.fromEntries(
    [...mergedOutcomes.entries()].sort((a, b) => cmpAsc(a[0], b[0]))
  );
  batch.recorded = true;

  assertWritableRunOutputs(["TEST_STATUS.md", "test-manifest.json"]);
  writeAtomic(
    path.join(SECURITY_DIR, "TEST_STATUS.md"),
    renderTestStatusMd(testManifest, manifest, ctx)
  );
  writeAtomic(testManifestPath, `${JSON.stringify(testManifest, null, 2)}\n`);

  let verifiedCount = 0;
  let failedCount = 0;
  let blockedCount = 0;
  for (const outcome of batchOutcomes.values()) {
    if (outcome.status === "VERIFIED") verifiedCount += 1;
    else if (outcome.status === "FAILED") failedCount += 1;
    else if (outcome.status === "BLOCKED") blockedCount += 1;
  }

  const nextBatch = testManifest.testBatches.find((b) => !b.recorded);
  const nextStep = nextBatch
    ? `read .security/TEST_STATUS.md, then .security/TEST_${nextBatch.n}.md`
    : STATUS_ALL_TEST_RECORDED;

  process.stdout.write(
    `Recorded TEST_${k} (VERIFIED ${verifiedCount} · FAILED ${failedCount} · BLOCKED ${blockedCount}). NEXT: ${nextStep}\n`
  );
}

function cmdRule(args, ctx) {
  if (args.length !== 1 || !RULE_ID_RE.test(args[0])) {
    fail(1, ["Usage: rule <ruleId> (expected ID like A-P01-C01-S01-R01)", ...USAGE_LINES]);
  }

  const ruleId = args[0];
  const rule = ctx.maps.ruleById.get(ruleId);
  if (!rule) {
    fail(1, [`Unknown rule ID: ${ruleId}`]);
  }

  process.stdout.write(
    `### ${rule.id} · ${TIER_SHORT[rule.tier]} · ${rule.tag} · ${getRuleSubId(rule)} — ${rule.categoryName} › ${rule.subName}\n`
  );
  process.stdout.write(`**Rule:** ${collapseNewlines(rule.rule)}\n`);
}

// ============================================================================
// Argv Dispatch
// ============================================================================

function main() {
  const { data, rulesSha256 } = loadAndVerifyRules();
  const maps = buildHierarchyMaps(data);
  const ctx = { data, rulesSha256, maps };

  const [cmd, ...rest] = process.argv.slice(2);

  switch (cmd) {
    case "create":
      cmdCreate(rest, ctx);
      break;
    case "record":
      cmdRecord(rest, ctx);
      break;
    case "rule":
      cmdRule(rest, ctx);
      break;
    default:
      fail(1, USAGE_LINES);
  }
}

main();
