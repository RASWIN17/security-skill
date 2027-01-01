import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import process from "node:process";

// ============================================================================
// Constants
// ============================================================================

const ENGINE_VERSION = "1.0.0";
const BATCH_SIZE = 40;
const RULES_FILE = "SECURITY_RULES_JSON.json";
const RULES_TXT_FILE = "SECURITY_RULES.txt";
const CATEGORIES_FILE = "categories.md";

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
const PARENT_ID_RE = /^P\d{2}$/;
const CATEGORY_ID_RE = /^[A-E]-P\d{2}-C\d{2}$/;
const SUB_ID_RE = /^[A-E]-P\d{2}-C\d{2}-S\d{2}$/;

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

const SCAN_MAX_DEPTH = 8;
const SCAN_MAX_ENTRIES = 50000;
const SEARCH_MAX_DEPTH = 16;
const SEARCH_MAX_ENTRIES = 20000;
const SEARCH_MAX_FILE_BYTES = 1024 * 1024;
const VALID_OUTCOME_STATUSES = new Set(["DONE", "ALREADY_MET", "NOT_APPLICABLE"]);
const APPLIES_IF_RE = /\bapplies if(?:\s+|:\s*).*[\p{L}\p{N}]/iu;
const SCAN_RE_FLAGS = IS_WIN ? "i" : "";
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

const CI_PATH_PATTERNS = [
  new RegExp("^\\.github/workflows/[^/]+\\.ya?ml$", SCAN_RE_FLAGS),
  new RegExp("^\\.circleci/config\\.yml$", SCAN_RE_FLAGS),
  new RegExp("^\\.buildkite/[^/]+$", SCAN_RE_FLAGS),
];

const CI_NAME_PATTERNS = [
  new RegExp("^\\.gitlab-ci\\.yml$", SCAN_RE_FLAGS),
  new RegExp("^Jenkinsfile$", SCAN_RE_FLAGS),
  new RegExp("^azure-pipelines\\.yml$", SCAN_RE_FLAGS),
  new RegExp("^bitbucket-pipelines\\.yml$", SCAN_RE_FLAGS),
  new RegExp("^\\.drone\\.yml$", SCAN_RE_FLAGS),
  new RegExp("^\\.travis\\.yml$", SCAN_RE_FLAGS),
  new RegExp("^cloudbuild\\.ya?ml$", SCAN_RE_FLAGS),
];

const IAC_NAME_PATTERNS = [
  new RegExp("^.+\\.tf$", SCAN_RE_FLAGS),
  new RegExp("^.+\\.tf\\.json$", SCAN_RE_FLAGS),
  new RegExp("^Pulumi\\.yaml$", SCAN_RE_FLAGS),
  new RegExp("^cdk\\.json$", SCAN_RE_FLAGS),
  new RegExp("^.+\\.bicep$", SCAN_RE_FLAGS),
  new RegExp("^Chart\\.yaml$", SCAN_RE_FLAGS),
  new RegExp("^kustomization\\.ya?ml$", SCAN_RE_FLAGS),
  new RegExp("^Dockerfile$", SCAN_RE_FLAGS),
  new RegExp("^Dockerfile\\..+(?<!\\.(?:dockerignore|containerignore|md|txt))$", SCAN_RE_FLAGS),
  new RegExp("^.+\\.[Dd]ockerfile$", SCAN_RE_FLAGS),
  new RegExp("^Containerfile$", SCAN_RE_FLAGS),
  new RegExp("^Containerfile\\..+(?<!\\.(?:dockerignore|containerignore|md|txt))$", SCAN_RE_FLAGS),
  new RegExp("^.+\\.[Cc]ontainerfile$", SCAN_RE_FLAGS),
  new RegExp("^docker-compose.*\\.ya?ml$", SCAN_RE_FLAGS),
  new RegExp("^compose\\.ya?ml$", SCAN_RE_FLAGS),
  new RegExp("^serverless\\.ya?ml$", SCAN_RE_FLAGS),
  new RegExp("^vercel\\.json$", SCAN_RE_FLAGS),
  new RegExp("^netlify\\.toml$", SCAN_RE_FLAGS),
  new RegExp("^fly\\.toml$", SCAN_RE_FLAGS),
  new RegExp("^render\\.yaml$", SCAN_RE_FLAGS),
  new RegExp("^app\\.yaml$", SCAN_RE_FLAGS),
  new RegExp("^wrangler\\.(?:toml|json|jsonc)$", SCAN_RE_FLAGS),
  new RegExp("^firebase\\.json$", SCAN_RE_FLAGS),
  new RegExp("^apphosting\\.yaml$", SCAN_RE_FLAGS),
  new RegExp("^railway\\.(?:json|toml)$", SCAN_RE_FLAGS),
];

const THREAT_SKETCH_KEYS = ["assets", "entryPoints", "actors", "data", "thirdParties"];
const PROFILE_INVALID_MSG =
  "Ask the user the tier question (SKILL.md Phase 1) and write .security/profile.json";
const STATUS_NO_BATCHES =
  "No automatable rules (0 batches) — complete the task in Phase 6 (see MANUAL_RULES.md and Skipped), then go to Phase 7";
const STATUS_ALL_RECORDED = "All batches recorded — go to Phase 7";

const COMPANIONS_BEGIN = "<!-- companions:begin -->";
const COMPANIONS_END = "<!-- companions:end -->";
const SELECT_WHEN_SEP = " — Select when: ";

const BOOTSTRAP_BEGIN_LINE =
  "<!-- security-skill:begin (managed by security-skill init — do not edit) -->";
const BOOTSTRAP_END_LINE = "<!-- security-skill:end -->";
const AGENTS_IMPORT_RE = IS_WIN
  ? /^@(?:\.\/)?agents\.md$/i
  : /^@(?:\.\/)?AGENTS\.md$/;

const GIT_EXCLUDE_COMMENT = "# security-skill run files (local only)";
const GIT_EXCLUDE_IGNORE = "/.security/*";
const GIT_EXCLUDE_UNIGNORE = "!/.security/profile.json";

const USAGE_LINES = [
  "node <SKILL_DIR>/scripts/engine.mjs <command> [flags]",
  "  init                 install bootstrap block + .security/ + git exclude",
  "  run [--discard|--append]   validate selection, write batches",
  "  record <k>           validate BATCH_k outcomes, update BATCH_STATUS",
  "  clean [--keep-manual]      delete run files (keeps profile.json)",
  "  index [--strict]     maintainer: regenerate categories.md",
];

// ============================================================================
// Utils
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

function matchesCiPattern(relPosix, baseName) {
  for (const re of CI_PATH_PATTERNS) {
    if (re.test(relPosix)) return true;
  }
  for (const re of CI_NAME_PATTERNS) {
    if (re.test(baseName)) return true;
  }
  return false;
}

function matchesIacPattern(baseName) {
  for (const re of IAC_NAME_PATTERNS) {
    if (re.test(baseName)) return true;
  }
  return false;
}

function scanRepoForCiAndIac() {
  const ciFound = [];
  const iacFound = [];
  let visited = 0;

  function walk(absDir, relPrefix, depth) {
    if (visited >= SCAN_MAX_ENTRIES) return;
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => cmpAsc(a.name, b.name));

    for (const entry of entries) {
      if (visited >= SCAN_MAX_ENTRIES) return;
      visited += 1;

      const name = entry.name;
      const relPosix = relPrefix ? `${relPrefix}/${name}` : name;

      if (isInsideSkillDirRel(relPosix)) continue;

      if (entry.isDirectory()) {
        if (SCAN_SKIP_DIRS.has(IS_WIN ? name.toLowerCase() : name)) continue;
        if (depth + 1 < SCAN_MAX_DEPTH) {
          walk(path.join(absDir, name), relPosix, depth + 1);
        }
      } else if (entry.isFile()) {
        if (matchesCiPattern(relPosix, name)) ciFound.push(relPosix);
        if (matchesIacPattern(name)) iacFound.push(relPosix);
      } else if (entry.isSymbolicLink()) {
        const isCi = matchesCiPattern(relPosix, name);
        const isIac = matchesIacPattern(name);
        if ((isCi || isIac) && validateProjectRelPath(relPosix, { requireFile: true }).ok) {
          if (isCi) ciFound.push(relPosix);
          if (isIac) iacFound.push(relPosix);
        }
      }
    }
  }

  walk(PROJECT_ROOT, "", 0);
  ciFound.sort(cmpAsc);
  iacFound.sort(cmpAsc);
  return { ciFound, iacFound };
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

function skippedEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i].id !== b[i].id || a[i].reason !== b[i].reason) return false;
  }
  return true;
}

const BATCH_FILE_RE = IS_WIN ? /^BATCH_\d+\.md$/i : /^BATCH_\d+\.md$/;

function isRunOutputName(name) {
  if (BATCH_FILE_RE.test(name)) return true;
  if (IS_WIN) {
    const low = name.toLowerCase();
    return low === "batch_status.md" || low === "manual_rules.md" || low === "manifest.json";
  }
  return name === "BATCH_STATUS.md" || name === "MANUAL_RULES.md" || name === "manifest.json";
}

function isCleanableRunFileName(name, { keepManual = false } = {}) {
  if (normalizeForCompare(name) === "profile.json") return false;
  if (BATCH_FILE_RE.test(name)) return true;
  if (IS_WIN) {
    const low = name.toLowerCase();
    if (low === "batch_status.md" || low === "selection.json" || low === "manifest.json") {
      return true;
    }
    return !keepManual && low === "manual_rules.md";
  }
  if (name === "BATCH_STATUS.md" || name === "selection.json" || name === "manifest.json") {
    return true;
  }
  return !keepManual && name === "MANUAL_RULES.md";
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

function deleteRunOutputFiles() {
  if (!fs.existsSync(SECURITY_DIR)) return;
  let entries;
  try {
    entries = fs.readdirSync(SECURITY_DIR, { withFileTypes: true });
  } catch (err) {
    fail(1, [`Cannot read .security/: ${err.message}`]);
  }
  for (const entry of entries) {
    const name = entry.name;
    if (!isRunOutputName(name)) continue;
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
// Rules Loader + Integrity (§6.2)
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

// ============================================================================
// Run Helpers (§6.3, §6.4, §6.5, §6.6, §6.7, §6.8, §6.9)
// ============================================================================

function loadAndValidateProfile() {
  const profilePath = path.join(SECURITY_DIR, "profile.json");
  if (!fs.existsSync(profilePath)) {
    fail(1, [PROFILE_INVALID_MSG]);
  }

  let profile;
  try {
    profile = JSON.parse(stripBom(fs.readFileSync(profilePath, "utf8")));
  } catch {
    fail(1, [PROFILE_INVALID_MSG]);
  }

  if (
    !isPlainObject(profile) ||
    profile.schemaVersion !== 1 ||
    typeof profile.tier !== "string" ||
    !Object.hasOwn(PROFILE_TIER_RANK, profile.tier) ||
    profile.confirmedBy !== "user"
  ) {
    fail(1, [PROFILE_INVALID_MSG]);
  }

  return profile;
}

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

function getSubIdsForParent(parentId, maps) {
  const subs = [];
  for (const cat of maps.parentToCategories.get(parentId) || []) {
    for (const sub of maps.categoryToSubs.get(cat.fullId) || []) {
      subs.push(sub.fullId);
    }
  }
  return subs;
}

function getSubIdsForCategory(catFullId, maps) {
  return (maps.categoryToSubs.get(catFullId) || []).map((s) => s.fullId);
}

function hasSufficientCompanionProse(reason) {
  const proseOnly = reason
    .replace(/[A-E]-P\d{2}-C\d{2}(?:-S\d{2})?/gi, " ")
    .replace(/\b[PC]\d{2,}\b/gi, " ")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
  return proseOnly.length >= 15;
}

function loadAndValidateSelection({ data, maps, companions }) {
  const selPath = path.join(SECURITY_DIR, "selection.json");
  if (!fs.existsSync(selPath)) {
    fail(1, ["Missing .security/selection.json — write it per SKILL.md Phase 5 and rerun."]);
  }

  let rawBuf;
  try {
    rawBuf = fs.readFileSync(selPath);
  } catch (err) {
    fail(1, [`Cannot read .security/selection.json: ${err.message}`]);
  }

  const selectionSha256 = sha256(rawBuf);

  let sel;
  try {
    sel = JSON.parse(stripBom(rawBuf.toString("utf8")));
  } catch (err) {
    fail(1, [`Invalid .security/selection.json: invalid JSON (${err.message})`]);
  }

  if (!isPlainObject(sel)) {
    fail(1, ["Invalid .security/selection.json: root must be a JSON object"]);
  }

  const errors = [];

  // 1. schemaVersion and task
  if (sel.schemaVersion !== 1) {
    errors.push(`schemaVersion must be 1 (got ${JSON.stringify(sel.schemaVersion)})`);
  }
  if (typeof sel.task !== "string" || sel.task.trim().length === 0) {
    errors.push("task must be a non-empty string");
  } else if (sel.task.length > 4000) {
    errors.push(`task length (${sel.task.length}) exceeds maximum 4000 characters`);
  }

  // 2. ci and iac
  const needCiScan = isPlainObject(sel.ci) && sel.ci.repoHas === false;
  const needIacScan = isPlainObject(sel.iac) && sel.iac.repoHas === false;
  const scanResult = needCiScan || needIacScan ? scanRepoForCiAndIac() : null;

  for (const field of ["ci", "iac"]) {
    const obj = sel[field];
    if (!isPlainObject(obj)) {
      errors.push(`${field} must be an object with { repoHas, evidence, taskTouches }`);
      continue;
    }
    if (typeof obj.repoHas !== "boolean") {
      errors.push(`${field}.repoHas must be a boolean`);
    }
    if (typeof obj.taskTouches !== "boolean") {
      errors.push(`${field}.taskTouches must be a boolean`);
    }
    const evidenceIsArray = Array.isArray(obj.evidence);
    if (!evidenceIsArray) {
      errors.push(`${field}.evidence must be an array of strings`);
    } else {
      for (let i = 0; i < obj.evidence.length; i += 1) {
        if (typeof obj.evidence[i] !== "string") {
          errors.push(`${field}.evidence[${i}] must be a string`);
        }
      }
    }

    if (obj.repoHas === true) {
      if (evidenceIsArray && obj.evidence.length === 0) {
        errors.push(`${field}.repoHas is true, so ${field}.evidence must list at least one project-relative path`);
      } else if (evidenceIsArray) {
        for (let i = 0; i < obj.evidence.length; i += 1) {
          if (typeof obj.evidence[i] !== "string") continue;
          const check = validateProjectRelPath(obj.evidence[i], { requireFile: false });
          if (!check.ok) {
            errors.push(`${field}.evidence[${i}]: ${check.error}`);
          }
        }
      }
    } else if (obj.repoHas === false) {
      if (evidenceIsArray && obj.evidence.length > 0) {
        errors.push(`${field}.repoHas is false, so ${field}.evidence must be empty`);
      }
      const found = field === "ci" ? scanResult.ciFound : scanResult.iacFound;
      if (found.length > 0) {
        const label = field === "ci" ? "CI" : "IaC";
        errors.push(
          `${field}.repoHas is false, but ${label} files were found: ${found.join(", ")} (set ${field}.repoHas=true with these paths in ${field}.evidence)`
        );
      }
    }
  }

  // 3. threatSketch
  if (!isPlainObject(sel.threatSketch)) {
    errors.push(
      `threatSketch must be an object with keys: ${THREAT_SKETCH_KEYS.join(", ")}`
    );
  } else {
    for (const key of THREAT_SKETCH_KEYS) {
      const val = sel.threatSketch[key];
      if (!Array.isArray(val)) {
        errors.push(`threatSketch.${key} must be an array of strings`);
        continue;
      }
      const mustBeNonEmpty = key === "assets" || key === "entryPoints";
      for (let i = 0; i < val.length; i += 1) {
        if (typeof val[i] !== "string") {
          errors.push(`threatSketch.${key}[${i}] must be a string`);
        } else if (mustBeNonEmpty && val[i].trim().length === 0) {
          errors.push(`threatSketch.${key}[${i}] must be a non-empty string`);
        }
      }
      if (mustBeNonEmpty && val.length === 0) {
        errors.push(`threatSketch.${key} must be non-empty`);
      }
    }
  }

  // 4. selected
  const selectedSet = new Set();
  const selectedById = new Map();

  if (!Array.isArray(sel.selected)) {
    errors.push("selected must be an array");
  } else {
    if (sel.selected.length === 0) {
      errors.push("selected must contain at least 1 subcategory");
    }
    for (let i = 0; i < sel.selected.length; i += 1) {
      const item = sel.selected[i];
      if (!isPlainObject(item)) {
        errors.push(`selected[${i}] must be an object with { id, reason, evidence }`);
        continue;
      }

      const id = item.id;
      if (typeof id !== "string" || id.trim().length === 0) {
        errors.push(`selected[${i}].id must be a non-empty subcategory ID`);
      } else if (PARENT_ID_RE.test(id) && maps.parentToCategories.has(id)) {
        const subs = getSubIdsForParent(id, maps);
        errors.push(
          `selected[${i}].id "${id}" is a parent ID; select subcategories instead: ${subs.join(", ")}`
        );
      } else if (CATEGORY_ID_RE.test(id) && maps.categoryToSubs.has(id)) {
        const subs = getSubIdsForCategory(id, maps);
        errors.push(
          `selected[${i}].id "${id}" is a category ID; select subcategories instead: ${subs.join(", ")}`
        );
      } else if (/^C\d{2}$/.test(id)) {
        const cat = data.hierarchy.categories.find((c) => c.id === id);
        if (cat) {
          const fullCatId = `${cat.pillar}-${cat.parent}-${cat.id}`;
          const subs = getSubIdsForCategory(fullCatId, maps);
          errors.push(
            `selected[${i}].id "${id}" is a short category ID (${fullCatId}); select subcategories instead: ${subs.join(", ")}`
          );
        } else {
          errors.push(
            `selected[${i}].id "${id}" is not a valid subcategory ID (expected format like B-P05-C46-S01)`
          );
        }
      } else if (RULE_ID_RE.test(id) && maps.ruleById.has(id)) {
        const subId = id.slice(0, id.lastIndexOf("-"));
        errors.push(
          `selected[${i}].id "${id}" is a rule ID; select its subcategory "${subId}" instead`
        );
      } else if (!SUB_ID_RE.test(id) || !maps.subById.has(id)) {
        errors.push(
          `selected[${i}].id "${id}" is not a valid subcategory ID (expected format like B-P05-C46-S01)`
        );
      } else if (selectedSet.has(id)) {
        errors.push(`selected[${i}].id "${id}" is a duplicate selection`);
      } else {
        selectedSet.add(id);
        selectedById.set(id, item);
      }

      if (typeof item.reason !== "string" || item.reason.trim().length < 15) {
        errors.push(`selected[${i}].reason must be a string of at least 15 characters`);
      }
      if (typeof item.evidence !== "string" || item.evidence.trim().length < 5) {
        errors.push(`selected[${i}].evidence must be a string of at least 5 characters`);
      }
    }
  }

  // 5. rejected
  const rejectedSet = new Set();
  const rejectedById = new Map();

  if (!Array.isArray(sel.rejected)) {
    errors.push("rejected must be an array");
  } else {
    for (let i = 0; i < sel.rejected.length; i += 1) {
      const item = sel.rejected[i];
      if (!isPlainObject(item)) {
        errors.push(`rejected[${i}] must be an object with { id, reason }`);
        continue;
      }

      const id = item.id;
      const isValidParent = typeof id === "string" && PARENT_ID_RE.test(id) && maps.parentToCategories.has(id);
      const isValidCategory = typeof id === "string" && CATEGORY_ID_RE.test(id) && maps.categoryToSubs.has(id);
      const isValidSub = typeof id === "string" && SUB_ID_RE.test(id) && maps.subById.has(id);

      if (!isValidParent && !isValidCategory && !isValidSub) {
        errors.push(
          `rejected[${i}].id ${JSON.stringify(id)} is not a valid parent (P01), category (A-P01-C01), or subcategory (A-P01-C01-S01) ID`
        );
      } else if (rejectedSet.has(id)) {
        errors.push(`rejected[${i}].id "${id}" is a duplicate rejection`);
      } else {
        rejectedSet.add(id);
        rejectedById.set(id, item);
      }

      if (typeof item.reason !== "string" || item.reason.trim().length < 15) {
        errors.push(`rejected[${i}].reason must be a string of at least 15 characters`);
      }
    }
  }

  // 6. Coverage (exclusive-or at every level)
  if (
    Array.isArray(sel.selected) &&
    Array.isArray(sel.rejected) &&
    (selectedSet.size > 0 || sel.selected.length === 0)
  ) {
    const activeCategories = new Set();
    const activeParents = new Set();

    for (const subId of selectedSet) {
      const sub = maps.subById.get(subId);
      activeParents.add(sub.parent);
      activeCategories.add(`${sub.pillar}-${sub.parent}-${sub.category}`);
    }

    const validRejectedFrontier = new Set();
    const conflicted = new Set();

    for (const parent of data.hierarchy.parents) {
      const inP = activeParents.has(parent.id);
      const inR = rejectedSet.has(parent.id);
      if (inP && inR) {
        conflicted.add(parent.id);
        errors.push(
          `Coverage conflict on ${parent.id}: selected via subcategories and also in rejected (remove ${parent.id} from rejected)`
        );
      } else if (!inP && !inR) {
        errors.push(
          `Coverage gap: missing parent ${parent.id} (${parent.name}) — select a subcategory under it or add ${parent.id} to rejected`
        );
      } else if (!inP && inR) {
        validRejectedFrontier.add(parent.id);
      }
    }

    for (const parent of data.hierarchy.parents) {
      if (!activeParents.has(parent.id)) continue;
      for (const cat of maps.parentToCategories.get(parent.id)) {
        const inC = activeCategories.has(cat.fullId);
        const inR = rejectedSet.has(cat.fullId);
        if (inC && inR) {
          conflicted.add(cat.fullId);
          errors.push(
            `Coverage conflict on ${cat.fullId}: selected via subcategories and also in rejected (remove ${cat.fullId} from rejected)`
          );
        } else if (!inC && !inR) {
          errors.push(
            `Coverage gap: missing category ${cat.fullId} (${cat.name}) under ${parent.id} — select a subcategory or add ${cat.fullId} to rejected`
          );
        } else if (!inC && inR) {
          validRejectedFrontier.add(cat.fullId);
        }
      }
    }

    for (const parent of data.hierarchy.parents) {
      if (!activeParents.has(parent.id)) continue;
      for (const cat of maps.parentToCategories.get(parent.id)) {
        if (!activeCategories.has(cat.fullId)) continue;
        for (const sub of maps.categoryToSubs.get(cat.fullId)) {
          const inS = selectedSet.has(sub.fullId);
          const inR = rejectedSet.has(sub.fullId);
          if (inS && inR) {
            conflicted.add(sub.fullId);
            errors.push(
              `Coverage conflict on ${sub.fullId}: listed in both selected and rejected (remove from one)`
            );
          } else if (!inS && !inR) {
            errors.push(
              `Coverage gap: missing subcategory ${sub.fullId} (${sub.name}) under ${cat.fullId} — add to selected or rejected`
            );
          } else if (!inS && inR) {
            validRejectedFrontier.add(sub.fullId);
          }
        }
      }
    }

    for (const rId of rejectedSet) {
      if (!conflicted.has(rId) && !validRejectedFrontier.has(rId)) {
        const cat = maps.categoryByFullId.get(rId);
        if (cat && rejectedSet.has(cat.parent) && !activeParents.has(cat.parent)) {
          errors.push(
            `rejected "${rId}": parent ${cat.parent} is already rejected; remove ${rId} (if ${cat.id} is a companion, cite ${cat.id} with a reason inside ${cat.parent}'s rejection reason)`
          );
        } else {
          errors.push(`rejected "${rId}": not a decision point; remove it`);
        }
      }
    }

    // 7. Companions enforcement (1-hop from activeCategories)
    if (companions && companions.companionsByTrigger) {
      const requiredCompanions = new Map();
      for (const triggerCatId of [...activeCategories].sort(cmpAsc)) {
        const triggered = companions.companionsByTrigger.get(triggerCatId);
        if (!triggered) continue;
        for (const compFullId of triggered) {
          if (!requiredCompanions.has(compFullId)) {
            requiredCompanions.set(compFullId, new Set());
          }
          requiredCompanions.get(compFullId).add(triggerCatId);
        }
      }

      const rejectedParentCompanions = new Map();

      for (const compFullId of [...requiredCompanions.keys()].sort(cmpAsc)) {
        if (activeCategories.has(compFullId)) continue;

        const comp = maps.categoryByFullId.get(compFullId);
        if (!comp) continue;

        const triggers = [...requiredCompanions.get(compFullId)].sort(cmpAsc).join(", ");

        // Active parent: Step 6 already requires compFullId in rejected; enforce prose check (#6)
        if (activeParents.has(comp.parent)) {
          if (rejectedById.has(compFullId) && !conflicted.has(compFullId)) {
            const catRejection = rejectedById.get(compFullId);
            if (typeof catRejection.reason === "string" && !hasSufficientCompanionProse(catRejection.reason)) {
              errors.push(
                `rejected "${compFullId}": reason must include at least 15 characters of explanation beyond parent/category IDs (triggered companion of ${triggers})`
              );
            }
          }
          continue;
        }

        // Missing or conflicted parent: Step 6 already reported it
        if (!rejectedById.has(comp.parent) || conflicted.has(comp.parent)) continue;

        const parentRejection = rejectedById.get(comp.parent);
        if (typeof parentRejection.reason !== "string") continue;

        const mentionRe = new RegExp(`\\b${comp.id}\\b`, "i");
        if (!mentionRe.test(parentRejection.reason)) {
          errors.push(
            `Companion ${compFullId} (${comp.name}) triggered by ${triggers}: select a subcategory under ${compFullId}, or explicitly cite ${comp.id} (individually, not as a range) with a reason inside ${comp.parent}'s rejection reason`
          );
        }

        if (!rejectedParentCompanions.has(comp.parent)) {
          rejectedParentCompanions.set(comp.parent, []);
        }
        rejectedParentCompanions.get(comp.parent).push(comp);
      }

      for (const [parentId, comps] of [...rejectedParentCompanions.entries()].sort((a, b) =>
        cmpAsc(a[0], b[0])
      )) {
        const parentRejection = rejectedById.get(parentId);
        if (!parentRejection || typeof parentRejection.reason !== "string") continue;

        if (!hasSufficientCompanionProse(parentRejection.reason)) {
          const compIds = comps.map((c) => c.id).join(", ");
          errors.push(
            `rejected "${parentId}": reason must include at least 15 characters of explanation beyond parent/category IDs (covers companion(s): ${compIds})`
          );
        }
      }
    }
  }

  if (errors.length > 0) {
    fail(1, ["Invalid .security/selection.json:", ...errors]);
  }

  const selectedIds = [...selectedSet].sort(cmpAsc);
  return { sel, selectionSha256, selectedIds, selectedById };
}

function computeRuleSet({ selectedIds, tier, hasCI, hasIaC }, { data, maps }) {
  const tierLimit = PROFILE_TIER_RANK[tier];
  const selectedSet = new Set(selectedIds);

  const autoSet = new Set();
  const manualSet = new Set();
  const skippedMap = new Map();
  const viaRefMap = new Map();
  const seen = new Set();
  const queue = [];

  function partition(rule) {
    if (rule.tag === "human") {
      manualSet.add(rule.id);
      return true;
    }
    if (rule.tag === "code") {
      autoSet.add(rule.id);
      return true;
    }
    if (rule.tag === "ci") {
      if (hasCI) {
        autoSet.add(rule.id);
        return true;
      }
      skippedMap.set(rule.id, "ci rule, hasCI=false");
      return false;
    }
    if (rule.tag === "infra") {
      if (hasIaC) {
        autoSet.add(rule.id);
        return true;
      }
      skippedMap.set(rule.id, "infra rule, hasIaC=false");
      return false;
    }
    return false;
  }

  const base = [];
  for (const r of data.rules) {
    const subId = `${r.pillar}-${r.parent}-${r.category}-${r.sub}`;
    if (selectedSet.has(subId) && TIER_RANK[r.tier] <= tierLimit) {
      base.push(r);
    }
  }
  base.sort((a, b) => cmpAsc(a.id, b.id));

  for (const r of base) {
    seen.add(r.id);
    if (partition(r)) {
      queue.push(r.id);
    }
  }

  let qIdx = 0;
  while (qIdx < queue.length) {
    const fromId = queue[qIdx++];
    const fromRule = maps.ruleById.get(fromId);
    for (const refId of fromRule.refs || []) {
      if (seen.has(refId)) continue;
      const refRule = maps.ruleById.get(refId);
      if (TIER_RANK[refRule.tier] > tierLimit) continue;
      seen.add(refId);
      viaRefMap.set(refId, fromId);
      if (partition(refRule)) {
        queue.push(refId);
      }
    }
  }

  const auto = [...autoSet].sort(cmpAsc);
  const manual = [...manualSet].sort(cmpAsc);
  const skipped = [...skippedMap.entries()]
    .sort((a, b) => cmpAsc(a[0], b[0]))
    .map(([id, reason]) => ({ id, reason }));
  const viaRef = Object.fromEntries(
    [...viaRefMap.entries()].sort((a, b) => cmpAsc(a[0], b[0]))
  );

  return { auto, manual, skipped, viaRef };
}

function getRuleSubId(rule) {
  return `${rule.pillar}-${rule.parent}-${rule.category}-${rule.sub}`;
}

function formatSubHeading(rule) {
  return `${getRuleSubId(rule)} · ${rule.categoryName} › ${rule.subName}`;
}

function formatCiIacSource(enabled, section) {
  if (!enabled) return "OFF";
  if (isPlainObject(section)) {
    if (section.repoHas && section.taskTouches) return "ON (repo+task)";
    if (section.repoHas) return "ON (repo)";
    if (section.taskTouches) return "ON (task)";
  }
  return "ON";
}

function getEngineCommandPath() {
  return SKILL_REL ? `${SKILL_REL}/scripts/engine.mjs` : "scripts/engine.mjs";
}

function renderBatchMd({ batchNumber, totalBatches, ruleIds, prevBatchLastSub, manifest }, { maps }) {
  const taskLine = collapseNewlines(manifest.task);
  const ciText = manifest.hasCI ? "ON" : "OFF";
  const iacText = manifest.hasIaC ? "ON" : "OFF";
  const engineCmd = `node ${getEngineCommandPath()} record ${batchNumber}`;

  const lines = [
    `# BATCH ${batchNumber} of ${totalBatches} — ${taskLine}`,
    `**Profile:** Tier ${manifest.tier} · CI rules ${ciText} · IaC rules ${iacText} · **Rules in this batch:** ${ruleIds.length}`,
    "",
    "## How to complete this batch",
    "1. Apply every rule below that fits the change. Use each **Test:** as the acceptance criterion.",
    "2. For EVERY rule, replace `PENDING` with `DONE`, `ALREADY_MET`, or `NOT_APPLICABLE`, then fill **Evidence** and **Note** (one line each).",
    "3. Evidence items, separated by `; `:",
    "   - `path/to/file.ext:LINE` or `path/to/file.ext:START-END` (project-relative, forward slashes)",
    "   - `search:\"REGEX\" in path/ -> N matches` (case-insensitive; N = number of matching lines)",
    "4. `DONE` / `ALREADY_MET` need at least one file:line. `NOT_APPLICABLE` needs proof and a Note containing `Applies if …`.",
    `5. Do not edit Rule or Test text. Then run: \`${engineCmd}\``,
    "",
    "---",
  ];

  let currentSubId = null;

  for (let i = 0; i < ruleIds.length; i += 1) {
    const rule = maps.ruleById.get(ruleIds[i]);
    const subId = getRuleSubId(rule);

    if (subId !== currentSubId) {
      if (i > 0) lines.push("");
      const continued = i === 0 && batchNumber > 1 && prevBatchLastSub === subId ? " (continued)" : "";
      lines.push(`## ${formatSubHeading(rule)}${continued}`);
      currentSubId = subId;
    }

    const viaSuffix = Object.hasOwn(manifest.viaRef, rule.id)
      ? ` · via ref from ${manifest.viaRef[rule.id]}`
      : "";

    lines.push("");
    lines.push(`### ${rule.id} · ${TIER_SHORT[rule.tier]} · ${rule.tag}${viaSuffix}`);
    lines.push(`**Rule:** ${collapseNewlines(rule.rule)}`);
    lines.push(`**Test:** ${collapseNewlines(rule.test)}`);
    lines.push("**Status:** PENDING");
    lines.push("**Evidence:**");
    lines.push("**Note:**");
  }

  return `${lines.join("\n")}\n`;
}

function renderManualRulesMd(manifest, { maps }) {
  const taskLine = collapseNewlines(manifest.task);
  const lines = [
    "# Manual Security Rules — human action required",
    `**Task:** ${taskLine} · **Tier:** ${manifest.tier} · **Rules:** ${manifest.manual.length}`,
    "These rules need a person (process, policy, review, vendor setup). The agent does not implement them.",
  ];

  if (manifest.manual.length === 0) {
    lines.push("");
    lines.push("No manual rules for this selection.");
    return `${lines.join("\n")}\n`;
  }

  let currentSubId = null;
  for (const ruleId of manifest.manual) {
    const rule = maps.ruleById.get(ruleId);
    const subId = getRuleSubId(rule);
    if (subId !== currentSubId) {
      lines.push("");
      lines.push(`## ${formatSubHeading(rule)}`);
      currentSubId = subId;
    }

    const viaSuffix = Object.hasOwn(manifest.viaRef, rule.id)
      ? ` · via ref from ${manifest.viaRef[rule.id]}`
      : "";

    lines.push(`### ${rule.id} · ${TIER_SHORT[rule.tier]} · ${rule.tag}${viaSuffix}`);
    lines.push(`**Rule:** ${collapseNewlines(rule.rule)}`);
    lines.push(`**Test:** ${collapseNewlines(rule.test)}`);
  }

  return `${lines.join("\n")}\n`;
}

function renderBatchStatusMd(manifest, sel, { maps }) {
  const taskLine = collapseNewlines(manifest.task);
  const ciDesc = formatCiIacSource(manifest.hasCI, sel?.ci);
  const iacDesc = formatCiIacSource(manifest.hasIaC, sel?.iac);

  const totalBatches = manifest.batches.length;
  const recordedBatches = manifest.batches.filter((b) => b.recorded).length;
  const totalAutoRules = manifest.batches.reduce((sum, b) => sum + b.rules.length, 0);
  const currentBatch = manifest.batches.find((b) => !b.recorded) || null;

  const doneEntries = [];
  const alreadyMetEntries = [];
  const notApplicableEntries = [];
  const batchCounts = new Map();

  let resolvedCount = 0;

  for (const batch of manifest.batches) {
    if (!batch.recorded) continue;
    let done = 0;
    let alreadyMet = 0;
    let notApplicable = 0;

    for (const ruleId of batch.rules) {
      if (!Object.hasOwn(manifest.outcomes, ruleId)) continue;
      const outcome = manifest.outcomes[ruleId];
      resolvedCount += 1;
      const entry = { ruleId, outcome };
      if (outcome.status === "DONE") {
        done += 1;
        doneEntries.push(entry);
      } else if (outcome.status === "ALREADY_MET") {
        alreadyMet += 1;
        alreadyMetEntries.push(entry);
      } else if (outcome.status === "NOT_APPLICABLE") {
        notApplicable += 1;
        notApplicableEntries.push(entry);
      }
    }

    batchCounts.set(batch.n, { done, alreadyMet, notApplicable });
  }

  doneEntries.sort((a, b) => cmpAsc(a.ruleId, b.ruleId));
  alreadyMetEntries.sort((a, b) => cmpAsc(a.ruleId, b.ruleId));
  notApplicableEntries.sort((a, b) => cmpAsc(a.ruleId, b.ruleId));

  let currentBatchText;
  if (totalBatches === 0) {
    currentBatchText = STATUS_NO_BATCHES;
  } else if (currentBatch === null) {
    currentBatchText = STATUS_ALL_RECORDED;
  } else {
    currentBatchText = `BATCH_${currentBatch.n}.md (${currentBatch.rules.length} rules)`;
  }

  const lines = [
    "# Security Batch Status",
    `> Generated by security-skill ${ENGINE_VERSION}. Do not edit — run \`record\` to update.`,
    "",
    `**Task:** ${taskLine}`,
    `**Profile:** Tier ${manifest.tier} (${PROFILE_TIER_DESC[manifest.tier]}) · CI rules ${ciDesc} · IaC rules ${iacDesc}`,
    `**Progress:** ${recordedBatches} / ${totalBatches} batches recorded · ${resolvedCount} / ${totalAutoRules} rules resolved`,
    `**▶ Current batch:** ${currentBatchText}`,
  ];

  if (totalBatches > 0) {
    lines.push("");
    lines.push("| Batch | Rules | DONE | ALREADY_MET | NOT_APPLICABLE | State |");
    lines.push("|---|---|---|---|---|---|");
    for (const batch of manifest.batches) {
      if (batch.recorded) {
        const c = batchCounts.get(batch.n) || { done: 0, alreadyMet: 0, notApplicable: 0 };
        lines.push(
          `| ${batch.n} | ${batch.rules.length} | ${c.done} | ${c.alreadyMet} | ${c.notApplicable} | ✅ recorded |`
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
        `- **${ruleId}** · Batch ${outcome.batch} · ${TIER_SHORT[rule.tier]} · ${rule.tag} — ${rule.subName}`
      );
      lines.push(`  - Evidence: ${collapseNewlines(outcome.evidence)}`);
      lines.push(`  - Note: ${collapseNewlines(outcome.note)}`);
    }
  }

  appendOutcomeSection("## ✅ DONE", doneEntries);
  appendOutcomeSection("## ☑️ ALREADY_MET", alreadyMetEntries);
  appendOutcomeSection("## ⛔ NOT_APPLICABLE", notApplicableEntries);

  lines.push("");
  lines.push(`## 🧑 Manual rules (${manifest.manual.length}) → MANUAL_RULES.md`);
  lines.push(`## ⏭️ Skipped by profile (${manifest.skipped.length})`);
  if (manifest.skipped.length === 0) {
    lines.push("- none");
  } else {
    for (const item of manifest.skipped) {
      lines.push(`- **${item.id}** — ${item.reason}`);
    }
  }

  const reasonBySubId = new Map();
  if (isPlainObject(sel) && Array.isArray(sel.selected)) {
    for (const item of sel.selected) {
      if (isPlainObject(item) && typeof item.id === "string" && typeof item.reason === "string") {
        reasonBySubId.set(item.id, collapseNewlines(item.reason));
      }
    }
  }

  lines.push(`## Selected subcategories (${manifest.selected.length})`);
  for (const subId of manifest.selected) {
    const sub = maps.subById.get(subId);
    const reason = reasonBySubId.get(subId);
    if (reason) {
      lines.push(`- **${subId}** ${sub.name} — ${reason}`);
    } else {
      lines.push(`- **${subId}** ${sub.name}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

function printRunSummary(manifest) {
  const totalAuto = manifest.batches.reduce((sum, b) => sum + b.rules.length, 0);
  const batchSizes = manifest.batches.map((b) => b.rules.length).join(", ");
  const viaRefCount = Object.keys(manifest.viaRef).length;
  const ciText = manifest.hasCI ? "ON" : "OFF";
  const iacText = manifest.hasIaC ? "ON" : "OFF";

  let nextLine;
  if (manifest.batches.length === 0) {
    nextLine = `NEXT: ${STATUS_NO_BATCHES}`;
  } else {
    const currentBatch = manifest.batches.find((b) => !b.recorded);
    if (!currentBatch) {
      nextLine = `NEXT: ${STATUS_ALL_RECORDED}`;
    } else {
      nextLine = `NEXT: read .security/BATCH_STATUS.md, then .security/BATCH_${currentBatch.n}.md`;
    }
  }

  process.stdout.write(
    `security-skill ${ENGINE_VERSION} · tier ${manifest.tier} · CI rules ${ciText} · IaC rules ${iacText}\n`
  );
  process.stdout.write(
    `selected subcategories: ${manifest.selected.length} · auto rules: ${totalAuto} · batches: ${manifest.batches.length} [${batchSizes}] · manual: ${manifest.manual.length} · skipped by profile: ${manifest.skipped.length} · via ref: ${viaRefCount}\n`
  );
  process.stdout.write(`${nextLine}\n`);
}

// ============================================================================
// Init Helpers (§6.1, §6.11b)
// ============================================================================

function getSkillMdPath() {
  return SKILL_REL ? `${SKILL_REL}/SKILL.md` : "SKILL.md";
}

function renderBootstrapBlock(eol = "\n") {
  return [
    BOOTSTRAP_BEGIN_LINE,
    "## Security gate — mandatory",
    `Before you write, modify, or delete any code, configuration, CI, infrastructure, or dependency file, read \`${getSkillMdPath()}\` and follow it from Phase 0. Do this for every task, including small ones.`,
    `Engine: \`node ${getEngineCommandPath()}\``,
    BOOTSTRAP_END_LINE,
  ].join(eol);
}

function detectEol(body) {
  return body.includes("\r\n") ? "\r\n" : "\n";
}

function isBootstrapBeginLine(text) {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<!--") || !trimmed.endsWith("-->")) return false;
  const inner = trimmed.slice(4, -3);
  if (inner.includes("-->")) return false;
  const innerTrimmed = inner.trim();
  return (
    innerTrimmed === "security-skill:begin" ||
    /^security-skill:begin\s/.test(innerTrimmed)
  );
}

function isBootstrapEndLine(text) {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<!--") || !trimmed.endsWith("-->")) return false;
  return trimmed.slice(4, -3).trim() === "security-skill:end";
}

function scanMarkdownLines(body) {
  const lines = [];
  let i = 0;
  const n = body.length;
  while (i < n) {
    const start = i;
    while (i < n && body[i] !== "\n" && body[i] !== "\r") {
      i += 1;
    }
    const end = i;
    const text = body.slice(start, end);

    if (i < n) {
      if (body[i] === "\r" && body[i + 1] === "\n") {
        i += 2;
      } else {
        i += 1;
      }
    }

    lines.push({ start, end, text, inFence: false });
  }

  // Mark only genuinely closed fenced code blocks so lone dividers (~~~) or
  // unclosed fences in user docs never block init or break idempotency.
  const failedFenceLen = { "`": Infinity, "~": Infinity };
  let idx = 0;
  while (idx < lines.length) {
    const openMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(lines[idx].text);
    if (!openMatch) {
      idx += 1;
      continue;
    }
    const fenceChar = openMatch[1][0];
    const fenceLen = openMatch[1].length;
    const info = openMatch[2];
    if (info.includes(fenceChar) || fenceLen >= failedFenceLen[fenceChar]) {
      idx += 1;
      continue;
    }

    let closeIdx = -1;
    for (let k = idx + 1; k < lines.length; k += 1) {
      const closeMatch = /^[ \t]*(`{3,}|~{3,})[ \t]*$/.exec(lines[k].text);
      if (closeMatch && closeMatch[1][0] === fenceChar && closeMatch[1].length >= fenceLen) {
        closeIdx = k;
        break;
      }
    }

    if (closeIdx !== -1) {
      for (let j = idx; j <= closeIdx; j += 1) {
        lines[j].inFence = true;
      }
      idx = closeIdx + 1;
    } else {
      failedFenceLen[fenceChar] = fenceLen;
      idx += 1;
    }
  }

  return lines;
}

function planManagedMarkdownUpdate(raw, fileName, { allowAgentsImportSkip = false } = {}) {
  const hasBom = raw.length > 0 && raw.charCodeAt(0) === 0xfeff;
  const bom = hasBom ? "\uFEFF" : "";
  const body = hasBom ? raw.slice(1) : raw;
  const eol = detectEol(body);
  const block = renderBootstrapBlock(eol);

  const lines = scanMarkdownLines(body);

  const beginLines = [];
  const endLines = [];
  let hasAgentsImport = false;

  for (const line of lines) {
    if (line.inFence) continue;
    if (isBootstrapBeginLine(line.text)) {
      beginLines.push(line);
    } else if (isBootstrapEndLine(line.text)) {
      endLines.push(line);
    } else if (allowAgentsImportSkip && AGENTS_IMPORT_RE.test(line.text.trim())) {
      hasAgentsImport = true;
    }
  }

  if (beginLines.length > 1 || endLines.length > 1) {
    return {
      ok: false,
      error: `${fileName}: found multiple security-skill managed blocks; remove duplicates and rerun init`,
    };
  }
  if (beginLines.length === 1 && endLines.length === 0) {
    return {
      ok: false,
      error: `${fileName}: found security-skill:begin marker without matching security-skill:end marker; fix the file and rerun init`,
    };
  }
  if (beginLines.length === 0 && endLines.length === 1) {
    return {
      ok: false,
      error: `${fileName}: found security-skill:end marker without matching security-skill:begin marker; fix the file and rerun init`,
    };
  }

  if (beginLines.length === 1 && endLines.length === 1) {
    const bLine = beginLines[0];
    const eLine = endLines[0];
    if (eLine.start < bLine.start) {
      return {
        ok: false,
        error: `${fileName}: security-skill:end appears before security-skill:begin; fix the file and rerun init`,
      };
    }
    const nextBody = `${body.slice(0, bLine.start)}${block}${body.slice(eLine.end)}`;
    const nextRaw = `${bom}${nextBody}`;
    return {
      ok: true,
      changed: nextRaw !== raw,
      content: nextRaw,
      hasBlock: true,
      action: nextRaw !== raw ? "updated" : "unchanged",
    };
  }

  if (allowAgentsImportSkip && hasAgentsImport) {
    return {
      ok: true,
      changed: false,
      content: raw,
      hasBlock: false,
      action: "unchanged (imports @AGENTS.md)",
    };
  }

  let nextBody;
  if (body.trim().length === 0) {
    nextBody = `${block}${eol}`;
  } else {
    const trimmedEnd = body.replace(/(?:\r\n|\n|\r)+$/, "");
    nextBody = `${trimmedEnd}${eol}${eol}${block}${eol}`;
  }

  const nextRaw = `${bom}${nextBody}`;
  return {
    ok: true,
    changed: nextRaw !== raw,
    content: nextRaw,
    hasBlock: true,
    action: "updated",
  };
}

function planGitExcludeUpdate(raw) {
  const hasBom = raw.length > 0 && raw.charCodeAt(0) === 0xfeff;
  const bom = hasBom ? "\uFEFF" : "";
  const body = hasBom ? raw.slice(1) : raw;
  const eol = detectEol(body);

  const normalizedLines =
    body.length === 0 ? [] : body.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  if (normalizedLines.length > 0 && normalizedLines[normalizedLines.length - 1] === "") {
    normalizedLines.pop();
  }

  let lastIgnoreIdx = -1;
  let lastUnignoreIdx = -1;
  let hasComment = false;

  for (let i = 0; i < normalizedLines.length; i += 1) {
    const line = normalizedLines[i];
    if (line === GIT_EXCLUDE_IGNORE) lastIgnoreIdx = i;
    else if (line === GIT_EXCLUDE_UNIGNORE) lastUnignoreIdx = i;
    else if (line === GIT_EXCLUDE_COMMENT) hasComment = true;
  }

  if (lastIgnoreIdx !== -1 && lastUnignoreIdx > lastIgnoreIdx) {
    return {
      changed: false,
      content: raw,
      action: "unchanged",
    };
  }

  let linesToAppend;
  if (lastIgnoreIdx !== -1 && lastUnignoreIdx === -1) {
    linesToAppend = hasComment
      ? [GIT_EXCLUDE_UNIGNORE]
      : [GIT_EXCLUDE_COMMENT, GIT_EXCLUDE_UNIGNORE];
  } else {
    linesToAppend = [GIT_EXCLUDE_COMMENT, GIT_EXCLUDE_IGNORE, GIT_EXCLUDE_UNIGNORE];
  }

  const block = linesToAppend.join(eol);
  let nextBody;
  if (body.trim().length === 0) {
    nextBody = `${block}${eol}`;
  } else {
    const trimmedEnd = body.replace(/(?:\r\n|\n|\r)+$/, "");
    nextBody = `${trimmedEnd}${eol}${eol}${block}${eol}`;
  }

  const nextRaw = `${bom}${nextBody}`;
  return {
    changed: nextRaw !== raw,
    content: nextRaw,
    action: "updated",
  };
}

function resolveInitTargetFile(relName) {
  const absPath = path.join(PROJECT_ROOT, ...relName.split("/"));
  let lstat;
  try {
    lstat = fs.lstatSync(absPath);
  } catch (err) {
    if (err.code === "ENOENT") {
      return { ok: true, exists: false, absPath, writePath: absPath, realPath: null, isSymlink: false };
    }
    return { ok: false, error: `Cannot access ${relName}: ${err.message}` };
  }

  if (lstat.isDirectory()) {
    return { ok: false, error: `${relName} is a directory; remove or rename it and rerun init` };
  }

  if (lstat.isSymbolicLink()) {
    let realPath;
    try {
      realPath = fs.realpathSync(absPath);
    } catch (err) {
      return {
        ok: false,
        error: `${relName} is a broken symlink (${err.message}); fix or remove it and rerun init`,
      };
    }

    const relReal = toPosix(path.relative(REAL_PROJECT_ROOT, realPath));
    if (isEscapingRelPath(relReal) || relReal === "") {
      return {
        ok: false,
        error: `${relName} is a symlink pointing outside the project; fix or remove it and rerun init`,
      };
    }
    if (isInsideSecurityDirRel(relReal)) {
      return {
        ok: false,
        error: `${relName} is a symlink pointing inside .security/; fix or remove it and rerun init`,
      };
    }
    if (REAL_SKILL_REL !== "" && isInsideSkillDirRel(relReal)) {
      return {
        ok: false,
        error: `${relName} is a symlink pointing inside skill directory; fix or remove it and rerun init`,
      };
    }

    let stat;
    try {
      stat = fs.statSync(realPath);
    } catch (err) {
      return { ok: false, error: `Cannot stat symlink target for ${relName}: ${err.message}` };
    }
    if (!stat.isFile()) {
      return {
        ok: false,
        error: `${relName} symlink does not point to a regular file; fix or remove it and rerun init`,
      };
    }

    return { ok: true, exists: true, absPath, writePath: realPath, realPath, isSymlink: true };
  }

  if (!lstat.isFile()) {
    return { ok: false, error: `${relName} is not a regular file` };
  }

  let realPath;
  try {
    realPath = fs.realpathSync(absPath);
  } catch (err) {
    return { ok: false, error: `Cannot resolve ${relName}: ${err.message}` };
  }

  return { ok: true, exists: true, absPath, writePath: absPath, realPath, isSymlink: false };
}

// ============================================================================
// Commands
// ============================================================================

function cmdInit(args, _ctx) {
  if (args.length > 0) {
    fail(1, [`Unknown argument for init: ${args[0]}`, ...USAGE_LINES]);
  }

  const errors = [];
  const writes = [];
  const summary = [];
  const handledBlockRealPaths = new Set();

  // 1. .security/ directory
  let needSecurityDir = false;
  try {
    const secLstat = fs.lstatSync(SECURITY_DIR);
    if (secLstat.isSymbolicLink()) {
      errors.push(".security is a symlink; remove it and rerun init");
    } else if (!secLstat.isDirectory()) {
      errors.push(".security exists and is not a directory; remove it and rerun init");
    } else {
      summary.push(".security/: exists");
    }
  } catch (err) {
    if (err.code === "ENOENT") {
      needSecurityDir = true;
      summary.push(".security/: created");
    } else {
      errors.push(`Cannot access .security/: ${err.message}`);
    }
  }

  // 2. AGENTS.md (create if missing; insert or update managed block)
  const agentsTarget = resolveInitTargetFile("AGENTS.md");
  if (!agentsTarget.ok) {
    errors.push(agentsTarget.error);
  } else if (!agentsTarget.exists) {
    writes.push({
      writePath: agentsTarget.writePath,
      content: `${renderBootstrapBlock("\n")}\n`,
    });
    handledBlockRealPaths.add(normalizeForCompare(path.join(REAL_PROJECT_ROOT, "AGENTS.md")));
    summary.push("AGENTS.md: created");
  } else {
    let raw;
    try {
      raw = fs.readFileSync(agentsTarget.writePath, "utf8");
    } catch (err) {
      errors.push(`Cannot read AGENTS.md: ${err.message}`);
    }
    if (raw !== undefined) {
      const plan = planManagedMarkdownUpdate(raw, "AGENTS.md");
      if (!plan.ok) {
        errors.push(plan.error);
      } else {
        handledBlockRealPaths.add(normalizeForCompare(agentsTarget.realPath));
        if (plan.changed) {
          writes.push({ writePath: agentsTarget.writePath, content: plan.content });
        }
        summary.push(`AGENTS.md: ${plan.action}`);
      }
    }
  }

  // 3. CLAUDE.md (insert if exists without @AGENTS.md; otherwise create containing @AGENTS.md)
  const claudeTarget = resolveInitTargetFile("CLAUDE.md");
  if (!claudeTarget.ok) {
    errors.push(claudeTarget.error);
  } else if (!claudeTarget.exists) {
    writes.push({
      writePath: claudeTarget.writePath,
      content: "@AGENTS.md\n",
    });
    summary.push("CLAUDE.md: created (@AGENTS.md)");
  } else if (handledBlockRealPaths.has(normalizeForCompare(claudeTarget.realPath))) {
    summary.push("CLAUDE.md: unchanged (shared with AGENTS.md)");
  } else {
    let raw;
    try {
      raw = fs.readFileSync(claudeTarget.writePath, "utf8");
    } catch (err) {
      errors.push(`Cannot read CLAUDE.md: ${err.message}`);
    }
    if (raw !== undefined) {
      const plan = planManagedMarkdownUpdate(raw, "CLAUDE.md", { allowAgentsImportSkip: true });
      if (!plan.ok) {
        errors.push(plan.error);
      } else {
        if (plan.hasBlock) {
          handledBlockRealPaths.add(normalizeForCompare(claudeTarget.realPath));
        }
        if (plan.changed) {
          writes.push({ writePath: claudeTarget.writePath, content: plan.content });
        }
        summary.push(`CLAUDE.md: ${plan.action}`);
      }
    }
  }

  // 4. GEMINI.md (insert if exists without @AGENTS.md; otherwise create containing @./AGENTS.md)
  const geminiTarget = resolveInitTargetFile("GEMINI.md");
  if (!geminiTarget.ok) {
    errors.push(geminiTarget.error);
  } else if (!geminiTarget.exists) {
    writes.push({
      writePath: geminiTarget.writePath,
      content: "@./AGENTS.md\n",
    });
    summary.push("GEMINI.md: created (@./AGENTS.md)");
  } else if (handledBlockRealPaths.has(normalizeForCompare(geminiTarget.realPath))) {
    summary.push("GEMINI.md: unchanged (shared target)");
  } else {
    let raw;
    try {
      raw = fs.readFileSync(geminiTarget.writePath, "utf8");
    } catch (err) {
      errors.push(`Cannot read GEMINI.md: ${err.message}`);
    }
    if (raw !== undefined) {
      const plan = planManagedMarkdownUpdate(raw, "GEMINI.md", { allowAgentsImportSkip: true });
      if (!plan.ok) {
        errors.push(plan.error);
      } else {
        if (plan.changed) {
          writes.push({ writePath: geminiTarget.writePath, content: plan.content });
        }
        summary.push(`GEMINI.md: ${plan.action}`);
      }
    }
  }

  // 5. .git/info/exclude (only if .git/ directory exists)
  const dotGitPath = path.join(PROJECT_ROOT, ".git");
  let needGitInfoDir = false;
  let gitLstat = null;
  try {
    gitLstat = fs.lstatSync(dotGitPath);
  } catch (err) {
    if (err.code !== "ENOENT") {
      errors.push(`Cannot access .git: ${err.message}`);
    }
  }

  if (!gitLstat) {
    summary.push(".git/info/exclude: skipped (no .git/)");
  } else if (gitLstat.isSymbolicLink()) {
    errors.push(".git is a symlink; refusing to modify .git/info/exclude through a symlink");
  } else if (!gitLstat.isDirectory()) {
    summary.push(".git/info/exclude: skipped (.git is not a directory)");
  } else {
    const gitInfoPath = path.join(dotGitPath, "info");
    let gitInfoOk = true;
    try {
      const infoLstat = fs.lstatSync(gitInfoPath);
      if (infoLstat.isSymbolicLink()) {
        errors.push(".git/info is a symlink; refusing to modify .git/info/exclude through a symlink");
        gitInfoOk = false;
      } else if (!infoLstat.isDirectory()) {
        errors.push(".git/info exists and is not a directory");
        gitInfoOk = false;
      }
    } catch (err) {
      if (err.code === "ENOENT") {
        needGitInfoDir = true;
      } else {
        errors.push(`Cannot access .git/info: ${err.message}`);
        gitInfoOk = false;
      }
    }

    if (gitInfoOk) {
      if (needGitInfoDir) {
        const excludePath = path.join(gitInfoPath, "exclude");
        const content = `${[GIT_EXCLUDE_COMMENT, GIT_EXCLUDE_IGNORE, GIT_EXCLUDE_UNIGNORE].join("\n")}\n`;
        writes.push({ writePath: excludePath, content });
        summary.push(".git/info/exclude: created");
      } else {
        const excludeTarget = resolveInitTargetFile(".git/info/exclude");
        if (!excludeTarget.ok) {
          errors.push(excludeTarget.error);
        } else if (!excludeTarget.exists) {
          const content = `${[GIT_EXCLUDE_COMMENT, GIT_EXCLUDE_IGNORE, GIT_EXCLUDE_UNIGNORE].join("\n")}\n`;
          writes.push({ writePath: excludeTarget.writePath, content });
          summary.push(".git/info/exclude: created");
        } else {
          let raw;
          try {
            raw = fs.readFileSync(excludeTarget.writePath, "utf8");
          } catch (err) {
            errors.push(`Cannot read .git/info/exclude: ${err.message}`);
          }
          if (raw !== undefined) {
            const plan = planGitExcludeUpdate(raw);
            if (plan.changed) {
              writes.push({ writePath: excludeTarget.writePath, content: plan.content });
            }
            summary.push(`.git/info/exclude: ${plan.action}`);
          }
        }
      }
    }
  }

  if (errors.length > 0) {
    fail(1, ["init failed:", ...errors]);
  }

  if (needSecurityDir) {
    try {
      fs.mkdirSync(SECURITY_DIR, { recursive: true });
    } catch (err) {
      fail(1, [`Cannot create .security/: ${err.message}`]);
    }
  }
  if (needGitInfoDir) {
    try {
      fs.mkdirSync(path.join(dotGitPath, "info"), { recursive: true });
    } catch (err) {
      fail(1, [`Cannot create .git/info/: ${err.message}`]);
    }
  }

  for (const w of writes) {
    writeAtomic(w.writePath, w.content);
  }

  process.stdout.write(`security-skill ${ENGINE_VERSION} · init complete\n`);
  for (const line of summary) {
    process.stdout.write(`  ${line}\n`);
  }
}

function cmdRun(args, ctx) {
  let discard = false;
  let append = false;

  for (const arg of args) {
    if (arg === "--discard") {
      discard = true;
    } else if (arg === "--append") {
      append = true;
    } else {
      fail(1, [`Unknown flag for run: ${arg}`, ...USAGE_LINES]);
    }
  }

  if (discard && append) {
    fail(1, ["Cannot combine --discard and --append", ...USAGE_LINES]);
  }

  const manifestPath = path.join(SECURITY_DIR, "manifest.json");
  const manifestExists = fs.existsSync(manifestPath);

  if (manifestExists && !discard && !append) {
    const loaded = loadExistingManifest(manifestPath, ctx.maps);
    if (loaded.ok) {
      const m = loaded.manifest;
      const recordedCount = m.batches.filter((b) => b.recorded).length;
      fail(1, [
        `A previous run exists (${collapseNewlines(m.task)}, ${recordedCount}/${m.batches.length} recorded). Ask the user: resume, or discard (run --discard).`,
      ]);
    }
    fail(1, [
      `A previous run exists (.security/manifest.json is unreadable: ${loaded.error}). Ask the user: discard (run --discard).`,
    ]);
  }

  if (append && !manifestExists) {
    fail(1, [
      "Cannot use --append: no previous run exists (.security/manifest.json missing). Run without --append to start a new run.",
    ]);
  }

  const companions = loadAndVerifyCompanions(ctx);
  const profile = loadAndValidateProfile();
  const { sel, selectionSha256, selectedIds } = loadAndValidateSelection({ ...ctx, companions });

  const hasCI = sel.ci.repoHas || sel.ci.taskTouches;
  const hasIaC = sel.iac.repoHas || sel.iac.taskTouches;

  const { auto, manual, skipped, viaRef } = computeRuleSet(
    { selectedIds, tier: profile.tier, hasCI, hasIaC },
    ctx
  );

  if (append) {
    const loaded = loadExistingManifest(manifestPath, ctx.maps);
    if (!loaded.ok) {
      fail(1, [
        `Cannot append to corrupted .security/manifest.json (${loaded.error}); use --discard (user approval required)`,
      ]);
    }
    const existing = loaded.manifest;
    const appendErrors = [];

    if (existing.tier !== profile.tier) {
      appendErrors.push(`tier changed (${existing.tier} -> ${profile.tier})`);
    }
    const newSelectedSet = new Set(selectedIds);
    const removedSubs = existing.selected.filter((id) => !newSelectedSet.has(id));
    if (removedSubs.length > 0) {
      appendErrors.push(`previously selected subcategories were removed: ${removedSubs.join(", ")}`);
    }
    if (existing.hasCI && !hasCI) {
      appendErrors.push("CI rules cannot change from ON to OFF on --append");
    }
    if (existing.hasIaC && !hasIaC) {
      appendErrors.push("IaC rules cannot change from ON to OFF on --append");
    }

    if (appendErrors.length > 0) {
      fail(1, [...appendErrors, "use --discard (user approval required)"]);
    }

    const existingAutoSet = new Set();
    for (const b of existing.batches) {
      for (const rId of b.rules) existingAutoSet.add(rId);
    }

    const mergedViaRefEntries = [];
    for (const [rId, fromId] of Object.entries(viaRef)) {
      const keptFrom = Object.hasOwn(existing.viaRef, rId) ? existing.viaRef[rId] : fromId;
      mergedViaRefEntries.push([rId, keptFrom]);
    }
    mergedViaRefEntries.sort((a, b) => cmpAsc(a[0], b[0]));
    const mergedViaRef = Object.fromEntries(mergedViaRefEntries);

    const addedAuto = auto.filter((id) => !existingAutoSet.has(id));
    const hasNoNewRules =
      addedAuto.length === 0 &&
      arraysEqual(manual, existing.manual) &&
      skippedEqual(skipped, existing.skipped);

    const metadataChanged =
      !arraysEqual(selectedIds, existing.selected) ||
      existing.hasCI !== hasCI ||
      existing.hasIaC !== hasIaC ||
      existing.task !== sel.task ||
      existing.selectionSha256 !== selectionSha256 ||
      existing.categoriesSha256 !== companions.categoriesSha256;

    if (hasNoNewRules && !metadataChanged) {
      process.stdout.write("No new rules\n");
      return;
    }

    const newChunks = chunkArray(addedAuto, BATCH_SIZE);
    const oldBatchCount = existing.batches.length;
    const appendedBatches = newChunks.map((rules, idx) => ({
      n: oldBatchCount + idx + 1,
      rules,
      recorded: false,
    }));

    const manifest = {
      schemaVersion: 1,
      engineVersion: ENGINE_VERSION,
      rulesSha256: ctx.rulesSha256,
      selectionSha256,
      categoriesSha256: companions.categoriesSha256,
      skillDir: SKILL_REL,
      task: sel.task,
      tier: profile.tier,
      hasCI,
      hasIaC,
      selected: selectedIds,
      batches: [...existing.batches, ...appendedBatches],
      manual,
      skipped,
      viaRef: mergedViaRef,
      outcomes: existing.outcomes,
    };

    const outputNames = [
      ...appendedBatches.map((b) => `BATCH_${b.n}.md`),
      "MANUAL_RULES.md",
      "BATCH_STATUS.md",
      "manifest.json",
    ];
    assertWritableRunOutputs(outputNames);

    const totalBatches = manifest.batches.length;
    for (let idx = oldBatchCount; idx < totalBatches; idx += 1) {
      const batch = manifest.batches[idx];
      let prevBatchLastSub = null;
      if (idx > 0) {
        const prevRules = manifest.batches[idx - 1].rules;
        if (prevRules.length > 0) {
          prevBatchLastSub = getRuleSubId(ctx.maps.ruleById.get(prevRules[prevRules.length - 1]));
        }
      }
      const batchMd = renderBatchMd(
        {
          batchNumber: batch.n,
          totalBatches,
          ruleIds: batch.rules,
          prevBatchLastSub,
          manifest,
        },
        ctx
      );
      writeAtomic(path.join(SECURITY_DIR, `BATCH_${batch.n}.md`), batchMd);
    }

    if (!hasNoNewRules) {
      writeAtomic(path.join(SECURITY_DIR, "MANUAL_RULES.md"), renderManualRulesMd(manifest, ctx));
    }
    writeAtomic(
      path.join(SECURITY_DIR, "BATCH_STATUS.md"),
      renderBatchStatusMd(manifest, sel, ctx)
    );
    writeAtomic(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

    if (hasNoNewRules) {
      process.stdout.write("No new rules\n");
      return;
    }
    printRunSummary(manifest);
    return;
  }

  // Fresh run (or --discard)
  const chunks = chunkArray(auto, BATCH_SIZE);
  const batches = chunks.map((rules, idx) => ({
    n: idx + 1,
    rules,
    recorded: false,
  }));

  const manifest = {
    schemaVersion: 1,
    engineVersion: ENGINE_VERSION,
    rulesSha256: ctx.rulesSha256,
    selectionSha256,
    categoriesSha256: companions.categoriesSha256,
    skillDir: SKILL_REL,
    task: sel.task,
    tier: profile.tier,
    hasCI,
    hasIaC,
    selected: selectedIds,
    batches,
    manual,
    skipped,
    viaRef,
    outcomes: {},
  };

  fs.mkdirSync(SECURITY_DIR, { recursive: true });
  assertWritableRunOutputs([
    ...batches.map((b) => `BATCH_${b.n}.md`),
    "MANUAL_RULES.md",
    "BATCH_STATUS.md",
    "manifest.json",
  ]);
  deleteRunOutputFiles();

  const totalBatches = batches.length;
  for (let idx = 0; idx < totalBatches; idx += 1) {
    const batch = batches[idx];
    let prevBatchLastSub = null;
    if (idx > 0) {
      const prevRules = batches[idx - 1].rules;
      if (prevRules.length > 0) {
        prevBatchLastSub = getRuleSubId(ctx.maps.ruleById.get(prevRules[prevRules.length - 1]));
      }
    }
    const batchMd = renderBatchMd(
      {
        batchNumber: batch.n,
        totalBatches,
        ruleIds: batch.rules,
        prevBatchLastSub,
        manifest,
      },
      ctx
    );
    writeAtomic(path.join(SECURITY_DIR, `BATCH_${batch.n}.md`), batchMd);
  }

  writeAtomic(path.join(SECURITY_DIR, "MANUAL_RULES.md"), renderManualRulesMd(manifest, ctx));
  writeAtomic(
    path.join(SECURITY_DIR, "BATCH_STATUS.md"),
    renderBatchStatusMd(manifest, sel, ctx)
  );
  writeAtomic(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  printRunSummary(manifest);
}

// ============================================================================
// Record Helpers (§6.7, §6.9)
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

function parseBatchMarkdown(text) {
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
        rule: undefined,
        test: undefined,
        status: undefined,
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

    if (line.startsWith("**Rule:**")) {
      if (currentBlock.rule !== undefined) {
        currentBlock.duplicateFields.push("**Rule:**");
      } else {
        currentBlock.rule = line.slice("**Rule:**".length).trim();
      }
    } else if (line.startsWith("**Test:**")) {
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

  if ((status === "DONE" || status === "ALREADY_MET") && fileRefCount === 0) {
    errors.push(`${ruleId}: ${status} requires at least 1 file:line reference in Evidence`);
  }
}

function cmdRecord(args, ctx) {
  if (args.length !== 1 || !/^[1-9]\d*$/.test(args[0])) {
    fail(1, ["Usage: record <k> (k must be a positive integer batch number)", ...USAGE_LINES]);
  }

  const k = Number(args[0]);
  if (!Number.isSafeInteger(k)) {
    fail(1, [`Invalid batch number: ${args[0]}`]);
  }

  const manifestPath = path.join(SECURITY_DIR, "manifest.json");
  if (!fs.existsSync(manifestPath)) {
    fail(1, ["Missing .security/manifest.json — run `run` first."]);
  }

  const loaded = loadExistingManifest(manifestPath, ctx.maps);
  if (!loaded.ok) {
    fail(1, [
      `Cannot record into corrupted .security/manifest.json (${loaded.error}). Ask the user to discard (run --discard).`,
    ]);
  }

  const manifest = loaded.manifest;
  const totalBatches = manifest.batches.length;
  if (totalBatches === 0) {
    fail(1, [`No batches to record — ${STATUS_NO_BATCHES}.`]);
  }
  if (k < 1 || k > totalBatches) {
    fail(1, [`Invalid batch number ${k}: must be between 1 and ${totalBatches}`]);
  }

  const missingEarlier = [];
  for (let i = 0; i < k - 1; i += 1) {
    if (!manifest.batches[i].recorded) {
      missingEarlier.push(manifest.batches[i].n);
    }
  }
  if (missingEarlier.length > 0) {
    fail(1, [
      `Cannot record BATCH_${k}: earlier batch(es) not yet recorded (${missingEarlier.map((n) => `BATCH_${n}`).join(", ")}). Record BATCH_${missingEarlier[0]} first.`,
    ]);
  }

  const batch = manifest.batches[k - 1];
  const batchPath = path.join(SECURITY_DIR, `BATCH_${k}.md`);
  if (!fs.existsSync(batchPath)) {
    fail(1, [`Missing .security/BATCH_${k}.md`]);
  }

  let batchText;
  try {
    const stat = fs.statSync(batchPath);
    if (!stat.isFile()) {
      fail(1, [`.security/BATCH_${k}.md is not a regular file`]);
    }
    batchText = fs.readFileSync(batchPath, "utf8");
  } catch (err) {
    fail(1, [`Cannot read .security/BATCH_${k}.md: ${err.message}`]);
  }

  const { parsed, duplicateIds } = parseBatchMarkdown(batchText);
  const errors = [];
  const expectedSet = new Set(batch.rules);

  for (const dupId of duplicateIds) {
    errors.push(`${dupId}: duplicate heading in BATCH_${k}.md`);
  }
  for (const foundId of parsed.keys()) {
    if (!expectedSet.has(foundId)) {
      errors.push(`${foundId}: unexpected rule heading in BATCH_${k}.md (not in batch ${k})`);
    }
  }

  const lineCountCache = new Map();
  const batchOutcomes = new Map();

  for (const ruleId of batch.rules) {
    const block = parsed.get(ruleId);
    if (!block) {
      errors.push(`${ruleId}: missing heading in BATCH_${k}.md`);
      continue;
    }

    for (const dupField of block.duplicateFields) {
      errors.push(`${ruleId}: duplicate ${dupField} line`);
    }

    const canonicalRule = ctx.maps.ruleById.get(ruleId);
    const expectedRule = collapseNewlines(canonicalRule.rule);
    const expectedTest = collapseNewlines(canonicalRule.test);
    const rulesChangedHint =
      typeof manifest.rulesSha256 === "string" && manifest.rulesSha256 !== ctx.rulesSha256
        ? " (SECURITY_RULES_JSON.json changed since run started; use `run --discard` if rules were intentionally upgraded)"
        : "";

    if (block.rule === undefined) {
      errors.push(`${ruleId}: missing **Rule:** line`);
    } else if (block.rule !== expectedRule) {
      errors.push(
        `${ruleId}: **Rule:** line does not match SECURITY_RULES_JSON.json (do not edit Rule text)${rulesChangedHint}`
      );
    }
    if (block.test === undefined) {
      errors.push(`${ruleId}: missing **Test:** line`);
    } else if (block.test !== expectedTest) {
      errors.push(
        `${ruleId}: **Test:** line does not match SECURITY_RULES_JSON.json (do not edit Test text)${rulesChangedHint}`
      );
    }

    let missingField = false;
    if (block.status === undefined) {
      errors.push(`${ruleId}: missing **Status:** line`);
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

    const { status, evidence, note } = block;

    if (status === "PENDING") {
      errors.push(`${ruleId}: Status is PENDING (replace with DONE, ALREADY_MET, or NOT_APPLICABLE)`);
      continue;
    }

    const statusValid = VALID_OUTCOME_STATUSES.has(status);
    if (!statusValid) {
      if (status.length === 0) {
        errors.push(`${ruleId}: Status is empty (must be DONE, ALREADY_MET, or NOT_APPLICABLE)`);
      } else {
        errors.push(
          `${ruleId}: invalid Status "${status}" (must be DONE, ALREADY_MET, or NOT_APPLICABLE)`
        );
      }
    }

    if (status === "NOT_APPLICABLE") {
      if (note.length < 40) {
        errors.push(
          `${ruleId}: NOT_APPLICABLE Note must be at least 40 characters (got ${note.length})`
        );
      }
      if (!APPLIES_IF_RE.test(note.replace(/[`*_]/g, ""))) {
        errors.push(`${ruleId}: NOT_APPLICABLE Note must contain "Applies if <condition>"`);
      }
    } else if (note.length < 20) {
      errors.push(`${ruleId}: Note must be at least 20 characters (got ${note.length})`);
    }

    validateEvidenceField(ruleId, status, evidence, lineCountCache, errors);

    batchOutcomes.set(ruleId, {
      status,
      evidence,
      note,
      batch: k,
    });
  }

  if (errors.length > 0) {
    fail(1, errors);
  }

  const mergedOutcomes = new Map(Object.entries(manifest.outcomes));
  for (const [ruleId, outcome] of batchOutcomes.entries()) {
    mergedOutcomes.set(ruleId, outcome);
  }
  manifest.outcomes = Object.fromEntries(
    [...mergedOutcomes.entries()].sort((a, b) => cmpAsc(a[0], b[0]))
  );
  batch.recorded = true;

  let sel = null;
  const selPath = path.join(SECURITY_DIR, "selection.json");
  if (fs.existsSync(selPath)) {
    try {
      const parsedSel = JSON.parse(stripBom(fs.readFileSync(selPath, "utf8")));
      if (isPlainObject(parsedSel)) sel = parsedSel;
    } catch {
      sel = null;
    }
  }

  assertWritableRunOutputs(["BATCH_STATUS.md", "manifest.json"]);
  writeAtomic(
    path.join(SECURITY_DIR, "BATCH_STATUS.md"),
    renderBatchStatusMd(manifest, sel, ctx)
  );
  writeAtomic(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  let doneCount = 0;
  let alreadyMetCount = 0;
  let notApplicableCount = 0;
  for (const outcome of batchOutcomes.values()) {
    if (outcome.status === "DONE") doneCount += 1;
    else if (outcome.status === "ALREADY_MET") alreadyMetCount += 1;
    else if (outcome.status === "NOT_APPLICABLE") notApplicableCount += 1;
  }

  const nextBatch = manifest.batches.find((b) => !b.recorded);
  const nextStep = nextBatch
    ? `read .security/BATCH_STATUS.md, then .security/BATCH_${nextBatch.n}.md`
    : STATUS_ALL_RECORDED;

  process.stdout.write(
    `Recorded BATCH_${k} (DONE ${doneCount} · ALREADY_MET ${alreadyMetCount} · NOT_APPLICABLE ${notApplicableCount}). NEXT: ${nextStep}\n`
  );
}

function cmdClean(args, _ctx) {
  let keepManual = false;
  for (const arg of args) {
    if (arg === "--keep-manual") {
      keepManual = true;
    } else {
      fail(1, [`Unknown flag for clean: ${arg}`, ...USAGE_LINES]);
    }
  }

  let secLstat;
  try {
    secLstat = fs.lstatSync(SECURITY_DIR);
  } catch (err) {
    if (err.code === "ENOENT") {
      process.stdout.write(
        `security-skill ${ENGINE_VERSION} · clean complete (0 files removed; .security/ does not exist)\n`
      );
      return;
    }
    fail(1, [`Cannot access .security/: ${err.message}`]);
  }

  if (secLstat.isSymbolicLink()) {
    fail(1, [".security is a symlink; refusing to clean through a symlink"]);
  }
  if (!secLstat.isDirectory()) {
    fail(1, [".security exists and is not a directory"]);
  }

  let entries;
  try {
    entries = fs.readdirSync(SECURITY_DIR, { withFileTypes: true });
  } catch (err) {
    fail(1, [`Cannot read .security/: ${err.message}`]);
  }
  entries.sort((a, b) => cmpAsc(a.name, b.name));

  const toDelete = [];
  const errors = [];
  let profileKept = false;
  let manualKept = false;

  for (const entry of entries) {
    const name = entry.name;
    const normName = normalizeForCompare(name);

    if (normName === "profile.json") {
      profileKept = true;
      continue;
    }
    if (keepManual && normName === normalizeForCompare("MANUAL_RULES.md")) {
      manualKept = true;
      continue;
    }
    if (!isCleanableRunFileName(name, { keepManual })) {
      continue;
    }

    const fullPath = path.join(SECURITY_DIR, name);
    if (entry.isDirectory()) {
      errors.push(`.security/${name} is a directory; remove it manually before running clean`);
      continue;
    }
    if (entry.isSymbolicLink()) {
      try {
        if (fs.statSync(fullPath).isDirectory()) {
          errors.push(
            `.security/${name} is a directory symlink; remove it manually before running clean`
          );
          continue;
        }
      } catch {
        // Broken symlink can be safely unlinked
      }
    }

    toDelete.push({ name, fullPath });
  }

  if (errors.length > 0) {
    fail(1, ["clean failed:", ...errors]);
  }

  const removed = [];
  for (const item of toDelete) {
    try {
      fs.unlinkSync(item.fullPath);
      removed.push(item.name);
    } catch (err) {
      fail(1, [`Cannot remove .security/${item.name}: ${err.message}`]);
    }
  }

  const kept = [];
  if (profileKept) kept.push("profile.json");
  if (manualKept) kept.push("MANUAL_RULES.md");

  const removedDesc =
    removed.length > 0
      ? `removed ${removed.length} file${removed.length === 1 ? "" : "s"}: ${removed.join(", ")}`
      : "0 files removed";
  const keptDesc = kept.length > 0 ? `; kept: ${kept.join(", ")}` : "";
  process.stdout.write(`security-skill ${ENGINE_VERSION} · clean complete (${removedDesc}${keptDesc})\n`);
}

function extractCompanionsBlock(normalizedText) {
  const beginPositions = [];
  const endPositions = [];
  let pos = 0;
  while ((pos = normalizedText.indexOf(COMPANIONS_BEGIN, pos)) !== -1) {
    beginPositions.push(pos);
    pos += COMPANIONS_BEGIN.length;
  }
  pos = 0;
  while ((pos = normalizedText.indexOf(COMPANIONS_END, pos)) !== -1) {
    endPositions.push(pos);
    pos += COMPANIONS_END.length;
  }

  if (beginPositions.length === 0 && endPositions.length === 0) {
    return {
      ok: false,
      hasMarkers: false,
      companionsBlock: "",
      error: `missing ${COMPANIONS_BEGIN} / ${COMPANIONS_END} markers`,
    };
  }
  if (beginPositions.length !== 1 || endPositions.length !== 1) {
    return {
      ok: false,
      hasMarkers: true,
      companionsBlock: "",
      error: `expected 1 ${COMPANIONS_BEGIN} and 1 ${COMPANIONS_END} marker (found ${beginPositions.length} begin, ${endPositions.length} end)`,
    };
  }
  const afterBegin = beginPositions[0] + COMPANIONS_BEGIN.length;
  const eIdx = endPositions[0];
  if (eIdx < afterBegin) {
    return {
      ok: false,
      hasMarkers: true,
      companionsBlock: "",
      error: `${COMPANIONS_END} appears before ${COMPANIONS_BEGIN}`,
    };
  }

  let inner = normalizedText.slice(afterBegin, eIdx);
  if (inner.startsWith("\n")) inner = inner.slice(1);
  const companionsBlock = inner.trim().length > 0 ? (inner.endsWith("\n") ? inner : `${inner}\n`) : "";
  return { ok: true, hasMarkers: true, companionsBlock, error: null };
}

function expandCompanionIds(sideText, lineNum, sideLabel, maps, errors) {
  const out = [];
  const seen = new Set();
  const re = /\bC(\d{2,})(?:\s*[-–—]\s*C(\d{2,}))?\b/g;
  for (const m of sideText.matchAll(re)) {
    const startNum = Number(m[1]);
    const endNum = m[2] !== undefined ? Number(m[2]) : startNum;
    if (endNum < startNum) {
      errors.push(`Companions line ${lineNum} (${sideLabel}): inverted range "${m[0]}"`);
      continue;
    }
    for (let n = startNum; n <= endNum; n += 1) {
      const shortId = `C${String(n).padStart(m[1].length, "0")}`;
      const cat = maps.categoryByShortId.get(shortId);
      if (!cat) {
        errors.push(`Companions line ${lineNum} (${sideLabel}): unknown category ID "${shortId}"`);
        continue;
      }
      if (!seen.has(cat.fullId)) {
        seen.add(cat.fullId);
        out.push(cat.fullId);
      }
    }
  }
  return out;
}

function parseCompanionsBlock(companionsBlock, maps) {
  const errors = [];
  const companionsByTrigger = new Map();

  if (typeof companionsBlock !== "string" || companionsBlock.trim() === "") {
    return { ok: false, errors: ["Companions block is empty"], companionsByTrigger };
  }

  let bulletCount = 0;
  const lines = companionsBlock.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i].trim();
    if (!rawLine.startsWith("- ")) continue;
    bulletCount += 1;
    const lineNum = i + 1;

    const parts = rawLine.slice(2).split(/→|->/);
    if (parts.length !== 2) {
      errors.push(`Companions line ${lineNum}: expected one "→" separator: ${rawLine}`);
      continue;
    }

    const leftIds = expandCompanionIds(parts[0], lineNum, "left", maps, errors);
    const rightIds = expandCompanionIds(parts[1], lineNum, "right", maps, errors);
    if (rightIds.length === 0) {
      errors.push(`Companions line ${lineNum}: right side has no valid category IDs: ${rawLine}`);
      continue;
    }

    for (const triggerFullId of leftIds) {
      if (!companionsByTrigger.has(triggerFullId)) {
        companionsByTrigger.set(triggerFullId, new Set());
      }
      const set = companionsByTrigger.get(triggerFullId);
      for (const compFullId of rightIds) {
        set.add(compFullId);
      }
    }
  }

  if (bulletCount === 0) {
    errors.push("Companions block contains no bullet rules");
  }

  return { ok: errors.length === 0, errors, companionsByTrigger };
}

function loadAndVerifyCompanions({ maps }) {
  const catPath = path.join(SKILL_DIR, CATEGORIES_FILE);
  let rawBuf;
  try {
    rawBuf = fs.readFileSync(catPath);
  } catch (err) {
    fail(2, [`Integrity error: cannot read ${CATEGORIES_FILE}: ${err.message}`]);
  }

  const categoriesSha256 = sha256(rawBuf);
  const normalized = stripBom(rawBuf.toString("utf8")).replace(/\r\n/g, "\n");
  const extracted = extractCompanionsBlock(normalized);
  if (!extracted.ok) {
    fail(2, [`Integrity check failed for ${CATEGORIES_FILE}:`, extracted.error]);
  }

  const parsed = parseCompanionsBlock(extracted.companionsBlock, maps);
  if (!parsed.ok) {
    fail(2, [`Integrity check failed for ${CATEGORIES_FILE} Companions:`, ...parsed.errors]);
  }

  return { companionsByTrigger: parsed.companionsByTrigger, categoriesSha256 };
}

function parseExistingCategoriesMd(text) {
  const normalized = stripBom(text).replace(/\r\n/g, "\n");
  const hints = new Map();

  for (const line of normalized.split("\n")) {
    const m = /^- `([^`]+)` (.*)$/.exec(line);
    if (!m) continue;
    const id = m[1];
    const rest = m[2];
    const sepIdx = rest.lastIndexOf(SELECT_WHEN_SEP);
    if (sepIdx !== -1) {
      hints.set(id, rest.slice(sepIdx + SELECT_WHEN_SEP.length));
    }
  }

  const extracted = extractCompanionsBlock(normalized);
  return {
    hints,
    companionsBlock: extracted.ok ? extracted.companionsBlock : "",
    companionsMarkerError: extracted.ok ? null : extracted.error,
    companionsHasCorruptMarkers: !extracted.ok && extracted.hasMarkers,
  };
}

function cmdIndex(args, { data, maps }) {
  let strict = false;
  for (const arg of args) {
    if (arg === "--strict") {
      strict = true;
    } else {
      fail(1, [`Unknown flag for index: ${arg}`, ...USAGE_LINES]);
    }
  }

  const catPath = path.join(SKILL_DIR, CATEGORIES_FILE);
  let existingHints = new Map();
  let companionsBlock = "";
  let companionsMarkerError = null;

  if (fs.existsSync(catPath)) {
    const parsed = parseExistingCategoriesMd(fs.readFileSync(catPath, "utf8"));
    if (parsed.companionsHasCorruptMarkers) {
      fail(1, [
        `Refusing to overwrite ${CATEGORIES_FILE}: ${parsed.companionsMarkerError} (fix markers first to avoid losing the Companions block)`,
      ]);
    }
    existingHints = parsed.hints;
    companionsBlock = parsed.companionsBlock;
    companionsMarkerError = parsed.companionsMarkerError;

    for (const oldId of existingHints.keys()) {
      if (!maps.subById.has(oldId)) {
        process.stderr.write(`Warning: unknown subcategory ID ${oldId} dropped\n`);
      }
    }
  }

  const lines = [
    '<!-- GENERATED by scripts/engine.mjs index — edit only "Select when" text and the Companions block -->',
    "# Security Categories Index",
    "Walk top to bottom as described in SKILL.md Phase 3. Select SUBCATEGORIES by full ID (e.g. `B-P05-C46-S01`).",
    "Parent IDs (`P05`) and category IDs (`B-P05-C46`) are used only in `rejected`.",
  ];

  const badHints = [];

  for (const parent of data.hierarchy.parents) {
    const pillar = maps.pillarById.get(parent.pillar);
    lines.push("");
    lines.push(`## ${parent.id} · ${parent.name} — Pillar ${parent.pillar} · ${pillar.name}`);

    for (const cat of maps.parentToCategories.get(parent.id)) {
      lines.push(`### ${cat.fullId} · ${cat.name}`);
      for (const sub of maps.categoryToSubs.get(cat.fullId)) {
        const hint = existingHints.has(sub.fullId) ? existingHints.get(sub.fullId) : "TODO";
        if (hint === "TODO" || hint.trim() === "") {
          badHints.push(sub.fullId);
        }
        lines.push(`- \`${sub.fullId}\` ${sub.name} — Select when: ${hint}`);
      }
    }
  }

  lines.push("");
  lines.push("## Companions");
  lines.push(COMPANIONS_BEGIN);
  let output = `${lines.join("\n")}\n`;
  if (companionsBlock.length > 0) {
    output += companionsBlock;
  }
  output += `${COMPANIONS_END}\n`;

  writeAtomic(catPath, output);

  if (strict) {
    const strictErrors = [];
    for (const id of badHints) {
      strictErrors.push(`${id}: hint is TODO or empty`);
    }
    if (companionsMarkerError) {
      strictErrors.push(`Companions markers error: ${companionsMarkerError}`);
    } else {
      const parsedCompanions = parseCompanionsBlock(companionsBlock, maps);
      if (!parsedCompanions.ok) {
        strictErrors.push(...parsedCompanions.errors);
      }
    }
    const txtPath = path.join(SKILL_DIR, RULES_TXT_FILE);
    if (fs.existsSync(txtPath)) {
      const txtSha = sha256(fs.readFileSync(txtPath));
      if (txtSha !== data.sourceSha256) {
        strictErrors.push(
          `Stale ${RULES_FILE}: ${RULES_TXT_FILE} SHA-256 (${txtSha}) !== sourceSha256 (${data.sourceSha256})`
        );
      }
    }
    if (strictErrors.length > 0) {
      fail(1, strictErrors);
    }
  }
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
    case "init":
      cmdInit(rest, ctx);
      break;
    case "run":
      cmdRun(rest, ctx);
      break;
    case "record":
      cmdRecord(rest, ctx);
      break;
    case "clean":
      cmdClean(rest, ctx);
      break;
    case "index":
      cmdIndex(rest, ctx);
      break;
    default:
      fail(1, USAGE_LINES);
  }
}

main();
