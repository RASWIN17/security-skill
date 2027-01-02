import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import process from "node:process";

const SKILL_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const RULES_TXT_FILE = "SECURITY_RULES.txt";
const RULES_JSON_FILE = "SECURITY_RULES_JSON.json";

const TIER_ORDER = ["L1_MVP", "L2_PRODUCTION_SAAS", "L3_ENTERPRISE_REGULATED"];
const VALID_TIERS = new Set(TIER_ORDER);

const RE_SEP = /^[=#-]{10,}$/;
const RE_TIER_HEADER = /^(L1_MVP|L2_PRODUCTION_SAAS|L3_ENTERPRISE_REGULATED) \((\d+) RULES?\)$/;
const RE_TIER_ID_LINE = /^[A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2}(?:,\s*[A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2})*,?$/;
const RE_PILLAR = /^([A-E])\. (.+?) \((\d+) RULES?\)$/;
const RE_PARENT = /^Parent (\d+) \[(P\d{2})\] : (.+?) \((\d+) RULES?\)$/;
const RE_CATEGORY = /^CATEGORY (\d+) \[(C\d{2})\]: (.+?) \((\d+) RULES?\)$/;
const RE_SUB = /^\[([A-E]-P\d{2}-C\d{2}-S\d{2})\] : (.+?) \((\d+) Rules?\)$/;
const RE_MIN_TIER = /^\s*MIN_TIER:\s*(L1_MVP|L2_PRODUCTION_SAAS|L3_ENTERPRISE_REGULATED)$/;
const RE_RULE = /^\[([A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2})\] \[(code|ci|infra|human)\] RULE: (.+?)(?: TEST: (.+))?$/;
const RE_REF_GLOBAL = /\[([A-E]-P\d{2}-C\d{2}-S\d{2}-R\d{2})\]/g;

function fail(lines) {
  for (const line of lines) {
    process.stderr.write(`${line}\n`);
  }
  process.exit(1);
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function writeAtomic(filePath, content) {
  const tmpPath = `${filePath}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, "utf8");
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure
    }
    fail([`Failed to write ${path.basename(filePath)}: ${err.message}`]);
  }
}

function parseRulesTxt(rawBuf) {
  const rawText = rawBuf.toString("utf8");
  const sourceSha256 = sha256(rawText.replace(/\r\n/g, "\n"));
  const eol = rawText.includes("\r\n") ? "\r\n" : "\n";
  const body = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  const lines = body.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");

  const errors = [];

  // Top-of-file tier summary blocks (optional validation if present)
  const tierIndexByRule = new Map();
  const tierIndexDeclared = new Map();
  const tierIndexCounts = new Map();
  let activeTierIndex = null;

  // Hierarchy & rules
  const pillars = [];
  const parents = [];
  const categories = [];
  const subcategories = [];
  const rules = [];

  const declaredCounts = {
    pillars: new Map(),
    parents: new Map(),
    categories: new Map(),
    subcategories: new Map(),
  };

  let curPillar = null;
  let curParent = null;
  let curCategory = null;
  let curSub = null;
  let pendingTier = null;
  let pendingTierLine = 0;

  const seenPillars = new Set();
  const seenParents = new Set();
  const seenCategories = new Set();
  const seenSubs = new Set();
  const seenRules = new Set();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const line = lines[i];
    const trimmed = line.trim();

    if (trimmed === "" || RE_SEP.test(trimmed)) {
      continue;
    }

    if (pendingTier !== null && !RE_RULE.test(line)) {
      errors.push(`Line ${pendingTierLine}: MIN_TIER (${pendingTier}) was not followed by a rule line`);
      pendingTier = null;
    }

    let m;

    if ((m = RE_TIER_HEADER.exec(line))) {
      if (curPillar !== null) {
        errors.push(`Line ${lineNum}: unexpected tier summary header inside rule body`);
        continue;
      }
      const tier = m[1];
      const declared = Number(m[2]);
      if (tierIndexDeclared.has(tier)) {
        errors.push(`Line ${lineNum}: duplicate tier summary block for ${tier}`);
      }
      tierIndexDeclared.set(tier, declared);
      tierIndexCounts.set(tier, 0);
      activeTierIndex = tier;
      continue;
    }

    if (activeTierIndex !== null && curPillar === null && RE_TIER_ID_LINE.test(trimmed)) {
      const ids = trimmed
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      for (const id of ids) {
        if (tierIndexByRule.has(id)) {
          errors.push(
            `Line ${lineNum}: rule ${id} listed more than once in tier summary (${tierIndexByRule.get(id)} and ${activeTierIndex})`
          );
        } else {
          tierIndexByRule.set(id, activeTierIndex);
          tierIndexCounts.set(activeTierIndex, tierIndexCounts.get(activeTierIndex) + 1);
        }
      }
      continue;
    }

    if ((m = RE_PILLAR.exec(line))) {
      activeTierIndex = null;
      const [, id, name, countStr] = m;
      if (seenPillars.has(id)) {
        errors.push(`Line ${lineNum}: duplicate pillar ${id}`);
      }
      seenPillars.add(id);
      curPillar = { id, name, ruleCount: 0 };
      curParent = null;
      curCategory = null;
      curSub = null;
      pillars.push(curPillar);
      declaredCounts.pillars.set(id, Number(countStr));
      continue;
    }

    if ((m = RE_PARENT.exec(line))) {
      if (!curPillar) {
        errors.push(`Line ${lineNum}: parent ${m[2]} appears before any pillar`);
        continue;
      }
      const number = Number(m[1]);
      const id = m[2];
      const name = m[3];
      const count = Number(m[4]);
      if (seenParents.has(id)) {
        errors.push(`Line ${lineNum}: duplicate parent ${id}`);
      }
      seenParents.add(id);
      curParent = {
        id,
        number,
        pillar: curPillar.id,
        name,
        ruleCount: 0,
      };
      curCategory = null;
      curSub = null;
      parents.push(curParent);
      declaredCounts.parents.set(id, count);
      continue;
    }

    if ((m = RE_CATEGORY.exec(line))) {
      if (!curParent) {
        errors.push(`Line ${lineNum}: category ${m[2]} appears before any parent`);
        continue;
      }
      const number = Number(m[1]);
      const id = m[2];
      const name = m[3];
      const count = Number(m[4]);
      const catKey = `${curPillar.id}-${curParent.id}-${id}`;
      if (seenCategories.has(catKey)) {
        errors.push(`Line ${lineNum}: duplicate category ${catKey}`);
      }
      seenCategories.add(catKey);
      curCategory = {
        id,
        number,
        pillar: curPillar.id,
        parent: curParent.id,
        name,
        ruleCount: 0,
      };
      curSub = null;
      categories.push(curCategory);
      declaredCounts.categories.set(catKey, count);
      continue;
    }

    if ((m = RE_SUB.exec(line))) {
      if (!curCategory) {
        errors.push(`Line ${lineNum}: subcategory ${m[1]} appears before any category`);
        continue;
      }
      const fullId = m[1];
      const name = m[2];
      const count = Number(m[3]);
      const [pillar, parent, category, subId] = fullId.split("-");
      const expectedPrefix = `${curPillar.id}-${curParent.id}-${curCategory.id}`;
      if (`${pillar}-${parent}-${category}` !== expectedPrefix) {
        errors.push(
          `Line ${lineNum}: subcategory ${fullId} does not match current category ${expectedPrefix}`
        );
      }
      if (seenSubs.has(fullId)) {
        errors.push(`Line ${lineNum}: duplicate subcategory ${fullId}`);
      }
      seenSubs.add(fullId);
      curSub = {
        fullId,
        id: subId,
        pillar,
        parent,
        category,
        name,
        ruleCount: 0,
      };
      subcategories.push(curSub);
      declaredCounts.subcategories.set(fullId, count);
      continue;
    }

    if ((m = RE_MIN_TIER.exec(line))) {
      if (!curSub) {
        errors.push(`Line ${lineNum}: MIN_TIER appears before any subcategory`);
        continue;
      }
      pendingTier = m[1];
      pendingTierLine = lineNum;
      continue;
    }

    if ((m = RE_RULE.exec(line))) {
      if (!curSub) {
        errors.push(`Line ${lineNum}: rule ${m[1]} appears before any subcategory`);
        continue;
      }
      const [, id, tag, ruleText, testText] = m;
      const tier = pendingTier;
      pendingTier = null;

      if (!tier || !VALID_TIERS.has(tier)) {
        errors.push(`Line ${lineNum}: rule ${id} is missing a preceding MIN_TIER line`);
        continue;
      }
      if (seenRules.has(id)) {
        errors.push(`Line ${lineNum}: duplicate rule ID ${id}`);
        continue;
      }
      if (
        /(?:^|\s)TEST:(?:\s|$)/.test(ruleText) ||
        (testText !== undefined && testText.trim().length === 0)
      ) {
        errors.push(`Line ${lineNum}: rule ${id} has an empty or malformed TEST: clause`);
        continue;
      }
      seenRules.add(id);

      const idPrefix = id.slice(0, id.lastIndexOf("-"));
      if (idPrefix !== curSub.fullId) {
        errors.push(`Line ${lineNum}: rule ${id} does not match current subcategory ${curSub.fullId}`);
      }

      const refs = [];
      const seenRefs = new Set();
      for (const match of `${ruleText} ${testText ?? ""}`.matchAll(RE_REF_GLOBAL)) {
        const refId = match[1];
        if (refId !== id && !seenRefs.has(refId)) {
          seenRefs.add(refId);
          refs.push(refId);
        }
      }

      rules.push({
        id,
        pillar: curPillar.id,
        pillarName: curPillar.name,
        parent: curParent.id,
        parentName: curParent.name,
        category: curCategory.id,
        categoryName: curCategory.name,
        sub: curSub.id,
        subName: curSub.name,
        tier,
        tag,
        rule: ruleText,
        ...(testText !== undefined ? { test: testText } : {}),
        refs,
      });

      curPillar.ruleCount += 1;
      curParent.ruleCount += 1;
      curCategory.ruleCount += 1;
      curSub.ruleCount += 1;
      continue;
    }

    errors.push(`Line ${lineNum}: unrecognized syntax: ${line.slice(0, 100)}`);
  }

  if (pendingTier !== null) {
    errors.push(`Line ${pendingTierLine}: trailing MIN_TIER (${pendingTier}) without a rule`);
  }

  // Verify declared counts in headers match parsed counts
  for (const p of pillars) {
    const declared = declaredCounts.pillars.get(p.id);
    if (declared !== p.ruleCount) {
      errors.push(`Pillar ${p.id} (${p.name}): header says ${declared} rules, parsed ${p.ruleCount}`);
    }
  }
  for (const p of parents) {
    const declared = declaredCounts.parents.get(p.id);
    if (declared !== p.ruleCount) {
      errors.push(`Parent ${p.id} (${p.name}): header says ${declared} rules, parsed ${p.ruleCount}`);
    }
  }
  for (const c of categories) {
    const catKey = `${c.pillar}-${c.parent}-${c.id}`;
    const declared = declaredCounts.categories.get(catKey);
    if (declared !== c.ruleCount) {
      errors.push(`Category ${catKey} (${c.name}): header says ${declared} rules, parsed ${c.ruleCount}`);
    }
  }
  for (const s of subcategories) {
    const declared = declaredCounts.subcategories.get(s.fullId);
    if (declared !== s.ruleCount) {
      errors.push(`Subcategory ${s.fullId} (${s.name}): header says ${declared} rules, parsed ${s.ruleCount}`);
    }
  }

  // Verify tier summary blocks (if present) match rule MIN_TIER values
  if (tierIndexDeclared.size > 0) {
    for (const tier of TIER_ORDER) {
      const declared = tierIndexDeclared.get(tier);
      const listed = tierIndexCounts.get(tier) || 0;
      if (declared !== undefined && declared !== listed) {
        errors.push(`Tier summary ${tier}: header says ${declared} rules, listed ${listed}`);
      }
    }
    for (const r of rules) {
      const indexedTier = tierIndexByRule.get(r.id);
      if (indexedTier === undefined) {
        errors.push(`Rule ${r.id} (${r.tier}) is missing from the top tier summary blocks`);
      } else if (indexedTier !== r.tier) {
        errors.push(
          `Rule ${r.id}: MIN_TIER is ${r.tier} but top tier summary lists it under ${indexedTier}`
        );
      }
    }
    for (const [id, tier] of tierIndexByRule.entries()) {
      if (!seenRules.has(id)) {
        errors.push(`Tier summary (${tier}) lists unknown rule ${id} not found in body`);
      }
    }
  }

  // Verify all cross-references resolve to existing rules
  for (const r of rules) {
    for (const refId of r.refs) {
      if (!seenRules.has(refId)) {
        errors.push(`Rule ${r.id}: broken cross-reference [${refId}]`);
      }
    }
  }

  if (rules.length === 0) {
    errors.push(`No rules parsed from ${RULES_TXT_FILE}`);
  }

  if (errors.length > 0) {
    fail([`Failed to build ${RULES_JSON_FILE} from ${RULES_TXT_FILE}:`, ...errors]);
  }

  const tierCounts = Object.fromEntries(TIER_ORDER.map((t) => [t, 0]));
  let rulesWithCrossRefs = 0;
  let totalCrossRefs = 0;

  for (const r of rules) {
    tierCounts[r.tier] += 1;
    if (r.refs.length > 0) {
      rulesWithCrossRefs += 1;
      totalCrossRefs += r.refs.length;
    }
  }

  const data = {
    schemaVersion: 1,
    sourceFile: RULES_TXT_FILE,
    sourceSha256,
    stats: {
      totalRules: rules.length,
      pillars: pillars.length,
      parents: parents.length,
      categories: categories.length,
      subcategories: subcategories.length,
      tiers: tierCounts,
      rulesWithCrossRefs,
      totalCrossRefs,
    },
    hierarchy: {
      pillars,
      parents,
      categories,
      subcategories,
    },
    rules,
  };

  return { data, eol };
}

function main() {
  const args = process.argv.slice(2);
  let checkOnly = false;

  for (const arg of args) {
    if (arg === "--check") {
      checkOnly = true;
    } else {
      fail([
        `Unknown argument: ${arg}`,
        "Usage: node scripts/build-rules.mjs [--check]",
      ]);
    }
  }

  const txtPath = path.join(SKILL_DIR, RULES_TXT_FILE);
  const jsonPath = path.join(SKILL_DIR, RULES_JSON_FILE);

  let rawBuf;
  try {
    rawBuf = fs.readFileSync(txtPath);
  } catch (err) {
    fail([`Cannot read ${RULES_TXT_FILE}: ${err.message}`]);
  }

  const { data, eol } = parseRulesTxt(rawBuf);
  const canonical = `${JSON.stringify(data, null, 4)}\n`;

  if (checkOnly) {
    if (!fs.existsSync(jsonPath)) {
      fail([`${RULES_JSON_FILE} does not exist; run: node scripts/build-rules.mjs`]);
    }
    let existing;
    try {
      existing = fs.readFileSync(jsonPath, "utf8");
    } catch (err) {
      fail([`Cannot read ${RULES_JSON_FILE}: ${err.message}`]);
    }
    if (existing.replace(/\r\n/g, "\n") !== canonical) {
      fail([`${RULES_JSON_FILE} is out of date with ${RULES_TXT_FILE}; run: node scripts/build-rules.mjs`]);
    }
    process.stdout.write(
      `OK: ${RULES_JSON_FILE} is up to date (${data.stats.totalRules} rules, sha256 ${data.sourceSha256.slice(0, 12)})\n`
    );
    return;
  }

  const serialized = eol === "\r\n" ? canonical.replace(/\n/g, "\r\n") : canonical;
  writeAtomic(jsonPath, serialized);
  process.stdout.write(
    `Built ${RULES_JSON_FILE} from ${RULES_TXT_FILE} (${data.stats.totalRules} rules, ${data.stats.pillars} pillars, ${data.stats.parents} parents, ${data.stats.categories} categories, ${data.stats.subcategories} subcategories, ${data.stats.totalCrossRefs} refs, sha256 ${data.sourceSha256.slice(0, 12)})\n`
  );
}

main();
