# License Scope, Attribution, and Legal Notices

This repository uses **split licensing** to separate original software code from security-rule content adapted from open-source standards.

## 1. License Scope

| Files | License | SPDX Identifier |
|---|---|---|
| `scripts/engine.mjs`, `scripts/TestEngine.mjs`, `scripts/build-rules.mjs`, `SKILL.md`, `README.md`, and other original repository tooling/configuration | [MIT License](LICENSE) — Copyright (c) 2026 RASWIN | `MIT` |
| `SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, `categories.md` (security rule dataset and derived category index) | [Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](LICENSE-RULES) ([summary](https://creativecommons.org/licenses/by-sa/4.0/)) | `CC-BY-SA-4.0` |

*License clarification:* Earlier revisions of `README.md` referenced only the root MIT `LICENSE`. This notice clarifies that the MIT license applies exclusively to the original software/tooling, while the adapted rule dataset (`SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`) and its derived index (`categories.md`) are licensed under **CC BY-SA 4.0** (with no additional restrictions or technological measures restricting exercise of the licensed rights).

*Impact on downstream users:* Using this tool to review or harden your own software project does not place your application code under CC BY-SA 4.0. The ShareAlike condition applies only if you redistribute, remix, transform, or build upon the CC BY-SA 4.0 rule files themselves.

---

## 2. Upstream Source Attribution (CC BY-SA 4.0 & CC BY 3.0)

`SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, and `categories.md` are **Adapted Material** based on and substantially modified from the following five OWASP Foundation open-source works:

### 1. OWASP Top 10 for LLM Applications (2026)
- **Author / Copyright Holder:** OWASP GenAI Security Project / OWASP Foundation, Inc. (Copyright © 2025–2026 OWASP Foundation, Inc.)
- **Source:** https://genai.owasp.org/llm-top-10/ (GitHub: https://github.com/GenAI-Security-Project/GenAI-LLM-Top10)
- **License:** Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) — https://creativecommons.org/licenses/by-sa/4.0/

### 2. OWASP Top 10 for Agentic Applications (2026)
- **Author / Copyright Holder:** OWASP GenAI Security Project / OWASP Foundation, Inc. (Copyright © 2025–2026 OWASP Foundation, Inc.)
- **Source:** https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- **License:** Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) — https://creativecommons.org/licenses/by-sa/4.0/

### 3. OWASP Top 10:2025
- **Author / Copyright Holder:** OWASP Top 10 Team / OWASP Foundation, Inc. (© Copyright 2021–2025 - OWASP Top 10 Team)
- **Source:** https://owasp.org/Top10/2025 (GitHub: https://github.com/OWASP/Top10)
- **License:** Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) per the GitHub repository `LICENSE` (https://creativecommons.org/licenses/by-sa/4.0/). The published web edition at `owasp.org/Top10/2025` additionally carries a Creative Commons Attribution 3.0 Unported (CC BY 3.0) notice (https://creativecommons.org/licenses/by/3.0/). Both license notices are retained here; this adaptation is distributed under CC BY-SA 4.0.

### 4. OWASP Application Security Verification Standard (ASVS) 5.0.0
- **Author / Copyright Holder:** OWASP Foundation, Inc. (OWASP ASVS Project / Working Group)
- **Source:** https://asvs.owasp.org/ (GitHub: https://github.com/OWASP/ASVS)
- **License:** Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) — https://creativecommons.org/licenses/by-sa/4.0/

### 5. OWASP Artificial Intelligence Security Verification Standard (AISVS)
- **Author / Copyright Holder:** OWASP Foundation, Inc. (OWASP AISVS Project)
- **Source:** https://github.com/OWASP/AISVS
- **License:** Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) — https://creativecommons.org/licenses/by-sa/4.0/

---

## 3. Summary of Modifications

The five upstream works above were used as foundational structure and reference material and were extensively modified. Changes made by the maintainer (`RASWIN`) include:

- Consolidating, deduplicating, and reorganizing requirements across all five sources into a custom hierarchy of Pillars (`A`–`E`), Parents (`P01`–`P12`), Categories (`C01`–`C92`), and Subcategories (`Sxx`).
- Rewriting, editing, condensing, and expanding rule wording to make it actionable for automated coding-agent workflows.
- Adding new original rules, security applicability tiers (`L1_MVP`, `L2_PRODUCTION_SAAS`, `L3_ENTERPRISE_REGULATED`), scope tags (`[code]`, `[ci]`, `[infra]`), automated verification `TEST:` clauses, and internal cross-references.
- Compiling `SECURITY_RULES.txt` into a structured JSON schema (`SECURITY_RULES_JSON.json`) via `scripts/build-rules.mjs` and generating the selection index (`categories.md`) via `scripts/engine.mjs`.

Original additions and edits by `RASWIN` within `SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, and `categories.md` are likewise licensed under **CC BY-SA 4.0** (full legal code in [LICENSE-RULES](LICENSE-RULES)).

---

## 4. Informational Third-Party References

Individual rules and links in `SECURITY_RULES.txt` occasionally reference external specifications, advisories, tools, or publications (such as OWASP Top 10:2021, OWASP Cheat Sheet Series, OWASP CycloneDX ML-BOM / OWASP AIBOM, OWASP Dependency-Track/Dependency-Check, MITRE ATT&CK, MITRE ATLAS, CVE, NVD, OSV, and NIST standards) solely as informational references and citations. All such names and trademarks remain the property of their respective owners.

---

## 5. Trademark & Non-Endorsement Disclaimer

**OWASP** and the OWASP logo are registered trademarks of the **OWASP Foundation, Inc.**

This repository (`security-skill`) is an **independent open-source project**. It is **not** affiliated with, sponsored by, endorsed by, or granted official status by the OWASP Foundation, Inc., any OWASP project team, or any other organization referenced in this repository.

---

## 6. Disclaimer of Warranties

Per Section 5 of the [CC BY-SA 4.0 Public License](LICENSE-RULES) (and the corresponding sections of CC BY 3.0) and the [MIT License](LICENSE), both the upstream referenced materials and all content and software in this repository are provided **"AS IS"**, without warranty of any kind, express or implied, including without limitation warranties of accuracy, completeness, merchantability, fitness for a particular purpose, or non-infringement.

If you redistribute or adapt `SECURITY_RULES.txt`, `SECURITY_RULES_JSON.json`, or `categories.md`, you must retain this `NOTICE.md`, keep [LICENSE-RULES](LICENSE-RULES) attached (or linked), indicate any changes you made, and license your adapted rule files under **CC BY-SA 4.0** (or a CC-designated compatible license).
