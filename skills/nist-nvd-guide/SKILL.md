---
name: nist-nvd-guide
description: Resolve product identities and assess vulnerability evidence with nvd_* tools. Use for product/version applicability, interpreting CVSS and KEV context, complete vulnerability surveillance, or investigating CVE revisions.
license: Apache-2.0
metadata:
  author: cyanheads
  version: "1.1"
---

## Scope

Use NVD to investigate known CVEs, affected-product criteria, scoring, KEV catalog membership, and record changes. It does not discover installed software or prove an installation is secure. Description search discovers candidate CVEs; it does not establish product/version applicability or search advisory text and reference titles.

## Identifiers

- **CPEv2.3 name:** obtain it from `nvd_search_cpes`, inspect the product title and version, and retain the returned spelling and escaping. A vendor keyword can match several unrelated products. Inspect deprecation and replacement names before selecting an entry; do not silently substitute a different product or version.
- **CVE ID:** take it from a supplied advisory or the CVE records returned by search or audit. Reuse it for details, history, or the `nvd://cve/{cveId}` resource.
- **CWE ID:** take it from a known weakness classification or a full CVE record. The server has no CWE dictionary lookup. NVD placeholder classifications such as `NVD-CWE-Other` are not specific weaknesses.
- **Configuration group index:** groups nodes within one CVE record; it is not a CPE identifier or an ID accepted by another tool.

## Gates

1. **Before an applicability conclusion, establish the product identity.** Resolve ambiguous vendor/product matches rather than choosing the first search hit. If the installed product or version is unknown, keep the conclusion conditional on that missing fact.
2. **Before declaring a version affected, inspect its full configuration evidence.** Include configurations in the detail or audit response. Check inclusive/exclusive version bounds, each node's criteria, and the operator combining nodes in the same group. Preserve AND prerequisites and OR alternatives. A criterion marked non-vulnerable describes required context, not another independently vulnerable component. Read `affectedProducts` as the CNA's or ADP's own statement, not NVD analysis: weigh its bounds, `versionType`, `versionChanges` (each change applies from its `at` within the range `versionIndex` names; order a range's changes by version under its `versionType`), and `defaultStatus` (absent means unknown, not unaffected).
3. **Before a negative conclusion, establish coverage.** Inspect totals, offsets, dropped-by-filter counts, notices, and analysis status. An empty filtered page, an offset beyond the result set, and no matching NVD records mean different things. A zero-total audit does not independently verify that the CPE exists, and a zero total under server-side filters (`kevOnly`, a severity band, a date window) says nothing about the unfiltered target. State “no known CVEs in NVD for this target and query” rather than “safe.”
4. **Before treating missing metadata as evidence, check analysis completeness.** A received, awaiting-analysis, undergoing-analysis, or deferred CVE can lack scores, weakness classifications, and configuration criteria; an empty `configurationNodes` there is not “no affected products” — read `affectedProducts`, which the CNA supplies before analysis. If you excluded configurations, affected products, or references from a response, fetch the required section (affected products return by default) before drawing a conclusion from its absence.
5. **Before comparing severity, identify the scoring basis.** The headline severity reflects the highest raw base score across available CVSS versions, not necessarily the severity matched by a search filter. Compare the version-specific score and label relevant to the task. An audit's `severity` is a server-side band that `totalCount` counts and that pages cleanly; its `severityMin` is a threshold across all versions applied only to the fetched page, so its surviving count is not a global count at that severity.
6. **Before reporting a complete set, finish the requested windows and pages.** Follow pagination notices. For an audit, advance by the upstream rows consumed, including rows dropped by its severity filter, rather than by surviving results alone. A short or empty filtered page does not establish exhaustion. A search or audit that used a date shorthand (`pubDays`, `lastModDays`, `kevDays`) is complete only if every page sent the dates echoed in the first page's `filtersApplied`: the shorthand re-expands on each call, so later pages of a moving window skip or repeat records.
7. **Before combining results, compare their dates.** Search, lookup and CVE resources can come from a local snapshot. Check the period the snapshot covers. A sync that finished today may have resumed an older window. Audits and history query NVD directly and may include later changes. If the snapshot predates the period’s end, report the gap. A missing record cannot rule out a later publication.
8. **Before interpreting absent history, confirm the record.** An empty history can describe an unrevised CVE or an ID NVD does not hold. Check `nvd_get_cve` and qualify the result by the snapshot time when one is shown.

## Core chain

For “does this installed product/version have known vulnerabilities?”, resolve the CPE with `nvd_search_cpes`, disambiguate the returned identity, then call `nvd_audit_cpe`, which can narrow server-side by KEV status, severity band, and date windows. Review complete pages and configuration evidence before asserting applicability. Retrieve relevant references for advisory and remediation evidence when the task needs them; a matching CVE alone does not establish which fix the installation needs.

For a product version range, use the resolved vendor and product in a match pattern. A wildcard in the version belongs in a pattern. Choosing an arbitrary version to get an exact match changes the question. Review the returned bounds and configuration prerequisites for the versions in scope.

## Workflows

**Known CVE investigation.** For a known ID, fetch the record directly and check any snapshot dates before describing it as current. Use brief results to select records during bulk triage, then fetch full evidence for the conclusions being made. KEV membership supplies catalog evidence of exploitation; absence from KEV does not establish that exploitation is absent. Keep exploit evidence, technical severity, and installation applicability distinct.

**Surveillance.** Choose publication windows for newly published records, modification windows for changed records, and a KEV window (`kevDays` or `kevStartDate`/`kevEndDate`) for what CISA added to the catalog; `kevOnly` with a publication window answers a different question and misses a CVE published earlier and added inside the span. Split longer periods into explicit windows no longer than 120 days, page each window, and deduplicate CVE IDs across overlapping boundaries. Page a shorthand window with the dates echoed in `filtersApplied`, and re-read a window from the start if its `totalCount` changes between pages. Inspect any reported date clamping before claiming coverage. Keyword words match together; exact-phrase matching serves a different discovery question. Description terms are not structured product filters.

**Severity coverage.** CVE search and audit match exactly one severity band at one selected CVSS version. For HIGH-or-worse coverage, query HIGH and CRITICAL separately and deduplicate IDs. If the task requires multiple scoring generations, query those separately too; one generation's filter does not cover records scored only under another. Preserve the version when explaining apparent disagreement between a search result's matched severity and its headline.

**Change investigation.** Fetch history when the question concerns a revision, score change, or status transition. Keep the same ordering while paging because offsets count from the selected end of the history. Compare field-level old and new values with the full record. If an event is newer than the snapshot, check the live record before drawing conclusions about current applicability.
