"use strict";

// Count rules once per technique, including multi-technique rules.
function coverageSummary(rules, platform = "all") {
  const rows = rules.filter(r => platform === "all" || r.operating_systems.includes(platform));
  const groups = new Map();
  const gaps = [];
  for (const rule of rows) {
    if (!rule.mitre_techniques.length) gaps.push(rule);
    for (const id of new Set(rule.mitre_techniques)) {
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(rule);
    }
  }
  return { rows, groups, gaps };
}
if (typeof module !== "undefined") module.exports = coverageSummary;
