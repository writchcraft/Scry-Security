const test = require("node:test");
const assert = require("node:assert/strict");
const summary = require("../src/eventscope_security/dashboard/static/coverage.js");
test("count distinct mappings and separate gaps by platform", () => {
  const data = [
    { operating_systems: ["windows"], mitre_techniques: ["A","A","B"] },
    { operating_systems: ["linux","windows"], mitre_techniques: [] },
  ];
  assert.equal(summary(data).groups.size, 2);
  assert.equal(summary(data).groups.get("A").length, 1);
  assert.deepEqual(summary(data, "linux").gaps, [data[1]]);
  assert.equal(summary(data, "linux").groups.size, 0);
  assert.equal(summary([]).rows.length, 0);
});
