import assert from "node:assert/strict";
import { test } from "node:test";
import { buildDemoUrl, buildDemoStatus } from "../scripts/open-playground.mjs";

test("demo URLs recognize HTTP schemes regardless of case", () => {
  assert.equal(buildDemoUrl("HTTP://localhost:3001"), "http://localhost:3001/demo/setup-complete");
  assert.equal(buildDemoUrl("HtTpS://example.org"), "https://example.org/demo/setup-complete");
  assert.equal(buildDemoUrl("example.org"), "https://example.org/demo/setup-complete");
});

test("demo status identifies its environment-only scope", () => {
  const status = buildDemoStatus({});
  assert.equal(status.configurationSource, "environment");
  assert.equal(status.configured, false);
});
