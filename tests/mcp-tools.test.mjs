import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const worker = readFileSync(new URL("../_worker.js", import.meta.url), "utf8");

const TOOLS = [
  "mintcrawl_scrape", "mintcrawl_search", "mintcrawl_map", "mintcrawl_crawl",
  "mintcrawl_email", "mintcrawl_extract", "mintcrawl_batch",
];

test("all 7 MCP tools are declared", () => {
  for (const name of TOOLS) assert.ok(worker.includes(`name: "${name}"`), name);
});

test("every MCP tool carries full annotations", () => {
  const blocks = worker.split("{ name: \"mintcrawl_").slice(1);
  assert.equal(blocks.length, 7);
  for (const block of blocks) {
    assert.ok(block.includes("readOnlyHint: true"));
    assert.ok(block.includes("destructiveHint: false"));
    assert.ok(block.includes("idempotentHint: true"));
    assert.ok(block.includes("openWorldHint: true"));
  }
});

test("tools/list returns the annotated tool definitions", () => {
  assert.ok(worker.includes('case "tools/list": return reply({ tools: MCP_TOOLS });'));
});
