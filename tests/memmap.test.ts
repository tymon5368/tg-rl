// check-mem-map must catch a sized buffer that runs into the next constant (the M3 AP_CHQ / AP_MW overlap, QA B1).
import { expect, test } from "bun:test";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { check } from "../scripts/check-mem-map";
import { REPO_ROOT } from "./lib";

function fixture(wl: string): string {
  const d = mkdtempSync(path.join(os.tmpdir(), "memmap-"));
  mkdirSync(path.join(d, "docs")); mkdirSync(path.join(d, "tools/wl"), { recursive: true });
  cpSync(path.join(REPO_ROOT, "docs/MODULE_ABI.md"), path.join(d, "docs/MODULE_ABI.md"));
  writeFileSync(path.join(d, "tools/wl/tg_api.wl"), wl);
  return d;
}

test("the repository map is clean", () => { expect(check(REPO_ROOT)).toEqual([]); });

test("a [N B] buffer that runs into the next constant is reported", () => {
  const errs = check(fixture("const AP_CHQ = 0xCA00; // [264 B]\nconst AP_MW = 0xCB00;\n"));
  expect(errs.join("\n")).toContain("AP_CHQ");
  expect(errs.join("\n")).toContain("overlaps AP_MW");
});

test("a buffer that fits is accepted", () => {
  expect(check(fixture("const AP_CHQ = 0xCA00; // [256 B]\nconst AP_MW = 0xCB00;\n"))).toEqual([]);
});

test("the shipped tg_api.wl declares AP_CHQ with room for 63 ids", () => {
  const src = readFileSync(path.join(REPO_ROOT, "tools/wl/tg_api.wl"), "utf8");
  expect(src).toMatch(/const AP_CHQ = 0xD600;[^\n]*\[512 B\]/);
  expect(src).toMatch(/const CHQ_N = 63;/);
});
