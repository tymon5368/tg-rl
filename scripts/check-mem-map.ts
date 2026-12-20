// Fails when two tgm.mem ranges in docs/MODULE_ABI.md overlap, or when a tools/wl/tg_*.wl module declares an absolute address constant
// outside the ranges it may use. Dev/CI only: `bun scripts/check-mem-map.ts`.
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dir, "..");
const MIN = 0x2000, MAX = 0xffff;
type Range = { lo: number; hi: number; owners: string[]; line: number };

export function parseMap(doc: string): Range[] {
  const out: Range[] = [];
  doc.split("\n").forEach((ln, i) => {
    const m = ln.match(/^\|\s*((?:`0x[0-9A-Fa-f]+\.\.0x[0-9A-Fa-f]+`(?:\s*,\s*)?)+)\s*\|\s*([^|]+?)\s*\|/);
    if (!m) return;
    const owners = m[2].split(",").map((x) => x.trim()).filter(Boolean);
    for (const r of m[1].matchAll(/0x([0-9A-Fa-f]+)\.\.0x([0-9A-Fa-f]+)/g)) {
      out.push({ lo: parseInt(r[1], 16), hi: parseInt(r[2], 16), owners, line: i + 1 });
    }
  });
  return out;
}

export function check(root: string): string[] {
  const errs: string[] = [];
  const ranges = parseMap(readFileSync(path.join(root, "docs/MODULE_ABI.md"), "utf8"));
  if (ranges.length < 10) errs.push(`docs/MODULE_ABI.md: only ${ranges.length} ranges parsed (table format changed?)`);
  for (const r of ranges) if (r.hi < r.lo) errs.push(`MODULE_ABI.md:${r.line}: range ends before it starts`);
  for (let i = 0; i < ranges.length; i++) for (let j = i + 1; j < ranges.length; j++) {
    const a = ranges[i], b = ranges[j];
    if (a.lo <= b.hi && b.lo <= a.hi) errs.push(`MODULE_ABI.md: ranges overlap: line ${a.line} (0x${a.lo.toString(16)}..0x${a.hi.toString(16)}) and line ${b.line} (0x${b.lo.toString(16)}..0x${b.hi.toString(16)})`);
  }
  const dir = path.join(root, "tools/wl");
  type Sym = { f: string; line: number; name: string; v: number; size: number };
  const syms: Sym[] = [];
  for (const f of readdirSync(dir).filter((x) => /^tg_.*\.wl$/.test(x)).sort()) {
    const mod = f.replace(/\.wl$/, "");
    const src = readFileSync(path.join(dir, f), "utf8").split("\n");
    src.forEach((raw, i) => {
      const ln = raw.replace(/\/\/.*$/, "");
      for (const m of ln.matchAll(/\bconst\s+([A-Za-z_]\w*)\s*=\s*0x([0-9A-Fa-f]+)\s*;/g)) {
        const name = m[1], v = parseInt(m[2], 16);
        if (v < MIN || v > MAX || name.startsWith("O_")) continue;
        const sz = raw.slice((m.index ?? 0) + m[0].length).match(/^\s*\/\/[^\[]*\[(\d+) B\]/);   // `const X = 0x..; // [512 B]`: the comment right after a constant gives its buffer extent (checked below)
        syms.push({ f, line: i + 1, name, v, size: sz ? parseInt(sz[1], 10) : 0 });
        const hit = ranges.find((r) => v >= r.lo && v <= r.hi);
        if (!hit) errs.push(`${f}:${i + 1}: ${name} = 0x${v.toString(16)} is in no range of MODULE_ABI.md`);
        else if (!hit.owners.includes(mod)) errs.push(`${f}:${i + 1}: ${name} = 0x${v.toString(16)} lies in a range owned by ${hit.owners.join("/")} (MODULE_ABI.md:${hit.line}), not ${mod}`);
      }
    });
  }
  // inside a module: a sized buffer (`[N B]`) must not run into the next constant, and must stay inside the range it starts in
  for (const a of syms) {
    if (!a.size) continue;
    const end = a.v + a.size - 1;
    const hit = ranges.find((r) => a.v >= r.lo && a.v <= r.hi);
    if (hit && end > hit.hi) errs.push(`${a.f}:${a.line}: ${a.name} = 0x${a.v.toString(16)} [${a.size} B] runs past the end of its range 0x${hit.hi.toString(16)}`);
    for (const b of syms) if (b !== a && b.v > a.v && b.v <= end) errs.push(`${a.f}:${a.line}: ${a.name} = 0x${a.v.toString(16)} [${a.size} B] overlaps ${b.name} = 0x${b.v.toString(16)} (${b.f}:${b.line})`);
  }
  return errs;
}

if (import.meta.main) {
  const errs = check(ROOT);
  if (errs.length) { console.error(errs.join("\n")); console.error(`\n${errs.length} tgm.mem map violation(s)`); process.exit(1); }
  console.log("tgm.mem map OK");
}
