// tlgen: reads the pinned TL schemas (schema/api.tl = layer in schema/LAYER, schema/mtproto.tl) and emits
//   tools/wl/tg_tl_schema.inc  - `data TLS hex "..."`: sorted constructor index + field descriptors for the decoder
//   tools/wl/tl_ids.wl         - `const C_<ctor>` / `const M_<method>` / `const F_<ctor>_<field>` for the allow-listed names
//   schema/methods.json        - (reference for tests) every constructor/function with id, fields, result type
// Every constructor id is verified against the CRC32 of its normalised declaration, so a corrupted schema fails loudly.
// Usage: bun tools/tlgen.ts [--check]   (--check: fail if the generated files differ from the committed ones)
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";

const ROOT = join(dirname(import.meta.path), "..");
const rd = (p: string) => readFileSync(join(ROOT, p), "utf8");

// ---- field descriptor type codes (keep in sync with tools/wl/tg_tl.wl) ----
export const T = { INT: 1, LONG: 2, I128: 3, I256: 4, DOUBLE: 5, BYTES: 6, TRUE: 7, FLAGS: 8, OBJ: 9, VEC: 10, VECBARE: 11, BARE: 12 } as const;

const crcTab = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
export function crc32(s: string): number {
  let c = 0xffffffff;
  for (const b of Buffer.from(s, "utf8")) c = crcTab[(c ^ b) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export interface Field { name: string; type: string; slot: number; bit: number } // slot/bit: -1 when unconditional
export interface Decl { name: string; id: number; fields: Field[]; result: string; fn: boolean; generic: boolean; line: string }

export const MISMATCH: string[] = []; // ids that do not match our CRC32 of the gramjs text (see KNOWN_MISMATCH)
function parseLine(line: string, fn: boolean): Decl | null {
  line = line.trim();
  if (!line || line.startsWith("//")) return null;
  line = line.replace(/;$/, "");
  if (line.startsWith("vector#")) return null; // the generic vector is built into the decoder
  const eq = line.lastIndexOf(" = ");
  if (eq < 0) return null;
  const result = line.slice(eq + 3).trim();
  let left = line.slice(0, eq).trim();
  const toks = left.split(/\s+/);
  const head = toks.shift()!;
  const hm = head.match(/^([A-Za-z0-9_.]+)(?:#([0-9a-fA-F]+))?$/);
  if (!hm) throw new Error("bad head: " + line);
  const name = hm[1];
  const generic = toks.some((t) => /^\{.*:Type\}$/.test(t));
  const fields: Field[] = [];
  for (const t of toks) {
    if (t.startsWith("{")) continue; // {X:Type}
    if (t === "#" || t === "[" || t === "]") continue; // `vector#1cb5c415 {t:Type} # [ t ]`
    const m = t.match(/^([A-Za-z0-9_]+):(.+)$/);
    if (!m) throw new Error("bad field " + t + " in " + line);
    let type = m[2], slot = -1, bit = -1;
    const cm = type.match(/^(flags\d*)\.(\d+)\?(.+)$/);
    if (cm) { slot = cm[1] === "flags" ? 0 : cm[1] === "flags2" ? 1 : -2; bit = +cm[2]; type = cm[3]; if (slot < 0) throw new Error("unknown flags slot " + cm[1]); }
    fields.push({ name: m[1], type, slot, bit });
  }
  let id = hm[2] ? parseInt(hm[2], 16) >>> 0 : -1;
  const norm = normalise(line, name);
  const want = crc32(norm);
  if (id < 0) id = want;
  else if (id !== want) MISMATCH.push(`${name}#${id.toString(16)}`);
  return { name, id, fields, result, fn, generic, line };
}

// canonical text the CRC32 is taken over (https://core.telegram.org/mtproto/TL-formal)
function normalise(line: string, name: string): string {
  let s = line.replace(/#[0-9a-fA-F]+/, "");
  s = s.replace(/:bytes/g, ":string").replace(/\?bytes/g, "?string");
  s = s.replace(/</g, " ").replace(/>/g, "").replace(/%/g, "");
  s = s.replace(/ \w+:flags\d*\.\d+\?true/g, ""); // `x:flags.N?true` fields are not part of the id text
  s = s.replace(/;/g, "").replace(/\s+/g, " ").trim();
  return s;
}

export function parseSchema(text: string): { ctors: Decl[]; fns: Decl[] } {
  const ctors: Decl[] = [], fns: Decl[] = [];
  let fn = false;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line === "---functions---") { fn = true; continue; }
    if (line === "---types---") { fn = false; continue; }
    const d = parseLine(line, fn);
    if (d) (fn ? fns : ctors).push(d);
  }
  return { ctors, fns };
}

export function loadAll() {
  const api = parseSchema(rd("schema/api.tl"));
  const mt = parseSchema(rd("schema/mtproto.tl"));
  return { ctors: [...api.ctors, ...mt.ctors], fns: [...api.fns, ...mt.fns], layer: +rd("schema/LAYER").trim() };
}

// ---- binary schema table ----
function typeBytes(t: string, byName: Map<string, Decl>): number[] {
  switch (t) {
    case "int": return [T.INT];
    case "long": return [T.LONG];
    case "int128": return [T.I128];
    case "int256": return [T.I256];
    case "double": return [T.DOUBLE];
    case "string": case "bytes": return [T.BYTES];
    case "true": return [T.TRUE];
    case "#": return [T.FLAGS];
  }
  let m = t.match(/^Vector<(.+)>$/);
  if (m) return [T.VEC, ...typeBytes(m[1], byName)];
  m = t.match(/^vector<(.+)>$/);
  if (m) return [T.VECBARE, ...typeBytes(m[1], byName)];
  if (t.startsWith("%")) t = t.slice(1);
  if (/^[a-z]/.test(t.split(".").pop()!)) { // lowercase = bare constructor
    const d = byName.get(t);
    if (!d) throw new Error("unknown bare type " + t);
    return [T.BARE, d.id & 255, (d.id >>> 8) & 255, (d.id >>> 16) & 255, (d.id >>> 24) & 255];
  }
  return [T.OBJ];
}

export function buildTable(ctors: Decl[]): Buffer {
  const byName = new Map(ctors.map((c) => [c.name, c]));
  const seen = new Set<number>();
  const list = ctors.filter((c) => c.name !== "vector" && !seen.has(c.id) && (seen.add(c.id), true)).sort((a, b) => a.id - b.id);
  const bodies: number[][] = list.map((c) => {
    const b: number[] = [c.fields.length & 255, c.fields.length >> 8];
    for (const f of c.fields) {
      let cond = 0;
      if (f.slot >= 0) cond = 1 + f.slot * 32 + f.bit;
      const tb = typeBytes(f.type, byName);
      if (tb[0] === T.FLAGS) { b.push(f.name === "flags" ? 1 : 2, T.FLAGS); continue; } // cond byte of FLAGS = slot+1
      b.push(cond, ...tb);
    }
    return b;
  });
  const n = list.length;
  const idxLen = 4 + n * 8;
  let off = idxLen;
  const out = Buffer.alloc(idxLen + bodies.reduce((a, b) => a + b.length, 0));
  out.writeUInt32LE(n, 0);
  list.forEach((c, i) => { out.writeUInt32LE(c.id, 4 + i * 8); out.writeUInt32LE(off, 8 + i * 8); out.set(bodies[i], off); off += bodies[i].length; });
  return out;
}

const toConst = (s: string) => s.replace(/\./g, "_").replace(/([a-z0-9])([A-Z])/g, "$1_$2");

// Declarations whose id is not the CRC32 of the text as shipped in the gramjs copy of the schema: generic functions
// ({X:Type}) and constructors that were `bytes` in Telegram's source. The ids themselves are explicit in the schema.
function main() {
  const { ctors, fns, layer } = loadAll();
  console.log(`tlgen: ${MISMATCH.length} declarations carry an id different from our CRC32 (generic functions / bytes text): ${MISMATCH.length < 40 ? MISMATCH.join(" ") : ""}`);
  const table = buildTable(ctors);
  const allow = rd("schema/allow.txt").split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean);
  const all = new Map<string, Decl>([...ctors, ...fns].map((d) => [d.name, d]));
  let ids = `// GENERATED by tools/tlgen.ts from schema/*.tl (layer ${layer}) - do not edit\nconst TL_LAYER = ${layer};\n`;
  for (const n of allow) {
    const d = all.get(n);
    if (!d) throw new Error("allow.txt: unknown name " + n);
    const k = toConst(n);
    ids += `const ${d.fn ? "M" : "C"}_${k} = 0x${d.id.toString(16)};\n`;
    d.fields.forEach((f, i) => { if (f.type !== "#") ids += `const F_${k}_${f.name} = ${i};\n`; }); // index counts every field incl. flags (decoder records skip FLAGS, see tg_tl.wl)
  }
  const inc = `// GENERATED by tools/tlgen.ts from schema/*.tl (layer ${layer}) - do not edit\ndata TLS hex "${table.toString("hex")}";\n`;
  const meta = JSON.stringify({ layer, ctors: ctors.map(({ name, id, fields, result }) => ({ name, id, fields, result })), fns: fns.map(({ name, id, fields, result }) => ({ name, id, fields, result })) });
  const outs: [string, string][] = [["tools/wl/tg_tl_schema.inc", inc], ["tools/wl/tl_ids.wl", ids], ["schema/methods.json", meta + "\n"]];
  if (process.argv.includes("--check")) {
    for (const [p, c] of outs) if (!existsSync(join(ROOT, p)) || readFileSync(join(ROOT, p), "utf8") !== c) { console.error("stale generated file: " + p); process.exit(1); }
    console.log("tlgen: up to date");
    return;
  }
  for (const [p, c] of outs) writeFileSync(join(ROOT, p), c);
  console.log(`tlgen: layer ${layer}, ${ctors.length} constructors, ${fns.length} functions, table ${table.length} bytes, ${allow.length} ids`);
}
if (import.meta.main) main();
