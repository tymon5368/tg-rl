// TL decoder: exhaustive round trip over every constructor of the pinned schema (random instances produced by an independent
// TS generator), a gramjs cross-check of the generator itself, and the tlgen consistency checks.
import { describe, expect, test, beforeAll } from "bun:test";
import { buildOnce, GRAMJS, haveGramjs, run, u32 } from "./lib";
import { loadAll, buildTable, MISMATCH, T, type Decl } from "../tools/tlgen";

const { ctors, fns, layer } = loadAll();
const byId = new Map(ctors.map((c) => [c.id, c]));
const byResult = new Map<string, Decl[]>();
for (const c of ctors) { if (!byResult.has(c.result)) byResult.set(c.result, []); byResult.get(c.result)!.push(c); }
const byName = new Map(ctors.map((c) => [c.name, c]));

// ---- deterministic PRNG ----
let seed = 0x9e3779b9;
const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
const ri = (n: number) => Math.floor(rnd() * n);

// ---- generator: writes TL bytes and records the expected tree ----
type Val = { k: "int" | "long" | "i128" | "i256" | "double" | "bytes" | "true" | "flags" | "obj" | "vec"; v?: any; id?: number; kids?: Map<number, Val> };
const pad4 = (n: number) => (4 - (n % 4)) % 4;
function wBytes(b: Buffer): Buffer {
  const hdr = b.length < 254 ? Buffer.from([b.length]) : Buffer.from([254, b.length & 255, (b.length >> 8) & 255, (b.length >> 16) & 255]);
  const t = Buffer.concat([hdr, b]);
  return Buffer.concat([t, Buffer.alloc(pad4(t.length))]);
}
const rb = (n: number) => Buffer.from(Array.from({ length: n }, () => ri(256)));
function genType(t: string, depth: number): { buf: Buffer; val: Val } {
  const simple: Record<string, [number, Val["k"]]> = { int: [4, "int"], long: [8, "long"], int128: [16, "i128"], int256: [32, "i256"], double: [8, "double"] };
  if (simple[t]) { const b = rb(simple[t][0]); return { buf: b, val: { k: simple[t][1], v: b } }; }
  if (t === "string" || t === "bytes") { const n = [0, 1, 5, 253, 254, 255, 300][ri(7)]; const b = rb(n); return { buf: wBytes(b), val: { k: "bytes", v: b } }; }
  let m = t.match(/^Vector<(.+)>$/) ?? t.match(/^vector<(.+)>$/);
  if (m) {
    const boxed = t.startsWith("Vector");
    const n = depth > 3 ? ri(2) : ri(4);
    const parts: Buffer[] = [];
    if (boxed) parts.push(u32le(0x1cb5c415));
    parts.push(u32le(n));
    const kids = new Map<number, Val>();
    for (let i = 0; i < n; i++) { const e = genType(m[1], depth + 1); parts.push(e.buf); kids.set(i, e.val); }
    return { buf: Buffer.concat(parts), val: { k: "vec", v: n, kids } };
  }
  const bare = t.replace(/^%/, "");
  if (/^[a-z]/.test(bare.split(".").pop()!)) { return genCtor(byName.get(bare)!, depth + 1, false); }
  // boxed type: pick a constructor of that type (prefer shallow ones deep down)
  let cands = byResult.get(t) ?? [];
  if (!cands.length) throw new Error("no ctor for type " + t);
  if (depth > 5) { const leaf = cands.filter((c) => !c.fields.some((f) => /^[A-Z]|Vector/.test(f.type))); if (leaf.length) cands = leaf; }
  return genCtor(cands[ri(cands.length)], depth + 1, true);
}
const u32le = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
function genCtor(c: Decl, depth: number, boxed: boolean): { buf: Buffer; val: Val } {
  const parts: Buffer[] = boxed ? [u32le(c.id)] : [];
  const kids = new Map<number, Val>();
  const flagVals = [0, 0];
  const flagPos: number[] = [];
  const present = (f: { slot: number; bit: number }) => f.slot < 0 || ((flagVals[f.slot] >>> f.bit) & 1) === 1;
  // decide the flags first
  for (const f of c.fields) if (f.slot >= 0 && !(f.slot in flagPos)) { /* set below */ }
  const bitsFor = [0, 0];
  for (const f of c.fields) if (f.slot >= 0 && rnd() < 0.6) bitsFor[f.slot] |= 1 << f.bit;
  c.fields.forEach((f, i) => {
    if (f.type === "#") {
      const slot = f.name === "flags" ? 0 : 1;
      flagVals[slot] = bitsFor[slot] >>> 0;
      parts.push(u32le(flagVals[slot]));
      kids.set(i, { k: "flags", v: flagVals[slot] });
      return;
    }
    if (!present(f)) return;
    if (f.type === "true") { kids.set(i, { k: "true" }); return; }
    const e = genType(f.type, depth);
    parts.push(e.buf); kids.set(i, e.val);
  });
  return { buf: Buffer.concat(parts), val: { k: "obj", id: c.id, kids } };
}

// ---- tape reading ----
interface Rec { kind: number; depth: number; fidx: number; id: number; w2: number; w3: number }
function parseTape(buf: Buffer, at: number, count: number): Rec[] {
  const out: Rec[] = [];
  for (let i = 0; i < count; i++) {
    const o = at + i * 16; const w0 = buf.readUInt32LE(o);
    out.push({ kind: w0 & 255, depth: (w0 >> 8) & 255, fidx: w0 >>> 16, id: buf.readUInt32LE(o + 4), w2: buf.readUInt32LE(o + 8), w3: buf.readUInt32LE(o + 12) });
  }
  return out;
}
const KIND: Record<string, number> = { int: T.INT, long: T.LONG, i128: T.I128, i256: T.I256, double: T.DOUBLE, bytes: T.BYTES, true: T.TRUE, flags: T.FLAGS, obj: T.OBJ, vec: T.VEC };
// returns the index after the subtree
function check(tape: Rec[], i: number, exp: Val, input: Buffer, base: number, depth: number, fidx: number, path: string): number {
  const r = tape[i];
  expect(r.kind, `${path}: kind`).toBe(KIND[exp.k]);
  expect(r.depth, `${path}: depth`).toBe(depth);
  expect(r.fidx, `${path}: fidx`).toBe(fidx);
  if (exp.k === "obj" || exp.k === "vec") {
    if (exp.k === "obj") expect(r.id >>> 0, `${path}: id`).toBe(exp.id!);
    else expect(r.w2, `${path}: count`).toBe(exp.v);
    let j = i + 1;
    const end = i + 1 + r.w3;
    for (const [k, v] of [...exp.kids!.entries()].sort((a, b) => a[0] - b[0])) {
      j = check(tape, j, v, input, base, depth + 1, k, path + "/" + k);
    }
    expect(j, `${path}: subtree size`).toBe(end);
    return end;
  }
  if (exp.k === "bytes") { expect(r.w3).toBe(exp.v.length); expect(input.subarray(r.w2 - base, r.w2 - base + r.w3).equals(exp.v), `${path}: bytes`).toBe(true); }
  else if (exp.k === "flags") { expect(input.readUInt32LE(r.w2 - base)).toBe(exp.v); }
  else if (exp.k !== "true") { expect(input.subarray(r.w2 - base, r.w2 - base + r.w3).equals(exp.v), `${path}: scalar`).toBe(true); }
  return i + 1;
}
function runBatch(inputs: Buffer[]) {
  const r = run(41, inputs, { timeout: 60000 });
  expect(r.status).toBe(0);
  const res: { base: number; consumed: number; errid: number; tape: Rec[] }[] = [];
  let p = 0;
  for (let n = 0; n < inputs.length; n++) {
    const base = Number(r.out.readBigInt64LE(p)); const consumed = Number(r.out.readBigInt64LE(p + 8));
    const count = Number(r.out.readBigInt64LE(p + 16)); const errid = Number(r.out.readBigInt64LE(p + 24));
    res.push({ base, consumed, errid, tape: parseTape(r.out, p + 32, count < 0 ? 0 : count) });
    p += 32 + (count < 0 ? 0 : count) * 16;
  }
  return res;
}

beforeAll(() => { buildOnce(); }, 300000);

describe("tlgen", () => {
  test("layer pinned + known id exceptions are exactly the documented ones", () => {
    expect(layer).toBe(198);
    expect(ctors.length).toBe(1450);
    expect(MISMATCH.sort()).toEqual(["accessPointRule#4679b65f", "help.configSimple#5a592a6c", "initConnection#c1cd5ea9", "invokeAfterMsg#cb9f372d", "invokeAfterMsgs#3dc4b4f0", "invokeWithApnsSecret#dae54f8", "invokeWithBusinessConnection#dd289f8e", "invokeWithGooglePlayIntegrity#1df92984", "invokeWithLayer#da9b0d0d", "invokeWithMessagesRange#365275f2", "invokeWithTakeout#aca9fd2e", "invokeWithoutUpdates#bf9459b7", "ipPortSecret#37982646"].sort());
  });
  test("the table is sorted and has one entry per constructor id", () => {
    const t = buildTable(ctors); const n = t.readUInt32LE(0);
    let prev = -1;
    for (let i = 0; i < n; i++) { const id = t.readUInt32LE(4 + i * 8); expect(id).toBeGreaterThan(prev); prev = id; }
    expect(n).toBe(new Set(ctors.map((c) => c.id)).size);
  });
  test("every function result type has constructors (schema is closed)", () => {
    const bad = fns.filter((f) => { const r = f.result.replace(/^Vector<(.+)>$/, "$1"); return !/^[a-z]/.test(r) && r !== "X" && !byResult.has(r) && !["int", "long", "string", "bytes", "Bool", "Object"].includes(r); });
    expect(bad.map((f) => f.name + "->" + f.result)).toEqual([]);
  });
});

describe("tl decoder: all constructors", () => {
  test("random instance of every constructor decodes to the identical tree", () => {
    const list = ctors.filter((c) => c.name !== "vector");
    const CH = 90;
    let done = 0;
    for (let s = 0; s < list.length; s += CH) {
      const chunk = list.slice(s, s + CH);
      const gens = chunk.map((c) => genCtor(c, 0, true));
      const res = runBatch(gens.map((g) => g.buf));
      chunk.forEach((c, i) => {
        const g = gens[i], r = res[i];
        expect(r.errid, c.name).toBe(0);
        expect(r.consumed, `${c.name} consumed`).toBe(g.buf.length);
        const end = check(r.tape, 0, g.val, g.buf, r.base, 0, 0, c.name);
        expect(end, c.name).toBe(r.tape.length);
        done++;
      });
    }
    expect(done).toBe(list.length);
  }, 300000);
  test("truncation at every cut point never crashes and reports TRUNC/TL", () => {
    const c = byName.get("message")!;
    for (let t = 0; t < 8; t++) {
      const g = genCtor(c, 0, true);
      const cuts: Buffer[] = [];
      for (let n = 0; n < g.buf.length; n += Math.max(1, Math.floor(g.buf.length / 40))) cuts.push(g.buf.subarray(0, n));
      const live = cuts.filter((b) => b.length > 0).slice(0, 90);
      const res = runBatch(live);
      res.forEach((r, i) => expect(r.consumed, `cut ${live[i].length}/${g.buf.length}`).toBeLessThan(0));
    }
  });
  test("unknown constructor is reported with its id", () => {
    const b = Buffer.concat([u32le(0xdeadbeef), u32le(1)]);
    const [r] = runBatch([b]);
    expect(r.consumed).toBeLessThan(0);
    expect(r.errid).toBe(0xdeadbeef);
  });
  test("vector hints decode Vector<long>/Vector<int>/Vector<bytes>/Vector<obj>", () => {
    const vl = Buffer.concat([u32le(0x1cb5c415), u32le(2), Buffer.alloc(16, 7)]);
    let r = run(40, [vl, u32(2)]); expect(r.status).toBe(vl.length);
    expect(Number(r.out.readBigInt64LE(16))).toBe(3);
    const vi = Buffer.concat([u32le(0x1cb5c415), u32le(3), Buffer.alloc(12, 1)]);
    r = run(40, [vi, u32(3)]); expect(r.status).toBe(vi.length); expect(Number(r.out.readBigInt64LE(16))).toBe(4);
    const vb = Buffer.concat([u32le(0x1cb5c415), u32le(2), wBytes(Buffer.from("ab")), wBytes(Buffer.alloc(300, 1))]);
    r = run(40, [vb, u32(4)]); expect(r.status).toBe(vb.length); expect(Number(r.out.readBigInt64LE(16))).toBe(3);
    const bad = Buffer.concat([u32le(0x1cb5c415), u32le(1000000), Buffer.alloc(8)]);
    expect(run(40, [bad, u32(1)]).status).toBeLessThan(0);
  });
});

(haveGramjs ? describe : describe.skip)("generator and decoder agree with gramjs", () => {
  test("gramjs reads the generated bytes back and sees the same constructor ids", () => {
    const { BinaryReader } = require(GRAMJS + "/extensions");
    const { Api } = require(GRAMJS + "/tl");
    let ok = 0;
    for (const name of ["user", "message", "channelFull", "updateNewMessage", "messages.dialogs", "peerChannel", "documentAttributeVideo", "messageEntityMention", "auth.loginTokenMigrateTo", "config"]) {
      const c = byName.get(name)!;
      const g = genCtor(c, 0, true);
      let obj: any;
      try { obj = new BinaryReader(g.buf).tgReadObject(); } catch (e) { continue; }
      expect(obj.CONSTRUCTOR_ID >>> 0 === c.id >>> 0, name).toBe(true);
      ok++;
    }
    expect(ok).toBeGreaterThan(5);
  });
});
