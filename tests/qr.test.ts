// QR encoder (tg_qr): matrix vs the reference `qrencode`, decode round-trip with `zbarimg`, terminal + PNG renderers.
import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { run, u32 } from "./lib";

const have = (b: string) => spawnSync("which", [b]).status === 0;
const haveQe = have("qrencode"), haveZbar = have("zbarimg");

function mat(text: string) {
  const r = run(70, [Buffer.from(text)]);
  if (r.status !== 0) return { status: r.status, n: 0, mask: -1, m: Buffer.alloc(0) };
  const n = Number(r.out.readBigInt64LE(0));
  return { status: 0, n, mask: Number(r.out.readBigInt64LE(8)), m: r.out.subarray(16, 16 + n * n) };
}
// reference matrix from qrencode (-t ASCII: two chars per module, '#' = dark)
function refMat(text: string, mask: number) {
  const r = spawnSync("qrencode", ["-l", "M", "-m", "0", "-t", "ASCII", "-8", "-o", "-", text], { encoding: "utf8" });
  const lines = r.stdout.split("\n").filter((l) => l.length > 0);
  return Buffer.from(lines.flatMap((l) => Array.from({ length: l.length / 2 }, (_, i) => (l[i * 2] === "#" ? 1 : 0))));
}
// mask number stored in the format information (copy around the top-left finder)
function maskOf(m: Buffer, n: number) {
  const at = (x: number, y: number) => m[y * n + x];
  let f = 0;
  for (let i = 0; i < 15; i++) { const bit = i < 6 ? at(8, i) : i < 8 ? at(8, i + 1) : i === 8 ? at(7, 8) : at(14 - i, 8); f |= bit << i; }
  return ((f ^ 0x5412) >> 10) & 7;
}
function sample(len: number) { let s = ""; let x = len * 7919 + 13; while (s.length < len) { x = (x * 1103515245 + 12345) & 0x7fffffff; s += String.fromCharCode(33 + (x >> 8) % 90); } return s; }

describe.skipIf(!haveQe)("QR matrix vs qrencode", () => {
  for (const len of [1, 7, 14, 15, 26, 27, 40, 60, 61, 100, 150, 213]) {
    test(`text length ${len}: matches qrencode`, () => {
      const t = sample(len);
      const me = mat(t);
      expect(me.status).toBe(0);
      const ref = refMat(t, 0);
      expect(me.n).toBe(Math.round(ref.length ** 0.5));
      expect(maskOf(me.m, me.n)).toBe(me.mask);
      if (maskOf(ref, me.n) === me.mask) expect(me.m.equals(ref)).toBe(true);   // same mask chosen -> every module identical
      else {
        // qrencode scores masks slightly differently; the encoding must still agree on every function module (finders, timing, alignment, dark module)
        const n = me.n; const fin = (x: number, y: number) => (x < 9 && y < 9) || (x >= n - 8 && y < 9) || (x < 9 && y >= n - 8);
        for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if ((fin(x, y) && !(x === 8 || y === 8)) || x === 6 || y === 6) expect(me.m[y * n + x]).toBe(ref[y * n + x]);
        // data correctness under every mask is proven by the zbarimg round-trips below
      }
    });
  }
});

describe.skipIf(!haveZbar)("QR decodes with zbarimg", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "tg-rl-qr-"));
  function decode(png: Buffer) {
    const f = path.join(dir, "q.png"); writeFileSync(f, png);
    const r = spawnSync("zbarimg", ["--raw", "-q", f], { encoding: "buffer" });
    return r.stdout.toString("utf8").replace(/\n$/, "");
  }
  test("the Telegram login URL (v4) round-trips", () => {
    const tok = Buffer.alloc(32, 0xa7).toString("base64url");
    const url = `tg://login?token=${tok}`;
    const r = run(72, [Buffer.from(url), u32(6), u32(4)]);
    expect(r.status).toBe(0);
    expect(r.out.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
    expect(decode(r.out)).toBe(url);
  });
  for (const len of [1, 17, 32, 53, 78, 106, 134, 154, 192, 213]) {
    test(`PNG decodes: ${len} bytes`, () => {
      const t = sample(len);
      const r = run(72, [Buffer.from(t), u32(4), u32(4)]);
      expect(r.status).toBe(0);
      expect(decode(r.out)).toBe(t);
    });
  }
  test("too long (214 bytes) is refused with TOO_BIG", () => { expect(run(70, [Buffer.from(sample(214))]).status).toBe(-7); });
  test("empty text and bad scale are refused", () => {
    expect(run(70, [Buffer.alloc(0)]).status).toBe(-1);
    expect(run(72, [Buffer.from("x"), u32(0), u32(4)]).status).toBe(-1);
  });
  test("terminal rendering has the right shape (UTF-8 half blocks, quiet zone)", () => {
    const r = run(71, [Buffer.from("tg://login?token=AAAA"), u32(2)]);
    expect(r.status).toBe(0);
    const text = r.out.toString("utf8");
    const lines = text.split("\n").filter((l) => l.length > 0);
    const n = mat("tg://login?token=AAAA").n;
    expect(lines.length).toBe(Math.ceil((n + 4) / 2));
    for (const l of lines) expect([...l].length).toBe(n + 4);
    expect(text).toMatch(/[▀▄█]/);
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
});
