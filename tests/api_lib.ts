// Helpers for cmd 90 (scripted M3 API scenario): build the TLV args, parse per-op results and the record wire format.
import { run, runAsync, u32, type Arg } from "./lib";

export const i64 = (n: number | bigint) => { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(n)); return b; };
export type Op = { op: number; a?: Arg; b?: Arg; c?: Arg; d?: Arg };
export type OpRes = { status: number; data: Buffer };
export type ApiCfg = { host: string; port: number; dc: number; key?: Buffer; apiId: number; apiHash: string; session?: string; sessKey?: string; flood?: number };

export function apiArgs(c: ApiCfg, ops: Op[]): Arg[] {
  const z = Buffer.alloc(0);
  const cfg = [u32(c.apiId), Buffer.from(c.apiHash), ...["RSale", "Linux", "0.1", "en", "", "en"].map((s) => Buffer.from(s))];
  const a: Arg[] = [Buffer.from(c.host), u32(c.port), u32(c.dc), c.key ?? z, ...cfg, u32(c.flood ?? 0), Buffer.from(c.session ?? ""), Buffer.from(c.sessKey ?? ""), u32(ops.length)];
  for (const o of ops) a.push(u32(o.op), o.a ?? z, o.b ?? z, o.c ?? z, o.d ?? z);
  return a;
}
export function parseApi(out: Buffer): OpRes[] {
  const r: OpRes[] = []; let p = 0;
  while (p + 16 <= out.length) {
    const status = Number(out.readBigInt64LE(p)), len = Number(out.readBigInt64LE(p + 8));
    r.push({ status, data: out.subarray(p + 16, p + 16 + len) }); p += 16 + ((len + 7) & ~7);
  }
  return r;
}
export async function apiRunAsync(c: ApiCfg, ops: Op[], timeout = 30000) {
  const x = await runAsync(90, apiArgs(c, ops), { timeout });
  return { status: x.status, err: x.err, res: parseApi(x.out) };
}
export function apiRun(c: ApiCfg, ops: Op[], timeout = 30000) {
  const x = run(90, apiArgs(c, ops), { timeout });
  return { status: x.status, err: x.err, res: parseApi(x.out) };
}
// ---- record parsing ----
export type Rec = { kind: number; w: bigint[]; raw: Buffer };
export function parseRecs(b: Buffer): Rec[] {
  const r: Rec[] = []; let p = 0;
  while (p + 16 <= b.length) {
    const tot = Number(b.readBigInt64LE(p)); if (tot < 16 || p + tot > b.length) break;
    const raw = b.subarray(p, p + tot); const w: bigint[] = [];
    for (let q = 16; q + 8 <= (tot < 16 ? 16 : tot); q += 8) w.push(raw.readBigInt64LE(q));
    r.push({ kind: Number(b.readBigInt64LE(p + 8)), w, raw }); p += tot;
  }
  return r;
}
export const recStr = (r: Rec, wordIdx: number): string | null => {
  const off = Number(r.w[wordIdx]), len = Number(r.w[wordIdx + 1]); if (!off) return null;
  return r.raw.subarray(off, off + len).toString("utf8");
};
// list ops: nrec | err | records
export function parseList(d: Buffer) { return { n: Number(d.readBigInt64LE(0)), err: Number(d.readBigInt64LE(8)), recs: parseRecs(d.subarray(16)) }; }
