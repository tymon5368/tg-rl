// Shared test helpers: drive the tg_harness native binary over stdin/stdout (TLV args -> i64 LE status + payload).
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { existsSync } from "node:fs";

export const REPO_ROOT = path.resolve(import.meta.dir, "..");
export const OUT_DIR = process.env.TG_RL_OUT || path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "tg-rl");
export const BIN = path.join(OUT_DIR, "tg_harness");

export function buildOnce(): string {
  const r = spawnSync(path.join(REPO_ROOT, "scripts", "build.sh"), [], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, TG_RL_OUT: OUT_DIR }, timeout: 240000 });
  const log = (r.stdout || "") + (r.stderr || "");
  if (r.status !== 0) throw new Error("build.sh failed:\n" + log);
  return log;
}

export type Arg = Buffer | string; // string = hex
export function run(cmd: number, args: Arg[], opts: { timeout?: number; env?: Record<string, string> } = {}) {
  const parts: Buffer[] = [];
  for (const a of args) {
    const b = typeof a === "string" ? Buffer.from(a, "hex") : a;
    const l = Buffer.alloc(4); l.writeUInt32BE(b.length); parts.push(l, b);
  }
  const r = spawnSync(BIN, [String(cmd)], { input: Buffer.concat(parts), maxBuffer: 1 << 28, timeout: opts.timeout ?? 20000, env: { ...process.env, ...(opts.env ?? {}) } });
  const o = r.stdout;
  if (!o || o.length < 8) return { status: -12345, out: Buffer.alloc(0), code: r.status, err: "TIMEOUT/empty: " + (r.stderr?.toString() ?? "") };
  return { status: Number(o.readBigInt64LE(0)), out: o.subarray(8), code: r.status, err: r.stderr.toString() };
}
export const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
export const GRAMJS = process.env.TG_RL_GRAMJS || "/tmp/tgref/full/node_modules/telegram";
export const haveGramjs = existsSync(path.join(GRAMJS, "index.js"));

// async variant (keeps the bun event loop free so a mock TCP server can answer while the harness runs)
export async function runAsync(cmd: number, args: Arg[], opts: { timeout?: number } = {}) {
  const parts: Buffer[] = [];
  for (const a of args) { const b = typeof a === "string" ? Buffer.from(a, "hex") : a; const l = Buffer.alloc(4); l.writeUInt32BE(b.length); parts.push(l, b); }
  const p = Bun.spawn([BIN, String(cmd)], { stdin: new Blob([Buffer.concat(parts)]), stdout: "pipe", stderr: "pipe" });
  const timer = setTimeout(() => p.kill(), opts.timeout ?? 30000);
  const [o, e] = await Promise.all([new Response(p.stdout).arrayBuffer(), new Response(p.stderr).text()]);
  await p.exited; clearTimeout(timer);
  const buf = Buffer.from(o);
  if (buf.length < 8) return { status: -12345, out: Buffer.alloc(0), err: "TIMEOUT/empty: " + e };
  return { status: Number(buf.readBigInt64LE(0)), out: buf.subarray(8), err: e };
}
export function igeRef(enc: boolean, key: Buffer, iv: Buffer, data: Buffer): Buffer {
  const crypto = require("node:crypto");
  const ecb = (en: boolean, b: Buffer) => { const c = en ? crypto.createCipheriv("aes-256-ecb", key, null) : crypto.createDecipheriv("aes-256-ecb", key, null); c.setAutoPadding(false); return Buffer.concat([c.update(b), c.final()]); };
  const out = Buffer.alloc(data.length);
  let c0 = Buffer.from(iv.subarray(0, 16)), m0 = Buffer.from(iv.subarray(16, 32));
  for (let i = 0; i < data.length; i += 16) {
    const blk = data.subarray(i, i + 16);
    if (enc) { const x = Buffer.alloc(16); for (let j = 0; j < 16; j++) x[j] = blk[j] ^ c0[j]; const e = ecb(true, x); for (let j = 0; j < 16; j++) e[j] ^= m0[j]; e.copy(out, i); c0 = Buffer.from(e); m0 = Buffer.from(blk); }
    else { const x = Buffer.alloc(16); for (let j = 0; j < 16; j++) x[j] = blk[j] ^ m0[j]; const d = ecb(false, x); for (let j = 0; j < 16; j++) d[j] ^= c0[j]; d.copy(out, i); m0 = Buffer.from(d); c0 = Buffer.from(blk); }
  }
  return out;
}
