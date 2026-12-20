#!/usr/bin/env bun
// LOCAL-ONLY real-DC check of the M3 API against a logged-in session (Saved Messages only; read-only elsewhere). Never logs names, texts, phones or keys:
// it prints counts, ids of its own test messages and pass/fail. Usage: bun scripts/real-check.ts [run_dir]   (api_id/api_hash from TG_API_ID/TG_API_HASH or ~/.config/tg-rl/api.env)
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { BIN, buildOnce, u32 } from "../tests/lib";
import { apiRunAsync, i64, parseList, type Op } from "../tests/api_lib";

let id = process.env.TG_API_ID, hash = process.env.TG_API_HASH;
const f = path.join(os.homedir(), ".config", "tg-rl", "api.env");
if ((!id || !hash) && existsSync(f)) for (const l of readFileSync(f, "utf8").split("\n")) { const m = /^\s*(TG_API_ID|TG_API_HASH)\s*=\s*(.*?)\s*$/.exec(l); if (m) { if (m[1] === "TG_API_ID") id = m[2]; else hash = m[2]; } }
if (!id || !hash) { console.error("missing TG_API_ID/TG_API_HASH"); process.exit(2); }
const dir = process.argv[2] || path.join(os.homedir(), ".cache", "tg-rl", "run");
const HOST: Record<number, string> = { 1: "149.154.175.53", 2: "149.154.167.50", 3: "149.154.175.100", 4: "149.154.167.91", 5: "91.108.56.130" };
if (!existsSync(BIN)) buildOnce();
const cfg = (dc: number) => ({ host: HOST[dc], port: 443, dc, apiId: Number(id), apiHash: hash!, session: path.join(dir, "tg.session"), sessKey: "", flood: 10 });
const call = async (ops: Op[], dc = 5) => { const r = await apiRunAsync(cfg(dc), ops, 90000); if (r.status !== 0) throw new Error("harness status " + r.status); return r.res; };
const rows: [string, boolean, string][] = [];
const chk = (name: string, ok: boolean, note = "") => { rows.push([name, ok, note]); console.log(`${ok ? "OK  " : "FAIL"} ${name}${note ? " — " + note : ""}`); };
const num = (b: Buffer, p = 0) => Number(b.readBigInt64LE(p));
const u32le = (...v: number[]) => { const b = Buffer.alloc(v.length * 4); v.forEach((x, i) => b.writeUInt32LE(x, i * 4)); return b; };

const self = (await call([{ op: 45 }]))[0].status; chk("session: self id loaded", self > 0);
const tag = `tg-rl M3 check ${Date.now()}`;
let r = await call([{ op: 1, a: i64(10), b: i64(0), c: i64(0), d: i64(0) }, { op: 37, a: i64(self) }, { op: 20 }, { op: 22 }]);
const dl = parseList(r[0].data); chk("get_dialogs", r[0].status > 0 && dl.recs.filter((x) => x.kind === 21).length > 0, `${dl.recs.filter((x) => x.kind === 21).length} dialogs, err=${dl.err}`);
chk("peer_info(self)", r[1].status >= 0, `status=${r[1].status}`);
chk("catch_up (getDifference)", r[2].status >= 0, `status=${r[2].status}`);
chk("update state persisted", r[3].data.length >= 48 && num(r[3].data, 0) !== 0, "pts=" + num(r[3].data, 0));

// contacts: the whole address book is one unbounded reply; a huge one exceeds the fixed receive buffers (TOO_BIG) by design -> informational
try { const c = await apiRunAsync(cfg(5), [{ op: 34 }], 25000); const st = c.res[0]?.status; chk("contacts (whole address book)", st !== undefined && st >= 0, `status=${st ?? "timeout"}`); } catch { chk("contacts", false, "error"); }

// text: send -> history -> edit -> react -> mark read
r = await call([{ op: 4, a: i64(self), b: Buffer.from(tag), c: i64(0), d: i64(0) }]);
const mid = r[0].status; chk("send_text (Saved Messages)", mid > 0, "id=" + mid);
r = await call([{ op: 2, a: i64(self), b: i64(0), c: i64(5), d: i64(0) }]);
let h = parseList(r[0].data); const m1 = h.recs.find((x) => x.kind === 1 && Number(x.w[1]) === mid);
chk("get_history shows the sent message", !!m1 && m1.raw.subarray(Number(m1.w[10]), Number(m1.w[10]) + Number(m1.w[11])).toString() === tag);
r = await call([{ op: 5, a: i64(self), b: i64(mid), c: Buffer.from(tag + " (edited)"), d: i64(0) }]);
chk("edit", r[0].status >= 0, `status=${r[0].status}`);
r = await call([{ op: 24, a: i64(self), b: u32le(mid), c: i64(1) }, { op: 8, a: i64(self), b: i64(mid), c: Buffer.from("👍") }, { op: 9, a: i64(self), b: i64(mid) }, { op: 3, a: i64(self), b: Buffer.from("tg-rl M3 check"), c: i64(5) }]);
const g = parseList(r[0].data); const mm = g.recs.find((x) => x.kind === 1);
chk("get_messages: edited text + edited flag", !!mm && (Number(mm!.w[4]) & 4) !== 0 && mm!.raw.subarray(Number(mm!.w[10]), Number(mm!.w[10]) + Number(mm!.w[11])).toString().endsWith("(edited)"));
{ const d = r[1].data, code = d.length >= 24 ? num(d, 0) : 0, msg = d.length >= 24 ? d.subarray(24, 24 + num(d, 16)).toString() : ""; chk("react (Saved Messages tag reactions need Premium: PREMIUM_ACCOUNT_REQUIRED counts as a reachable, correctly-encoded call)", r[1].status >= 0 || (code === 403 && msg === "PREMIUM_ACCOUNT_REQUIRED"), `status=${r[1].status} ${msg}`); }
   chk("mark_read", r[2].status >= 0, `status=${r[2].status}`);
let sOk = false, sSt = 0; for (let t = 0; t < 4 && !sOk; t++) { if (t) await Bun.sleep(2500); const q = await call([{ op: 3, a: i64(self), b: Buffer.from("tg-rl M3 check"), c: i64(0), d: i64(5) }]); sSt = q[0].status; sOk = sSt > 0 && parseList(q[0].data).recs.some((x) => x.kind === 1 && Number(x.w[1]) === mid); }
chk("search (index may lag: up to 4 tries)", sOk, `status=${sSt}`);

// media: upload 2 parts (one 1-byte-short, to prove sizes) -> sendMedia(file) -> download -> compare
const payload = Buffer.from("tg-rl real-DC media check\n" + "0123456789abcdef".repeat(64));
const fid = Math.floor(Date.now() / 1000);
const nm = "tgrl-check.txt", mime = "text/plain";
const d = Buffer.alloc(112); const set = (i: number, v: number) => d.writeBigInt64LE(BigInt(v), i * 8);
set(0, fid); set(1, 1); set(2, 0); set(3, 2); set(7, 0); set(8, 0); set(9, nm.length); set(10, nm.length); set(11, mime.length); set(12, nm.length + mime.length); set(13, 0);
r = await call([{ op: 31, a: i64(fid), b: i64(0), c: i64(1 << 1), d: payload }]); chk("upload part", r[0].status >= 0, `status=${r[0].status}`);
r = await call([{ op: 32, a: i64(self), b: d, c: Buffer.concat([Buffer.from(nm), Buffer.from(mime)]), d: i64(0) }]);
const fmid = r[0].status; chk("send_media (file → Saved Messages)", fmid > 0, "id=" + fmid);
r = await call([{ op: 24, a: i64(self), b: u32le(fmid), c: i64(1) }]);
const fm = parseList(r[0].data).recs.find((x) => x.kind === 1);
const loc = fm ? fm.raw.subarray(Number(fm.w[12]), Number(fm.w[12]) + Number(fm.w[13])) : Buffer.alloc(0);
chk("media message has a locator + size", loc.length > 24 && Number(fm!.w[14]) === payload.length, `locator ${loc.length} B, size ${fm ? Number(fm.w[14]) : -1}`);
if (loc.length > 24) {
  r = await call([{ op: 30, a: loc, b: i64(0), c: i64(65536) }]);
  const got = r[0].data.subarray(16, 16 + num(r[0].data, 0));
  chk("download (getFile) equals the upload", got.equals(payload), `${got.length} B`);
} else chk("download (getFile) equals the upload", false, "no locator");

// clean up the two test messages (own Saved Messages only)
r = await call([{ op: 6, a: i64(self), b: u32le(mid, fmid), c: i64(2), d: i64(1) }]);
chk("delete (cleanup)", r[0].status >= 0, `status=${r[0].status}`);
r = await call([{ op: 24, a: i64(self), b: u32le(mid, fmid), c: i64(2) }]);
const left = parseList(r[0].data).recs.filter((x) => x.kind === 1 && (Number(x.w[1]) === mid || Number(x.w[1]) === fmid)).length;
chk("deleted messages are gone", left === 0, `left=${left}`);
const bad = rows.filter((x) => !x[1]).length; console.log(`\n${rows.length - bad}/${rows.length} passed`); process.exit(bad ? 1 : 0);
