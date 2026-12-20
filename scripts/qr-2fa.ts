#!/usr/bin/env bun
// Finish a QR login that stopped with PASSWORD_NEEDED (account has 2FA): runs the SRP password check on the saved session.
// Usage: bun scripts/qr-2fa.ts <password_file> [run_dir] [dc]   (dc is auto-detected when omitted)   — the file (0600) holds only the password; it is read here and never printed, logged or copied.
// api_id/api_hash: TG_API_ID/TG_API_HASH or ~/.config/tg-rl/api.env (never printed).
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { BIN, buildOnce, runAsync, u32 } from "../tests/lib";

let id = process.env.TG_API_ID, hash = process.env.TG_API_HASH;
const f = path.join(os.homedir(), ".config", "tg-rl", "api.env");
if ((!id || !hash) && existsSync(f)) for (const l of readFileSync(f, "utf8").split("\n")) { const m = /^\s*(TG_API_ID|TG_API_HASH)\s*=\s*(.*?)\s*$/.exec(l); if (m) { if (m[1] === "TG_API_ID") id = m[2]; else hash = m[2]; } }
if (!id || !hash) { console.error("missing TG_API_ID/TG_API_HASH"); process.exit(2); }
const pwf = process.argv[2]; if (!pwf || !existsSync(pwf)) { console.error("usage: qr-2fa.ts <password_file> [run_dir]"); process.exit(2); }
if ((statSync(pwf).mode & 0o077) !== 0) { console.error("password file must be 0600"); process.exit(2); }
const dir = process.argv[3] || path.join(os.homedir(), ".cache", "tg-rl", "run");
const sess = path.join(dir, "tg.session"); if (!existsSync(sess)) { console.error("no session in run dir"); process.exit(2); }
if (!existsSync(BIN)) buildOnce();
const pw = readFileSync(pwf).toString("utf8").replace(/[\r\n]+$/, "");
const cfg = [u32(Number(id)), Buffer.from(hash), ...["RSale", "Linux", "0.1", "en", "", "en"].map((x) => Buffer.from(x))];
const HOST: Record<number, string> = { 1: "149.154.175.53", 2: "149.154.167.50", 3: "149.154.175.100", 4: "149.154.167.91", 5: "91.108.56.130" };
const i = (r: { out: Buffer }, p: number) => Number(r.out.readBigInt64LE(p));
const run = (dc: number, mode: number, pass: string) => runAsync(80, [Buffer.from(HOST[dc]), u32(443), u32(dc), Buffer.alloc(0), ...cfg, u32(30000), u32(10), u32(mode), Buffer.from(sess), Buffer.from(""), Buffer.from(pass)], { timeout: 90000 });
const msg = (r: { out: Buffer }) => /^[A-Z_0-9]+/.exec(r.out.subarray(64, 160).toString("latin1").replace(/[^\x20-\x7e]/g, ".").replace(/^[^A-Z]+/, ""))?.[0] ?? "";
// 1) which DC holds the authorization? The QR token is imported on the DC the server migrates to (not the first DC), so find the DC where the
//    read-only account.getPassword works (never counts as a password attempt).
let want = Number(process.argv[4] || 0);
if (!want) {
  const kb = i(await run(2, 6, ""), 96);
  for (let d = 1; d <= 5 && !want; d++) if ((kb >> d) & 1) { const p = await run(d, 5, ""); if (i(p, 16) === 0) want = d; }
}
if (!want) { console.log("no DC accepts the saved session (getPassword failed on every DC with a key)"); writeFileSync(path.join(dir, "result2fa.txt"), "status=-1 reason=no_dc\n", { mode: 0o600 }); process.exit(1); }
// 2) one password attempt on that DC
const r = await run(want, 4, pw);
const m = msg(r);
const line = `status=${r.status} dc=${want} password_step=${i(r, 16)} user_id_set=${i(r, 24) !== 0} home_dc=${i(r, 40)} rpc=${i(r, 56)} ${m}`;
console.log(line); writeFileSync(path.join(dir, "result2fa.txt"), line + "\n", { mode: 0o600 });
if (m === "PASSWORD_HASH_INVALID") console.error("wrong password (PASSWORD_HASH_INVALID): STOP, do not retry automatically");
