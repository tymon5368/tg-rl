#!/usr/bin/env bun
// Finish a QR login that stopped with PASSWORD_NEEDED (account has 2FA): runs the SRP password check on the saved session.
// Usage: bun scripts/qr-2fa.ts <password_file> [run_dir]   — the file (0600) holds only the password; it is read here and never printed, logged or copied.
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
const cfg = [u32(Number(id)), Buffer.from(hash), ...["RSale", "Linux", "0.1", "en", "", "en"].map((s) => Buffer.from(s))];
const r = await runAsync(80, [Buffer.from("149.154.167.50"), u32(443), u32(2), Buffer.alloc(0), ...cfg, u32(30000), u32(10), u32(4), Buffer.from(sess), Buffer.from(""), Buffer.from(pw)], { timeout: 90000 });
const i = (p: number) => Number(r.out.readBigInt64LE(p));
const line = `status=${r.status} password_step=${i(16)} user_id_set=${i(24) !== 0} home_dc=${i(40)} rpc=${i(56)}`;
console.log(line); writeFileSync(path.join(dir, "result2fa.txt"), line + "\n", { mode: 0o600 });
