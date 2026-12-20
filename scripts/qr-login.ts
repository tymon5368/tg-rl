#!/usr/bin/env bun
// Interactive QR login against the real Telegram. Writes a PNG (0600) the owner scans with Telegram > Settings > Devices > Link Desktop Device.
// Usage: bun scripts/qr-login.ts [run_dir] [total_seconds]   (default run dir: ~/.cache/tg-rl/run, 600 s)
// api_id/api_hash: TG_API_ID/TG_API_HASH or ~/.config/tg-rl/api.env. Values are never printed. Prints statuses only.
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { BIN, buildOnce, runAsync, u32 } from "../tests/lib";

let id = process.env.TG_API_ID, hash = process.env.TG_API_HASH;
const f = path.join(os.homedir(), ".config", "tg-rl", "api.env");
if ((!id || !hash) && existsSync(f)) for (const l of readFileSync(f, "utf8").split("\n")) { const m = /^\s*(TG_API_ID|TG_API_HASH)\s*=\s*(.*?)\s*$/.exec(l); if (m) { if (m[1] === "TG_API_ID") id = m[2]; else hash = m[2]; } }
if (!id || !hash) { console.error("missing TG_API_ID/TG_API_HASH (env or ~/.config/tg-rl/api.env)"); process.exit(2); }

const dir = process.argv[2] || path.join(os.homedir(), ".cache", "tg-rl", "run");
const total = Number(process.argv[3] || 600);
mkdirSync(dir, { recursive: true, mode: 0o700 }); chmodSync(dir, 0o700);
if (!existsSync(BIN)) buildOnce();
const png = path.join(dir, "qr.png"), sess = path.join(dir, "tg.session");
const cfg = [u32(Number(id)), Buffer.from(hash), ...["RSale", "Linux", "0.1", "en", "", "en"].map((s) => Buffer.from(s))];
console.log(`QR_PNG=${png}`);
const r = await runAsync(80, [Buffer.from("149.154.167.50"), u32(443), u32(2), Buffer.alloc(0), ...cfg, u32(30000), u32(10), u32(2), Buffer.from(sess), Buffer.from(""), Buffer.from(png), u32(total * 1000), u32(2)], { timeout: (total + 60) * 1000 });
const i = (p: number) => Number(r.out.readBigInt64LE(p));
const name = i(0) === 3 ? "AUTHORIZED" : i(0) === 4 ? "PASSWORD_NEEDED" : `ERR ${i(0)}`;
const line = `status=${r.status} result=${name} user_id_set=${i(24) !== 0} home_dc=${i(40)} rpc=${i(56)} session=${existsSync(sess) ? "saved" : "none"}`;
console.log(line); writeFileSync(path.join(dir, "result.txt"), line + "\n", { mode: 0o600 });
