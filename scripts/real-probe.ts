#!/usr/bin/env bun
// Local-only real-DC probe against the run-dir session (api.env never printed). Usage: bun scripts/real-probe.ts [run_dir]
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildOnce } from "../tests/lib";
import { apiRunAsync, parseList } from "../tests/api_lib";
import { BIN } from "../tests/lib";
const f = path.join(os.homedir(), ".config", "tg-rl", "api.env"); let id = "", hash = "";
for (const l of readFileSync(f, "utf8").split("\n")) { const m = /^\s*(TG_API_ID|TG_API_HASH)\s*=\s*(.*?)\s*$/.exec(l); if (m) { if (m[1] === "TG_API_ID") id = m[2]; else hash = m[2]; } }
const dir = process.argv[2] || path.join(os.homedir(), ".cache", "tg-rl", "run");
if (!existsSync(BIN)) buildOnce();
const r = await apiRunAsync({ host: "149.154.167.50", port: 443, dc: 2, apiId: Number(id), apiHash: hash, session: path.join(dir, "tg.session"), sessKey: "", flood: 30000 }, [{ op: 1, a: Buffer.from(new BigInt64Array([5n]).buffer).reverse(), b: Buffer.alloc(8), c: Buffer.alloc(8), d: Buffer.alloc(8) }], 60000);
console.log("status", r.status, r.err.slice(0, 200));
for (const x of r.res) { console.log("op status", x.status, "len", x.data.length); if (x.status > 0) { const l = parseList(x.data); console.log("nrec", l.n, "err", l.err, "kinds", l.recs.map((q) => q.kind).join(",")); } else console.log(x.data.toString("hex").slice(0, 200)); }
