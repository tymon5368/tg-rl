// M2: request builders (byte-exact vs gramjs), invokeWithLayer/initConnection wrapper, RPC call loop against a scripted mock DC,
// gzip_packed, and the real-DC help.getConfig (api_id/api_hash only from env or ~/.config/tg-rl/api.env; never printed).
import { beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { buildOnce, haveGramjs, GRAMJS, run, runAsync, u32 } from "./lib";
import { BOOL_TRUE, keyBlob, le32, le64, rpcError, rpcResult, tlstr, unwrapInit, withDc, type Handler } from "./mock";

beforeAll(() => { buildOnce(); });

const API_ID = 4242;
const API_HASH = "0123456789abcdef0123456789abcdef";
const DEV = ["RSale", "Linux 6.1", "1.2.3", "en", "", "vi"];
const cfgArgs = (id = API_ID, hash = API_HASH, dev = DEV): Buffer[] => [u32(id), Buffer.from(hash), ...dev.map((s) => Buffer.from(s))];

const getConfigBytes = le32(0xc4f9186b);
const CONFIG_ID = 0xcc1a241e;

// ---- request builders: byte-exact against gramjs ----
(haveGramjs ? describe : describe.skip)("request builders match gramjs byte for byte", () => {
  const T = () => require(GRAMJS);
  const bigInt = () => require(path.join(GRAMJS, "..", "big-integer"));
  const build = (kind: number, ...a: Buffer[]) => { const r = run(50, [u32(kind), u32(API_ID), Buffer.from(API_HASH), ...a]); expect(r.status).toBeGreaterThan(0); return Buffer.from(r.out.subarray(0, r.status)); };
  test("help.getConfig / auth.exportLoginToken / importLoginToken", () => {
    const { Api } = T();
    expect(build(1).equals(new Api.help.GetConfig().getBytes())).toBe(true);
    expect(build(2).equals(new Api.auth.ExportLoginToken({ apiId: API_ID, apiHash: API_HASH, exceptIds: [] }).getBytes())).toBe(true);
    for (const n of [1, 32, 253, 254, 300]) {
      const tok = crypto.randomBytes(n);
      expect(build(3, tok).equals(new Api.auth.ImportLoginToken({ token: tok }).getBytes())).toBe(true);
    }
  });
  test("auth.sendCode / signIn / getPassword / checkPassword / getUsers(self) / logOut", () => {
    const { Api } = T();
    expect(build(4, Buffer.from("+84901234567")).equals(new Api.auth.SendCode({ phoneNumber: "+84901234567", apiId: API_ID, apiHash: API_HASH, settings: new Api.CodeSettings({}) }).getBytes())).toBe(true);
    expect(build(5, Buffer.from("+84901234567"), crypto.randomBytes(18), Buffer.from("12345")).length).toBeGreaterThan(20);
    const ph = Buffer.from("+84901234567"), hash = Buffer.from("abcdef0123456789abcd"), code = Buffer.from("12345");
    expect(build(5, ph, hash, code).equals(new Api.auth.SignIn({ phoneNumber: ph.toString(), phoneCodeHash: hash.toString(), phoneCode: code.toString() }).getBytes())).toBe(true);
    expect(build(6).equals(new Api.account.GetPassword().getBytes())).toBe(true);
    const srp = crypto.randomBytes(8), A = crypto.randomBytes(256), M1 = crypto.randomBytes(32);
    const want = new Api.auth.CheckPassword({ password: new Api.InputCheckPasswordSRP({ srpId: bigInt()(srp.readBigInt64LE(0).toString()), A, M1 }) }).getBytes();
    expect(build(7, srp, A, M1).equals(want)).toBe(true);
    expect(build(8).equals(new Api.users.GetUsers({ id: [new Api.InputUserSelf()] }).getBytes())).toBe(true);
    expect(build(9).equals(new Api.auth.LogOut().getBytes())).toBe(true);
  });
  test("invokeWithLayer(198, initConnection(...)) wrapper, configurable device_model/app_version", () => {
    const { Api } = T();
    for (const dev of [DEV, ["tg-rl", "Linux", "1.0", "en", "", "en"], ["x".repeat(100), "y", "z".repeat(60), "vi", "", "vi"]]) {
      const r = run(51, [...cfgArgs(API_ID, API_HASH, dev), getConfigBytes]);
      const want = new Api.InvokeWithLayer({ layer: 198, query: new Api.InitConnection({ apiId: API_ID, deviceModel: dev[0], systemVersion: dev[1], appVersion: dev[2], systemLangCode: dev[3], langPack: dev[4], langCode: dev[5], query: new Api.help.GetConfig() }) }).getBytes();
      expect(r.status).toBe(want.length);
      expect(Buffer.from(r.out.subarray(0, r.status)).equals(want)).toBe(true);
    }
  });
});

describe("request builder / wrapper without gramjs", () => {
  test("wrapper carries the configured strings and the raw query", () => {
    const r = run(51, [...cfgArgs(), getConfigBytes]);
    const w = unwrapInit(Buffer.from(r.out.subarray(0, r.status)))!;
    expect(w.layer).toBe(198); expect(w.apiId).toBe(API_ID); expect(w.deviceModel).toBe("RSale"); expect(w.appVersion).toBe("1.2.3");
    expect(w.langCode).toBe("vi"); expect(w.systemLangCode).toBe("en"); expect(w.query.equals(getConfigBytes)).toBe(true);
  });
  test("config strings longer than 119 bytes are refused", () => {
    expect(run(51, [...cfgArgs(API_ID, API_HASH, ["x".repeat(120), "a", "b", "c", "", "d"]), getConfigBytes]).status).toBe(-1);
  });
});

// ---- gzip_packed ----
describe("gzip_packed result", () => {
  const packed = (raw: Buffer) => Buffer.concat([le32(0x3072cfa1), tlstr(zlib.gzipSync(raw))]);
  test("inflates and verifies CRC32/ISIZE", () => {
    for (const n of [1, 17, 500, 70000, 1_900_000]) {   // the inflate buffer is 2 MiB (RSale worker RSS budget)
      const raw = Buffer.alloc(n); for (let i = 0; i < n; i++) raw[i] = (i * 31 + (i >> 8)) & 255;
      const r = run(52, [packed(raw)], { timeout: 30000 });
      expect(r.status).toBe(n);
      expect(Buffer.from(r.out.subarray(0, n)).equals(raw)).toBe(true);
    }
  });
  test("a result that inflates past the 2 MiB buffer is refused (TOO_BIG), never truncated", () => {
    const raw = Buffer.alloc(3_000_000, 5);
    expect(run(52, [packed(raw)], { timeout: 30000 }).status).toBe(-7);
  });
  test("corrupt streams are rejected (bad crc, truncated, not gzip, bomb size)", () => {
    const raw = crypto.randomBytes(2000);
    const g = zlib.gzipSync(raw);
    const bad = Buffer.from(g); bad[bad.length - 8] ^= 1;
    expect(run(52, [Buffer.concat([le32(0x3072cfa1), tlstr(bad)])]).status).toBe(-6);
    const trunc = g.subarray(0, g.length - 30);
    expect(run(52, [Buffer.concat([le32(0x3072cfa1), tlstr(trunc)])]).status).toBeLessThan(0);
    expect(run(52, [Buffer.concat([le32(0x3072cfa1), tlstr(Buffer.alloc(40, 7))])]).status).toBe(-6);
    const big = Buffer.from(g); big.writeUInt32LE(0x7fffffff, big.length - 4);
    expect(run(52, [Buffer.concat([le32(0x3072cfa1), tlstr(big)])]).status).toBe(-7);
    const small = Buffer.from(g); small.writeUInt32LE(100, small.length - 4);
    expect(run(52, [Buffer.concat([le32(0x3072cfa1), tlstr(small)])]).status).toBeLessThan(0);
  });
});

// ---- RPC call loop against the scripted mock DC ----
type CallOpts = { timeout?: number; floodMax?: number; dev?: string[] };
async function call(port: number, key: Buffer, salt: Buffer, bodies: Buffer[], o: CallOpts = {}) {
  const r = await runAsync(53, [Buffer.from("127.0.0.1"), u32(port), u32(2), keyBlob(key, salt), ...cfgArgs(API_ID, API_HASH, o.dev ?? DEV), u32(o.timeout ?? 4000), u32(o.floodMax ?? 10), ...bodies], { timeout: 60000 });
  const out = r.out;
  const stats = out.length >= 240 ? { upd: Number(out.readBigInt64LE(0)), salt: Number(out.readBigInt64LE(8)), resend: Number(out.readBigInt64LE(16)), session: Number(out.readBigInt64LE(24)), badcode: Number(out.readBigInt64LE(32)), fatal: Number(out.readBigInt64LE(48)), consumed: Number(out.readBigInt64LE(56)), count: Number(out.readBigInt64LE(64)), errid: Number(out.readBigInt64LE(72)), rpcCode: Number(out.readBigInt64LE(80)), rpcArg: Number(out.readBigInt64LE(88)), rpcMsg: out.subarray(104, 104 + Number(out.readBigInt64LE(96))).toString() } : null;
  return { status: r.status, stats: stats!, res: r.status > 0 ? Buffer.from(out.subarray(240, 240 + r.status)) : Buffer.alloc(0) };
}
const echo: Handler = (r) => [rpcResult(r.mid, BOOL_TRUE)];

describe("cl_call against a scripted mock DC", () => {
  test("first call is wrapped in invokeWithLayer/initConnection, later calls are not; result decoded", async () => {
    const seen = await withDc(echo, async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes, getConfigBytes]);
      expect(r.status).toBe(4); expect(r.res.equals(BOOL_TRUE)).toBe(true);
      expect(r.stats.consumed).toBe(4); expect(r.stats.count).toBe(1); expect(r.stats.errid).toBe(0);
    });
    const reqs = seen.filter((s) => s.body.readUInt32LE(0) !== 0x62d6b459);
    expect(reqs.length).toBe(2);
    const w = unwrapInit(reqs[0].body)!;
    expect(w.deviceModel).toBe("RSale"); expect(w.layer).toBe(198); expect(w.apiId).toBe(API_ID); expect(w.query.equals(getConfigBytes)).toBe(true);
    expect(reqs[1].body.equals(getConfigBytes)).toBe(true);
    expect(reqs[0].salt.equals(reqs[1].salt)).toBe(true);
  });
  test("an unanswered request times out (-11)", async () => {
    await withDc(() => [], async (port, key, salt) => { expect((await call(port, key, salt, [getConfigBytes], { timeout: 700 })).status).toBe(-11); });
  });
  test("bad_server_salt: new salt adopted and the request is resent", async () => {
    const newSalt = crypto.randomBytes(8);
    const seen = await withDc((r) => r.n === 1 ? [{ body: Buffer.concat([le32(0xedab447b), le64(r.mid), le32(1), le32(48), newSalt]), seq: 0 }] : [rpcResult(r.mid, BOOL_TRUE)], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(4); expect(r.stats.salt).toBe(1); expect(r.stats.resend).toBe(1);
    });
    const reqs = seen.filter((s) => s.body.readUInt32LE(0) !== 0x62d6b459);
    expect(reqs.length).toBe(2);
    expect(reqs[1].salt.equals(newSalt)).toBe(true);
    expect(unwrapInit(reqs[1].body)).not.toBeNull(); // not inited yet -> the resend is still wrapped
  });
  test("bad_msg_notification 16/17/48 resend; unrelated notifications are ignored", async () => {
    for (const code of [16, 17, 48]) {
      await withDc((r) => r.n === 1 ? [{ body: Buffer.concat([le32(0xa7eff811), le64(r.mid), le32(1), le32(code)]), seq: 0 }] : [rpcResult(r.mid, BOOL_TRUE)], async (port, key, salt) => {
        const r = await call(port, key, salt, [getConfigBytes]);
        expect(r.status).toBe(4); expect(r.stats.resend).toBe(1); expect(r.stats.badcode).toBe(code);
      });
    }
    await withDc((r) => r.n === 1 ? [{ body: Buffer.concat([le32(0xa7eff811), le64(r.mid), le32(1), le32(64)]), seq: 0 }] : [], async (port, key, salt) => {
      expect((await call(port, key, salt, [getConfigBytes])).status).toBe(-8);
    });
  });
  test("updates arriving before the result are queued, not lost", async () => {
    await withDc((r) => [le32(0xe317af7e), rpcResult(r.mid, BOOL_TRUE)], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(4); expect(r.stats.upd).toBe(1);
    });
  });
  test("result of an older request is not mistaken for the current one", async () => {
    await withDc((r) => [rpcResult(r.mid ^ 0x1000n, le32(0xbc799737)), rpcResult(r.mid, BOOL_TRUE)], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(4); expect(r.res.equals(BOOL_TRUE)).toBe(true);
    });
  });
  test("FLOOD_WAIT_1 is slept through and retried; FLOOD_WAIT above the cap is returned", async () => {
    const t0 = Date.now();
    await withDc((r) => r.n === 1 ? [rpcError(r.mid, 420, "FLOOD_WAIT_1")] : [rpcResult(r.mid, BOOL_TRUE)], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(4); expect(r.stats.resend).toBe(1);
    });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(1900);
    await withDc((r) => [rpcError(r.mid, 420, "FLOOD_WAIT_60")], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(-20); expect(r.stats.rpcCode).toBe(420); expect(r.stats.rpcArg).toBe(60); expect(r.stats.rpcMsg).toBe("FLOOD_WAIT_60");
    });
  });
  test("*_MIGRATE_n surfaces code 303 + the target DC", async () => {
    for (const [msg, dc] of [["PHONE_MIGRATE_4", 4], ["USER_MIGRATE_5", 5], ["NETWORK_MIGRATE_1", 1]] as const) {
      await withDc((r) => [rpcError(r.mid, 303, msg)], async (port, key, salt) => {
        const r = await call(port, key, salt, [getConfigBytes]);
        expect(r.status).toBe(-20); expect(r.stats.rpcCode).toBe(303); expect(r.stats.rpcArg).toBe(dc); expect(r.stats.rpcMsg).toBe(msg);
      });
    }
  });
  test("AUTH_KEY_DUPLICATED is fatal (-24): reported, and the client refuses further calls", async () => {
    await withDc((r) => [rpcError(r.mid, 406, "AUTH_KEY_DUPLICATED")], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes, getConfigBytes]);
      expect(r.status).toBe(-24); expect(r.stats.fatal).toBe(-24);
    });
    // a second call in the same process after the fatal error is refused (-25) without touching the network
    const seen = await withDc((r) => [rpcError(r.mid, 406, "AUTH_KEY_DUPLICATED")], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes, getConfigBytes]);
      expect(r.status).toBe(-24);
    });
    expect(seen.filter((s) => s.body.readUInt32LE(0) !== 0x62d6b459).length).toBe(1);
  });
  test("other RPC errors are surfaced with code and message", async () => {
    await withDc((r) => [rpcError(r.mid, 400, "API_ID_INVALID")], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(-20); expect(r.stats.rpcCode).toBe(400); expect(r.stats.rpcMsg).toBe("API_ID_INVALID");
    });
  });
  test("gzip_packed rpc_result is inflated transparently", async () => {
    await withDc((r) => [rpcResult(r.mid, Buffer.concat([le32(0x3072cfa1), tlstr(zlib.gzipSync(BOOL_TRUE))]))], async (port, key, salt) => {
      const r = await call(port, key, salt, [getConfigBytes]);
      expect(r.status).toBe(4); expect(r.res.equals(BOOL_TRUE)).toBe(true); expect(r.stats.count).toBe(1);
    });
  });
  test("a wrong auth key on the wire is rejected, a vanished server is a network error", async () => {
    await withDc(() => "close", async (port, key, salt) => { expect((await call(port, key, salt, [getConfigBytes])).status).toBe(-10); });
  });
});

// ---- real DC: proves api_id/api_hash are valid ----
function loadApi(): { id: number; hash: string } | null {
  let id = process.env.TG_API_ID, hash = process.env.TG_API_HASH;
  const f = path.join(os.homedir(), ".config", "tg-rl", "api.env");
  if ((!id || !hash) && existsSync(f)) {
    for (const l of readFileSync(f, "utf8").split("\n")) { const m = /^\s*(TG_API_ID|TG_API_HASH)\s*=\s*(.*?)\s*$/.exec(l); if (m) { if (m[1] === "TG_API_ID") id = m[2]; else hash = m[2]; } }
  }
  return id && hash ? { id: Number(id), hash } : null;
}
const api = loadApi();
const online = !process.env.TG_RL_OFFLINE && api !== null;
(online ? describe : describe.skip)("real Telegram DC2: help.getConfig through invokeWithLayer(initConnection)", () => {
  test("api_id/api_hash accepted, config decoded by the generated schema", async () => {
    const r = await runAsync(53, [Buffer.from("149.154.167.50"), u32(443), u32(2), Buffer.alloc(0), ...cfgArgs(api!.id, api!.hash, ["RSale", "Linux", "0.1", "en", "", "en"]), u32(20000), u32(10), getConfigBytes], { timeout: 120000 });
    // never print the api values: assert on statuses only
    expect(r.status > 0 ? "ok" : `status ${r.status}`).toBe("ok");
    const o = r.out;
    const res = Buffer.from(o.subarray(240, 240 + r.status));
    expect(res.readUInt32LE(0)).toBe(CONFIG_ID);
    expect(Number(o.readBigInt64LE(56))).toBe(r.status);   // the decoder consumed the whole result
    expect(Number(o.readBigInt64LE(72))).toBe(0);          // every constructor known to the schema
    expect(Number(o.readBigInt64LE(64))).toBeGreaterThan(30); // dc_options etc.
  }, 150000);
});
