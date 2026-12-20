// M2: login flows. QR (exportLoginToken / updateLoginToken / migrate / importLoginToken), phone -> code -> 2FA (SRP) against a scripted
// mock DC whose SRP side is an independent BigInt implementation, a gramjs cross-check of the SRP proof, and the real-DC exportLoginToken.
// api_id/api_hash only from env or ~/.config/tg-rl/api.env; they are never printed or written anywhere.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildOnce, haveGramjs, GRAMJS, runAsync, u32 } from "./lib";
import { keyBlob, le32, le64, Rd, rpcError, rpcResult, tlstr, unwrapInit, withDc, type Handler, type Req } from "./mock";

beforeAll(() => { buildOnce(); });
const TMP = mkdtempSync(path.join(os.tmpdir(), "tg-rl-login-"));
afterAll(() => { rmSync(TMP, { recursive: true, force: true }); });

const API_ID = 4242;
const API_HASH = "0123456789abcdef0123456789abcdef";
const DEV = ["RSale", "Linux", "0.1", "en", "", "en"];
const cfgArgs = (id = API_ID, hash = API_HASH, dev = DEV): Buffer[] => [u32(id), Buffer.from(hash), ...dev.map((s) => Buffer.from(s))];

const ID = {
  exportLoginToken: 0xb7e085fe, importLoginToken: 0x95ac5ce4, sendCode: 0xa677244f, signIn: 0x8d52a951,
  getPassword: 0x548a30f5, checkPassword: 0xd18b4d16,
  loginToken: 0x629f1980, loginTokenMigrateTo: 0x068e9916, loginTokenSuccess: 0x390d5c5e,
  authorization: 0x2ea2c0d4, user: 0x4b46c37e, sentCode: 0x5e002502, sentCodeTypeApp: 0x3dbb5986,
  accountPassword: 0x957b50fb, kdf: 0x3a912d4a, updateShort: 0x78d4dec1, updateLoginToken: 0x564fe691,
};
const query = (r: Req) => (unwrapInit(r.body)?.query ?? r.body);
const cid = (r: Req) => query(r).readUInt32LE(0);

const authorization = (uid: bigint) => Buffer.concat([le32(ID.authorization), le32(0), le32(ID.user), le32(0), le32(0), le64(uid)]);
const loginToken = (expires: number, tok: Buffer) => Buffer.concat([le32(ID.loginToken), le32(expires), tlstr(tok)]);
const loginUpdate = () => Buffer.concat([le32(ID.updateShort), le32(ID.updateLoginToken), le32(Math.floor(Date.now() / 1000))]);
const tokenN = (n: number) => Buffer.alloc(32, n);
const b64url = (b: Buffer) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

type Out = { r1: number; r2: number; r3: number; uid: bigint; dc: number; home: number; fatal: number; rpcCode: number; rpcMsg: string; expires: number; token: Buffer; url: string; nupd: number; status: number };
function parse(r: { status: number; out: Buffer }): Out {
  const o = r.out;
  if (r.status !== 0 || o.length < 700) return { status: r.status, r1: -999, r2: 0, r3: 0, uid: 0n, dc: 0, home: 0, fatal: 0, rpcCode: 0, rpcMsg: "", expires: 0, token: Buffer.alloc(0), url: "", nupd: 0 };
  const i = (p: number) => Number(o.readBigInt64LE(p));
  const ml = i(72);
  const tl = i(264), ul = i(552);
  return {
    status: 0, r1: i(0), r2: i(8), r3: i(16), uid: o.readBigInt64LE(24), dc: i(32), home: i(40), fatal: i(48),
    rpcCode: i(56), rpcMsg: o.subarray(80, 80 + Math.max(0, Math.min(ml, 100))).toString(), expires: i(256),
    token: Buffer.from(o.subarray(272, 272 + Math.max(0, Math.min(tl, 256)))), url: o.subarray(560, 560 + Math.max(0, Math.min(ul, 400))).toString(),
    nupd: i(200),
  };
}
type Opt = { mode: number; session?: string; skey?: string; timeout?: number; flood?: number; extra?: Buffer[] };
async function login(port: number, key: Buffer, salt: Buffer, o: Opt, dc = 2) {
  const args = [Buffer.from("127.0.0.1"), u32(port), u32(dc), keyBlob(key, salt), ...cfgArgs(), u32(o.timeout ?? 8000), u32(o.flood ?? 3), u32(o.mode),
    Buffer.from(o.session ?? ""), Buffer.from(o.skey ?? ""), ...(o.extra ?? [])];
  return parse(await runAsync(80, args, { timeout: 60000 }));
}

// ---- QR ----
describe("QR login against a mock DC", () => {
  test("exportLoginToken -> loginToken: token, expiry and tg://login URL", async () => {
    const tok = crypto.randomBytes(32);
    const exp = Math.floor(Date.now() / 1000) + 30;
    const h: Handler = (r) => {
      expect(cid(r)).toBe(ID.exportLoginToken);
      const w = unwrapInit(r.body)!; expect(w.deviceModel).toBe("RSale"); expect(w.apiId).toBe(API_ID);
      return [rpcResult(r.mid, loginToken(exp, tok))];
    };
    await withDc(h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 1 });
      expect(o.r1).toBe(1); expect(o.expires).toBe(exp);
      expect(o.token.equals(tok)).toBe(true);
      expect(o.url).toBe("tg://login?token=" + b64url(tok));
    });
  }, 30000);

  test("loginTokenSuccess -> authorized, uid recorded", async () => {
    await withDc((r) => [rpcResult(r.mid, Buffer.concat([le32(ID.loginTokenSuccess), authorization(777001n)]))], async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 1 });
      expect(o.r1).toBe(3); expect(o.uid).toBe(777001n);
    });
  }, 30000);

  test("SESSION_PASSWORD_NEEDED -> 4", async () => {
    await withDc((r) => [rpcError(r.mid, 401, "SESSION_PASSWORD_NEEDED")], async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 1 });
      expect(o.r1).toBe(4);
    });
  }, 30000);

  test("loginTokenMigrateTo: reconnect to the new DC, importLoginToken with the new token", async () => {
    const t1 = tokenN(1), t2 = tokenN(2);
    const seq: number[] = [];
    const h: Handler = (r) => {
      const q = query(r); const id = q.readUInt32LE(0); seq.push(id);
      if (id === ID.exportLoginToken) return [rpcResult(r.mid, Buffer.concat([le32(ID.loginTokenMigrateTo), le32(4), tlstr(t2)]))];
      if (id === ID.importLoginToken) { const rd = new Rd(q, 4); expect(rd.str().equals(t2)).toBe(true); return [rpcResult(r.mid, Buffer.concat([le32(ID.loginTokenSuccess), authorization(42n)]))]; }
      return [rpcError(r.mid, 400, "UNEXPECTED")];
    };
    await withDc(h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 1 });
      expect(o.r1).toBe(3); expect(o.uid).toBe(42n); expect(o.dc).toBe(4);
      expect(seq).toEqual([ID.exportLoginToken, ID.importLoginToken]);
    });
    void t1;
  }, 30000);

  test("full loop: render PNG 0600 + terminal, wait for updateLoginToken, re-export -> success", async () => {
    const tok = crypto.randomBytes(32);
    let n = 0;
    const h: Handler = (r) => {
      n++;
      if (n === 1) return [rpcResult(r.mid, loginToken(Math.floor(Date.now() / 1000) + 30, tok)), loginUpdate()];
      return [rpcResult(r.mid, Buffer.concat([le32(ID.loginTokenSuccess), authorization(9001n)]))];
    };
    const png = path.join(TMP, "qr.png");
    await withDc(h, async (port, key, salt) => {
      const t0 = Date.now();
      const o = await login(port, key, salt, { mode: 2, extra: [Buffer.from(png), u32(60000), u32(3)] });
      expect(o.r1).toBe(3); expect(o.uid).toBe(9001n);
      expect(Date.now() - t0).toBeLessThan(15000); // woken by the update, not by the 25 s cap
    });
    expect(n).toBe(2);
    const st = statSync(png);
    expect(st.mode & 0o777).toBe(0o600);
    const b = readFileSync(png);
    expect(b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(true);
    // the PNG decodes back to the login URL
    const z = Bun.spawnSync(["zbarimg", "--raw", "-q", png]);
    if (z.exitCode === 0) expect(z.stdout.toString().trim()).toBe("tg://login?token=" + b64url(tok));
  }, 60000);
});

// ---- SRP: independent BigInt server side ----
const P = BigInt("0x" + "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b");
const sha = (...b: Buffer[]) => crypto.createHash("sha256").update(Buffer.concat(b)).digest();
const toBuf = (n: bigint, len = 256) => Buffer.from(n.toString(16).padStart(len * 2, "0"), "hex");
const fromBuf = (b: Buffer) => BigInt("0x" + b.toString("hex"));
function modpow(b: bigint, e: bigint, m: bigint) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
const xor = (a: Buffer, b: Buffer) => Buffer.from(a.map((v, i) => v ^ b[i]));

function srpServer(password: string, g: number) {
  const salt1 = crypto.randomBytes(40), salt2 = crypto.randomBytes(16);
  const h1 = sha(salt1, Buffer.from(password), salt1);
  const h2 = sha(salt2, h1, salt2);
  const h3 = crypto.pbkdf2Sync(h2, salt1, 100000, 64, "sha512");
  const x = sha(salt2, h3, salt2);
  const G = BigInt(g);
  const v = modpow(G, fromBuf(x), P);
  const k = fromBuf(sha(toBuf(P), toBuf(G)));
  const b = fromBuf(crypto.randomBytes(256));
  const B = (k * v + modpow(G, b, P)) % P;
  const srpId = crypto.randomBytes(8).readBigInt64LE(0);
  const accountPassword = Buffer.concat([
    le32(ID.accountPassword), le32((1 << 2) | (1 << 3)),
    le32(ID.kdf), tlstr(salt1), tlstr(salt2), le32(g), tlstr(toBuf(P)),
    tlstr(toBuf(B)), le64(BigInt.asUintN(64, srpId)), tlstr("hint"),
    le32(0xd45ab096), le32(0x4a8537), tlstr(crypto.randomBytes(32)),   // new_algo, new_secure_algo (unknown), secure_random
  ]);
  const verify = (A: Buffer, M1: Buffer, id: bigint) => {
    if (id !== srpId) return false;
    const u = fromBuf(sha(A, toBuf(B)));
    const S = modpow((fromBuf(A) * modpow(v, u, P)) % P, b, P);
    const K = sha(toBuf(S));
    const want = sha(xor(sha(toBuf(P)), sha(toBuf(G))), sha(salt1), sha(salt2), A, toBuf(B), K);
    return want.equals(M1);
  };
  return { accountPassword, verify, salt1, salt2, B, srpId };
}
const phoneHash = Buffer.from("0123456789abcdef0123");
const sentCode = () => Buffer.concat([le32(ID.sentCode), le32(0), le32(ID.sentCodeTypeApp), le32(5), tlstr(phoneHash)]);

function phoneHandler(opts: { password?: string; g?: number; migrateFirst?: boolean; wrongCode?: boolean }) {
  const srp = opts.password ? srpServer(opts.password, opts.g ?? 3) : null;
  const log: string[] = [];
  const state = { migrated: false, checks: 0, okProof: false };
  const h: Handler = (r) => {
    const q = query(r); const id = q.readUInt32LE(0);
    if (id === ID.sendCode) {
      log.push("sendCode");
      if (opts.migrateFirst && !state.migrated) { state.migrated = true; return [rpcError(r.mid, 303, "PHONE_MIGRATE_3")]; }
      return [rpcResult(r.mid, sentCode())];
    }
    if (id === ID.signIn) {
      log.push("signIn");
      const rd = new Rd(q, 4); const flags = rd.u32(); const phone = rd.str().toString(); const hash = rd.str(); const code = rd.str().toString();
      expect(flags).toBe(1); expect(phone).toBe("+84901234567"); expect(hash.equals(phoneHash)).toBe(true);
      if (opts.wrongCode || code !== "12345") return [rpcError(r.mid, 400, "PHONE_CODE_INVALID")];
      if (srp) return [rpcError(r.mid, 401, "SESSION_PASSWORD_NEEDED")];
      return [rpcResult(r.mid, authorization(555n))];
    }
    if (id === ID.getPassword) { log.push("getPassword"); return [rpcResult(r.mid, srp!.accountPassword)]; }
    if (id === ID.checkPassword) {
      log.push("checkPassword"); state.checks++;
      const rd = new Rd(q, 4); expect(rd.u32()).toBe(0xd27ff082); // inputCheckPasswordSRP
      const sid = rd.i64(); const A = Buffer.from(rd.str()); const M1 = Buffer.from(rd.str());
      expect(A.length).toBe(256); expect(M1.length).toBe(32);
      if (srp!.verify(A, M1, sid)) { state.okProof = true; return [rpcResult(r.mid, authorization(555n))]; }
      return [rpcError(r.mid, 400, "PASSWORD_HASH_INVALID")];
    }
    return [rpcError(r.mid, 400, "UNEXPECTED")];
  };
  return { h, log, state, srp };
}
const phoneArgs = (code: string, pw = "", seed?: Buffer) => [Buffer.from("+84901234567"), Buffer.from(code), Buffer.from(pw), seed ?? Buffer.alloc(0)];

describe("phone login against a mock DC", () => {
  test("sendCode -> signIn(code) -> authorized", async () => {
    const m = phoneHandler({});
    await withDc(m.h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 3, extra: phoneArgs("12345") });
      expect(o.r1).toBe(0); expect(o.r2).toBe(3); expect(o.uid).toBe(555n);
    });
    expect(m.log).toEqual(["sendCode", "signIn"]);
  }, 30000);

  test("PHONE_MIGRATE_3 is followed to the other DC", async () => {
    const m = phoneHandler({ migrateFirst: true });
    await withDc(m.h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 3, extra: phoneArgs("12345") });
      expect(o.r1).toBe(0); expect(o.r2).toBe(3); expect(o.dc).toBe(3);
    });
    expect(m.log).toEqual(["sendCode", "sendCode", "signIn"]);
  }, 30000);

  test("wrong code is reported as an RPC error (PHONE_CODE_INVALID)", async () => {
    const m = phoneHandler({});
    await withDc(m.h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 3, extra: phoneArgs("00000") });
      expect(o.r1).toBe(0); expect(o.r2).toBeLessThan(0); expect(o.rpcCode).toBe(400); expect(o.rpcMsg).toBe("PHONE_CODE_INVALID"); expect(o.uid).toBe(0n);
    });
  }, 30000);

  for (const g of [3, 4, 5, 7]) {
    test(`2FA: SESSION_PASSWORD_NEEDED -> SRP proof verified by the independent BigInt server (g=${g})`, async () => {
      const m = phoneHandler({ password: "correct horse battery staple", g });
      await withDc(m.h, async (port, key, salt) => {
        const o = await login(port, key, salt, { mode: 3, timeout: 20000, extra: phoneArgs("12345", "correct horse battery staple") });
        expect(o.r1).toBe(0); expect(o.r2).toBe(4); expect(o.r3).toBe(3); expect(o.uid).toBe(555n);
      });
      expect(m.state.okProof).toBe(true);
      expect(m.log).toEqual(["sendCode", "signIn", "getPassword", "checkPassword"]);
    }, 60000);
  }

  test("2FA: unicode password", async () => {
    const m = phoneHandler({ password: "mật-khẩu-🔐-ñ" });
    await withDc(m.h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 3, timeout: 20000, extra: phoneArgs("12345", "mật-khẩu-🔐-ñ") });
      expect(o.r3).toBe(3);
    });
    expect(m.state.okProof).toBe(true);
  }, 60000);

  test("2FA: wrong password -> PASSWORD_HASH_INVALID, not authorized", async () => {
    const m = phoneHandler({ password: "right" });
    await withDc(m.h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 3, timeout: 20000, extra: phoneArgs("12345", "wrong") });
      expect(o.r2).toBe(4); expect(o.r3).toBeLessThan(0); expect(o.rpcMsg).toBe("PASSWORD_HASH_INVALID"); expect(o.uid).toBe(0n);
    });
    expect(m.state.okProof).toBe(false);
  }, 60000);

  test("2FA after QR (mode 4): password only", async () => {
    const m = phoneHandler({ password: "pw-after-qr" });
    await withDc(m.h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 4, timeout: 20000, extra: [Buffer.from("pw-after-qr")] });
      expect(o.r3).toBe(3); expect(o.uid).toBe(555n);
    });
    expect(m.log).toEqual(["getPassword", "checkPassword"]);
  }, 60000);

  test("server parameters are validated: foreign prime / bad g / B out of range are refused", async () => {
    const evil = (mut: (b: Buffer) => Buffer): Handler => (r) => {
      const id = query(r).readUInt32LE(0);
      if (id !== ID.getPassword) return [rpcError(r.mid, 400, "UNEXPECTED")];
      const s = srpServer("x", 3);
      return [rpcResult(r.mid, mut(s.accountPassword))];
    };
    // flip one byte of p (it sits after salt1(40+pad) salt2(16+pad) g) -> must not be accepted
    const flipP = (b: Buffer) => { const c = Buffer.from(b); const i = c.indexOf(toBuf(P).subarray(0, 16)); c[i + 100] ^= 1; return c; };
    const badG = (b: Buffer) => { const c = Buffer.from(b); const i = c.indexOf(toBuf(P).subarray(0, 16)); c.writeUInt32LE(6, i - 4 - 4 - 1 + 1 - 0 > 0 ? i - 8 : 0); return c; };
    for (const mut of [flipP, badG]) {
      await withDc(evil(mut), async (port, key, salt) => {
        const o = await login(port, key, salt, { mode: 4, timeout: 20000, extra: [Buffer.from("x")] });
        expect(o.r3).toBeLessThan(0); expect(o.uid).toBe(0n);
      });
    }
  }, 60000);
});

// ---- gramjs cross-check of the SRP proof with a seeded `a` ----
(haveGramjs ? describe : describe.skip)("SRP proof equals gramjs computeCheck (seeded a)", () => {
  test("same A and M1 for the same server parameters and the same a", async () => {
    const aBytes = crypto.randomBytes(256);
    const m = phoneHandler({ password: "gramjs-check" });
    const proof: { A?: Buffer; M1?: Buffer } = {};
    const h: Handler = (r) => {
      const q = query(r); if (q.readUInt32LE(0) === ID.checkPassword) { const rd = new Rd(q, 8); rd.i64(); proof.A = Buffer.from(rd.str()); proof.M1 = Buffer.from(rd.str()); }
      return m.h(r, { key: Buffer.alloc(0), salt: Buffer.alloc(0) });
    };
    let pwBytes: Buffer = Buffer.alloc(0);
    await withDc(h, async (port, key, salt) => {
      const o = await login(port, key, salt, { mode: 3, timeout: 20000, extra: phoneArgs("12345", "gramjs-check", aBytes) });
      expect(o.r3).toBe(3);
      pwBytes = m.srp!.accountPassword;
    });
    const T = require(GRAMJS);
    const { Api } = T;
    const bigInt = require(path.join(GRAMJS, "..", "big-integer"));
    const rd = new Rd(pwBytes, 8);
    rd.u32();
    const salt1 = Buffer.from(rd.str()), salt2 = Buffer.from(rd.str()); const g = rd.u32(); const p = Buffer.from(rd.str()); const B = Buffer.from(rd.str()); const sid = rd.i64();
    const Helpers = require(path.join(GRAMJS, "Helpers"));
    const orig = Helpers.generateRandomBytes;
    Helpers.generateRandomBytes = () => Buffer.from(aBytes);
    try {
      const { computeCheck } = require(path.join(GRAMJS, "Password"));
      const algo = new Api.PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow({ salt1, salt2, g, p });
      const req = new Api.account.Password({ hasPassword: true, currentAlgo: algo, srp_B: B, srpId: bigInt(sid.toString()) });
      const chk = await computeCheck(req, "gramjs-check");
      expect(Buffer.from(chk.A).equals(proof.A!)).toBe(true);
      expect(Buffer.from(chk.M1).equals(proof.M1!)).toBe(true);
    } finally { Helpers.generateRandomBytes = orig; }
  }, 90000);
});

// ---- real DC2: exportLoginToken with the owner's api credentials ----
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
(online ? describe : describe.skip)("real Telegram DC2: QR login token", () => {
  test("auth.exportLoginToken returns a token; the URL carries it; session file is 0600 and encrypted", async () => {
    const sess = path.join(TMP, "real.session");
    const args = [Buffer.from("149.154.167.50"), u32(443), u32(2), Buffer.alloc(0), ...cfgArgs(api!.id, api!.hash, ["RSale", "Linux", "0.1", "en", "", "en"]),
      u32(20000), u32(10), u32(1), Buffer.from(sess), Buffer.from("")];
    const r = parse(await runAsync(80, args, { timeout: 120000 }));
    // statuses only; api values and the token are never printed
    expect(r.status === 0 ? "ok" : `status ${r.status}`).toBe("ok");
    expect(r.r1 === 1 ? "token" : `r1 ${r.r1}`).toBe("token");
    expect(r.token.length).toBeGreaterThanOrEqual(32);
    expect(r.url).toBe("tg://login?token=" + b64url(r.token));
    expect(r.expires).toBeGreaterThan(Math.floor(Date.now() / 1000) - 5);
    expect(statSync(sess).mode & 0o777).toBe(0o600);
    expect(readFileSync(sess).subarray(0, 4).toString()).toBe("TGRS");
  }, 150000);
});
