// tg_crypto parity: SHA/HMAC/PBKDF2 vs node:crypto, AES-256-IGE vs an independent TS IGE (and gramjs when present),
// big-number ops vs BigInt, Pollard-rho pq factorisation vs BigInt.
import { beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { BIN, buildOnce, GRAMJS, haveGramjs, run, u32 } from "./lib";

beforeAll(() => { buildOnce(); }, 260000);

const rnd = (n: number) => crypto.randomBytes(n);
function igeRef(enc: boolean, key: Buffer, iv: Buffer, data: Buffer): Buffer {
  const ecb = (b: Buffer) => { const c = (enc ? crypto.createCipheriv : crypto.createDecipheriv)("aes-256-ecb", key, null); c.setAutoPadding(false); return Buffer.concat([c.update(b), c.final()]); };
  const xor = (a: Buffer, b: Buffer) => Buffer.from(a.map((v, i) => v ^ b[i]));
  let pc = iv.subarray(0, 16), pm = iv.subarray(16, 32); const out: Buffer[] = [];
  for (let i = 0; i < data.length; i += 16) {
    const blk = data.subarray(i, i + 16);
    if (enc) { const c = xor(ecb(xor(blk, pc)), pm); out.push(c); pm = blk; pc = c; }
    else { const m = xor(ecb(xor(blk, pm)), pc); out.push(m); pc = blk; pm = m; }
  }
  return Buffer.concat(out);
}
const big = (b: Buffer) => BigInt("0x" + (b.toString("hex") || "0"));
const hex = (v: bigint, n: number) => Buffer.from(v.toString(16).padStart(n * 2, "0"), "hex");
function modpow(b: bigint, e: bigint, m: bigint) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }

describe("hashes", () => {
  test("sha1/sha256/sha512 KAT + random", () => {
    for (const len of [0, 1, 55, 56, 64, 100, 5000]) {
      const d = rnd(len);
      for (const [cmd, alg, n] of [[1, "sha1", 20], [2, "sha256", 32], [3, "sha512", 64]] as const) {
        const r = run(cmd, [d]);
        expect(r.status).toBe(n);
        expect(r.out.toString("hex")).toBe(crypto.createHash(alg).update(d).digest("hex"));
      }
    }
    expect(run(1, [Buffer.from("abc")]).out.toString("hex")).toBe("a9993e364706816aba3e25717850c26c9cd0d89d");
  });
  test("hmac-sha512 and pbkdf2-sha512 (Telegram 2FA KDF building blocks)", () => {
    const k = rnd(40), d = rnd(77);
    expect(run(11, [k, d]).out.toString("hex")).toBe(crypto.createHmac("sha512", k).update(d).digest("hex"));
    const pw = rnd(20), salt = rnd(64);
    for (const it of [1, 2, 100, 100000]) {
      const r = run(10, [pw, salt, u32(it)], { timeout: 60000 });
      expect(r.status).toBe(64);
      expect(r.out.toString("hex")).toBe(crypto.pbkdf2Sync(pw, salt, it, 64, "sha512").toString("hex"));
    }
  });
});

describe("AES-256-IGE", () => {
  test("official-style round trip + parity with independent reference", () => {
    for (const blocks of [1, 2, 3, 17, 64, 1000]) {
      const key = rnd(32), iv = rnd(32), pt = rnd(16 * blocks);
      const e = run(4, [key, iv, pt]);
      expect(e.status).toBe(pt.length);
      expect(e.out.toString("hex")).toBe(igeRef(true, key, iv, pt).toString("hex"));
      const d = run(5, [key, iv, e.out]);
      expect(d.status).toBe(pt.length);
      expect(d.out.toString("hex")).toBe(pt.toString("hex"));
    }
  });
  test("rejects non multiple of 16 / empty", () => {
    expect(run(4, [rnd(32), rnd(32), rnd(15)]).status).toBeLessThan(0);
    expect(run(4, [rnd(32), rnd(32), Buffer.alloc(0)]).status).toBeLessThan(0);
  });
  test.skipIf(!haveGramjs)("matches gramjs IGE (differential)", async () => {
    const { IGE } = require(GRAMJS + "/crypto/IGE.js");
    const key = rnd(32), iv = rnd(32), pt = rnd(16 * 33);
    const g = new IGE(key, iv);
    const enc = Buffer.from(g.encryptIge(pt));
    expect(run(4, [key, iv, pt]).out.toString("hex")).toBe(enc.toString("hex"));
    expect(Buffer.from(new IGE(key, iv).decryptIge(enc)).toString("hex")).toBe(pt.toString("hex"));
  });
});

describe("big numbers", () => {
  test("modexp / modmul / modsub / modadd vs BigInt (2048-bit)", () => {
    const m = rnd(256); m[0] |= 0x80; m[255] |= 1;
    const a = rnd(256), e = rnd(256);
    const M = big(m), A = big(a) % M, E = big(e);
    expect(run(6, [a, e, m]).out.toString("hex")).toBe(hex(modpow(A, E, M), 256).toString("hex"));
    const b = rnd(256), B = big(b) % M;
    expect(run(13, [a, b, m]).out.toString("hex")).toBe(hex((big(a) * big(b)) % M, 256).toString("hex"));
    expect(run(15, [a, b, m]).out.toString("hex")).toBe(hex((((big(a) - big(b)) % M) + M) % M, 256).toString("hex"));
    expect(run(16, [a, b, m]).out.toString("hex")).toBe(hex((big(a) + big(b)) % M, 256).toString("hex"));
  });
  test("bn_mul, bn_sub, be_cmp", () => {
    const a = rnd(64), b = rnd(32);
    expect(run(14, [a, b, u32(96)]).out.toString("hex")).toBe(hex(big(a) * big(b), 96).toString("hex"));
    expect(run(14, [a, b, u32(10)]).status).toBeLessThan(0); // does not fit
    const x = hex(big(a) + 12345n, 65), y = hex(big(a), 65);
    expect(run(9, [x, y, u32(65)]).out.toString("hex")).toBe(hex(12345n, 65).toString("hex"));
    expect(run(9, [y, x, u32(65)]).status).toBeLessThan(0);
    expect(run(8, [Buffer.from("0001", "hex"), Buffer.from("01", "hex")]).status).toBe(0);
    expect(run(8, [Buffer.from("02", "hex"), Buffer.from("0100", "hex")]).status).toBe(-1);
    expect(run(8, [Buffer.from("ff00", "hex"), Buffer.from("fe", "hex")]).status).toBe(1);
  });
  test("RSA-style public exponent e=65537 matches BigInt", () => {
    const n = rnd(256); n[0] |= 0x80; n[255] |= 1;
    const m = rnd(255);
    const r = run(6, [m, Buffer.from("010001", "hex"), n]);
    expect(r.out.toString("hex")).toBe(hex(modpow(big(m), 65537n, big(n)), 256).toString("hex"));
  });
});

describe("pq factorisation (Pollard rho)", () => {
  function isPrimeSmall(n: bigint) { return n > 1n && [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n].every((a) => a === n || modpow(a, n - 1n, n) === 1n); }
  function randPrime(bits: number) { for (;;) { const c = big(rnd(8)) % (1n << BigInt(bits)) | (1n << BigInt(bits - 1)) | 1n; if (isPrimeSmall(c)) return c; } }
  test("Telegram-shaped pq (two ~31..32 bit primes) and tiny cases", () => {
    for (let i = 0; i < 12; i++) {
      let p = randPrime(31 + (i % 2)), q = randPrime(31 + ((i >> 1) % 2)); if (p === q) q = randPrime(32);
      const pq = hex(p * q, 8);
      const t = Date.now();
      const r = run(7, [pq], { timeout: 60000 });
      expect(r.status).toBe(16);
      const gp = big(r.out.subarray(0, 8)), gq = big(r.out.subarray(8, 16));
      expect(gp < gq).toBe(true);
      expect(gp * gq).toBe(p * q);
      expect(Date.now() - t).toBeLessThan(30000);
    }
    const r = run(7, [Buffer.from("8f0b", "hex")]); // 36619 = 191*... small composite
    expect(r.status).toBe(16);
    expect(big(r.out.subarray(0, 8)) * big(r.out.subarray(8, 16))).toBe(0x8f0bn);
  }, 120000);
  test("prime pq fails closed (budget) instead of looping forever", () => {
    const r = run(7, [hex((1n << 61n) - 1n, 8)], { timeout: 90000 });
    expect(r.status).toBeLessThan(0);
  }, 100000);
});
