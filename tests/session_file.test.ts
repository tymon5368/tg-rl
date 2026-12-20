// M2: encrypted session file (tg_session): round trip, 0600, no plaintext at rest, tamper/wrong key/missing key, per-session lock.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, readdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildOnce, run, runAsync } from "./lib";

let dir = "";
beforeAll(() => { buildOnce(); dir = mkdtempSync(path.join(os.tmpdir(), "tgrl-sess-")); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

const sess = (name: string) => path.join(dir, name);
const write = (p: string, key: Buffer, state: Buffer, keyHex = "") => run(60, [Buffer.from(p), Buffer.from(keyHex), Buffer.from([0, 0, 0, 0]), key, state]);
const read = (p: string, keyHex = "") => run(60, [Buffer.from(p), Buffer.from(keyHex), Buffer.from([0, 0, 0, 1])]);
const blob = () => Buffer.concat([crypto.randomBytes(256), crypto.randomBytes(8), crypto.randomBytes(8)]);

describe("encrypted session file", () => {
  test("new -> save -> reopen restores home DC, per-DC key slot and the state blob", () => {
    const p = sess("a.session"); const k = blob(); const st = crypto.randomBytes(4096);
    expect(write(p, k, st).status).toBe(1);               // 1 = brand new session
    const r = read(p);
    expect(r.status).toBe(0);                             // 0 = existing session loaded
    expect(Number(r.out.readBigInt64LE(0))).toBe(2);
    expect(Number(r.out.readBigInt64LE(8 + 272))).toBe(272);
    expect(r.out.subarray(8, 8 + 272).equals(k)).toBe(true);
    expect(r.out.subarray(8 + 280, 8 + 280 + 4096).equals(st)).toBe(true);
  });
  test("files are 0600, 8296 bytes, and contain no plaintext key/state; a key file is created beside it (0600)", () => {
    const p = sess("b.session"); const k = blob(); const st = crypto.randomBytes(4096);
    write(p, k, st);
    expect(statSync(p).mode & 0o777).toBe(0o600);
    expect(statSync(p + ".key").mode & 0o777).toBe(0o600);
    expect(statSync(p + ".key").size).toBe(32);
    const raw = readFileSync(p);
    expect(raw.length).toBe(8296);
    expect(raw.subarray(0, 4).toString()).toBe("TGRS");
    expect(raw.includes(k.subarray(0, 32))).toBe(false);
    expect(raw.includes(st.subarray(0, 32))).toBe(false);
    expect(existsSync(p + ".tmp")).toBe(false);          // atomic rename left no temp file
  });
  test("every save re-encrypts with a fresh iv", () => {
    const p = sess("c.session"); const k = blob(); const st = crypto.randomBytes(4096);
    write(p, k, st); const a = readFileSync(p);
    run(60, [Buffer.from(p), Buffer.from(""), Buffer.from([0, 0, 0, 0]), k, st]); const b = readFileSync(p);
    expect(a.subarray(8, 40).equals(b.subarray(8, 40))).toBe(false);
    expect(a.subarray(40, 200).equals(b.subarray(40, 200))).toBe(false);
  });
  test("tampering (any byte of iv/ciphertext/mac), truncation and a foreign file are rejected", () => {
    const p = sess("d.session"); write(p, blob(), crypto.randomBytes(4096));
    const good = readFileSync(p);
    for (const pos of [10, 45, 4000, 8231, 8250, 8295]) {
      const bad = Buffer.from(good); bad[pos] ^= 0x01; writeFileSync(p, bad);
      expect(read(p).status).toBe(-18);
    }
    writeFileSync(p, good.subarray(0, 8000)); expect(read(p).status).toBe(-12);
    writeFileSync(p, Buffer.concat([Buffer.from("XXXX"), good.subarray(4)])); expect(read(p).status).toBe(-12);
    writeFileSync(p, good); expect(read(p).status).toBe(0);
  });
  test("env key (TG_SESSION_KEY) replaces the key file; a wrong key is rejected", () => {
    const p = sess("e.session"); const hex = crypto.randomBytes(32).toString("hex"); const k = blob(); const st = crypto.randomBytes(4096);
    expect(write(p, k, st, hex).status).toBe(1);
    expect(existsSync(p + ".key")).toBe(false);          // the env key was used, no key file written
    expect(read(p, hex).status).toBe(0);
    expect(read(p, crypto.randomBytes(32).toString("hex")).status).toBe(-18);
    expect(read(p, "zz".repeat(32)).status).toBe(-1);
    expect(read(p, "abcd").status).toBe(-1);
    expect(read(p).status).toBe(-4);                      // existing session but no key available: refuse, never regenerate
    expect(existsSync(p + ".key")).toBe(false);
  });
  test("a session whose key file vanished is not silently orphaned (-4) and is never deleted", () => {
    const p = sess("f.session"); write(p, blob(), crypto.randomBytes(4096));
    rmSync(p + ".key");
    expect(read(p).status).toBe(-4);
    expect(existsSync(p)).toBe(true);
    expect(existsSync(p + ".key")).toBe(false);
  });
  test("one process per session: the second opener fails fast (-26) while the first holds the lock", async () => {
    const p = sess("g.session"); write(p, blob(), crypto.randomBytes(4096));
    const holder = runAsync(60, [Buffer.from(p), Buffer.from(""), Buffer.from([0, 0, 0, 2]), Buffer.from([0, 0, 0x07, 0xd0])], { timeout: 20000 }); // hold ~2 s
    await Bun.sleep(600);
    const second = await runAsync(60, [Buffer.from(p), Buffer.from(""), Buffer.from([0, 0, 0, 1])], { timeout: 20000 });
    expect(second.status).toBe(-26);
    expect((await holder).status).toBe(0);
    expect(read(p).status).toBe(0);                       // lock released on close
  });
  test("separate sessions are independent (per app + account) and path edge cases fail closed", () => {
    const a = sess("h1.session"), b = sess("h2.session"); const ka = blob(), kb = blob();
    write(a, ka, crypto.randomBytes(4096)); write(b, kb, crypto.randomBytes(4096));
    expect(read(a).out.subarray(8, 280).equals(ka)).toBe(true);
    expect(read(b).out.subarray(8, 280).equals(kb)).toBe(true);
    expect(read("/nonexistent-dir-xyz/s.session").status).toBeLessThan(0);
    expect(run(60, [Buffer.from(""), Buffer.from(""), Buffer.from([0, 0, 0, 1])]).status).toBe(-1);
    expect(run(60, [Buffer.from("x".repeat(401)), Buffer.from(""), Buffer.from([0, 0, 0, 1])]).status).toBe(-1);
  });
  test("no stray files: only <name>, <name>.key, <name>.lock per session", () => {
    const extra = readdirSync(dir).filter((f) => !/\.(session|key|lock)$/.test(f));
    expect(extra).toEqual([]);
  });
});
