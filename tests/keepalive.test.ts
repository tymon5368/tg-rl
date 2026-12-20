// M2: keepalive ping/pong, reconnect with exponential backoff and the persisted clock offset (session file), against a mock DC.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildOnce, runAsync, u32 } from "./lib";
import { keyBlob, le32, le64, Rd, withDc, type Handler, type Req } from "./mock";

beforeAll(() => { buildOnce(); });
const TMP = mkdtempSync(path.join(os.tmpdir(), "tg-rl-ka-"));
afterAll(() => { rmSync(TMP, { recursive: true, force: true }); });

const cfg = [u32(4242), Buffer.from("0123456789abcdef0123456789abcdef"), ...["RSale", "Linux", "0.1", "en", "", "en"].map((s) => Buffer.from(s))];
const PING = 0x7abe77ec, PONG = 0x347773c5;
const pong = (r: Req) => Buffer.concat([le32(PONG), le64(r.mid), r.body.subarray(4, 12)]);

async function ka(port: number, key: Buffer, salt: Buffer, mode: number, tries = 3, base = 100, timeout = 3000) {
  const r = await runAsync(54, [Buffer.from("127.0.0.1"), u32(port), u32(2), keyBlob(key, salt), ...cfg, u32(timeout), u32(3), u32(mode), u32(tries), u32(base)], { timeout: 60000 });
  expect(r.status).toBe(0);
  const i = (p: number) => Number(r.out.readBigInt64LE(p));
  return { ping1: i(0), reconnect: i(8), ping2: i(16) };
}

describe("keepalive and reconnect", () => {
  test("ping gets the matching pong", async () => {
    const ids: bigint[] = [];
    const h: Handler = (r) => {
      const q = r.body; expect(q.readUInt32LE(0)).toBe(PING); ids.push(new Rd(q, 4).i64());
      return [pong(r)];
    };
    await withDc(h, async (port, key, salt) => {
      const o = await ka(port, key, salt, 0);
      expect(o.ping1).toBe(0);
    });
    expect(ids.length).toBe(1);
  }, 30000);

  test("a pong for another message is ignored -> timeout", async () => {
    const h: Handler = (r) => [Buffer.concat([le32(PONG), le64(r.mid + 4n), r.body.subarray(4, 12)])];
    await withDc(h, async (port, key, salt) => {
      const o = await ka(port, key, salt, 0, 3, 100, 1200);
      expect(o.ping1).toBe(-11); // TG_ERR_TIMEOUT
    });
  }, 30000);

  test("dropped TCP connection: reconnect with the stored auth_key, new session, ping works again", async () => {
    let n = 0; const sessions = new Set<string>();
    const h: Handler = (r) => { n++; sessions.add(r.sess.toString("hex")); return [pong(r)]; };
    await withDc(h, async (port, key, salt) => {
      const o = await ka(port, key, salt, 1);
      expect(o.ping1).toBe(0); expect(o.reconnect).toBe(0); expect(o.ping2).toBe(0);
    });
    expect(n).toBe(2);
    expect(sessions.size).toBe(2); // each connection uses a fresh session_id
  }, 30000);

  test("backoff: dead port -> attempts spaced base, 2*base ... and a negative result", async () => {
    // find a port nobody listens on
    const probe = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } }); const dead = probe.port; probe.stop(true);
    const key = crypto.randomBytes(256), salt = crypto.randomBytes(8);
    const t0 = Date.now();
    const o = await ka(dead, key, salt, 2, 4, 200);
    const dt = Date.now() - t0;
    expect(o.reconnect).toBeLessThan(0);
    expect(dt).toBeGreaterThanOrEqual(200 + 400 + 800 - 50); // sleeps before attempts 2..4
    expect(dt).toBeLessThan(10000);
  }, 30000);
});

describe("session keeps the server clock offset", () => {
  test("offset stored by one process is restored by the next (msg_id window stays correct after a restart)", async () => {
    const f = path.join(TMP, "clock.session");
    const run = (set: number) => runAsync(54, [Buffer.from("127.0.0.1"), u32(1), u32(2), Buffer.alloc(0), ...cfg, u32(1000), u32(3), u32(3), u32(1), u32(1), Buffer.from(f), Buffer.from(""), u32(set)], { timeout: 30000 });
    const a = await run(86400 + 123);                // store +123 s
    expect(a.status).toBe(0); expect(Number(a.out.readBigInt64LE(24))).toBe(0); expect(Number(a.out.readBigInt64LE(32))).toBeGreaterThanOrEqual(0);
    const b = await run(0);                          // just reopen
    expect(b.status).toBe(0); expect(Number(b.out.readBigInt64LE(24))).toBe(123);
    expect(statSync(f).mode & 0o777).toBe(0o600);
  }, 30000);
});
