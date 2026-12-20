// Incoming msg_id validation (core.telegram.org/mtproto/security_guidelines#checking-msg-id) + DH generator check, QA findings B1/B2 of PR #2.
import { beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { buildOnce, igeRef, run, runAsync, u32 } from "./lib";

const sha256 = (...b: Buffer[]) => crypto.createHash("sha256").update(Buffer.concat(b)).digest();
const le32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const le64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt.asUintN(64, n)); return b; };
function kdf(key: Buffer, mk: Buffer, x: number) {
  const a = sha256(mk, key.subarray(x, x + 36)); const b = sha256(key.subarray(40 + x, 76 + x), mk);
  return { k: Buffer.concat([a.subarray(0, 8), b.subarray(8, 24), a.subarray(24, 32)]), iv: Buffer.concat([b.subarray(0, 8), a.subarray(8, 24), b.subarray(24, 32)]) };
}
function enc(key: Buffer, kid: Buffer, salt: Buffer, sess: Buffer, mid: bigint, seq: number, body: Buffer) {
  const padLen = 12 + ((16 - ((32 + body.length + 12) % 16)) % 16);
  const plain = Buffer.concat([salt, sess, le64(mid), le32(seq), le32(body.length), body, crypto.randomBytes(padLen)]);
  const mk = sha256(key.subarray(96, 128), plain).subarray(8, 24); const { k, iv } = kdf(key, mk, 8);
  const p = Buffer.concat([kid, mk, igeRef(true, k, iv, plain)]); return Buffer.concat([le32(p.length), p]);
}
function dec(key: Buffer, pkt: Buffer) {
  const mk = pkt.subarray(8, 24); const { k, iv } = kdf(key, mk, 0); const pl = igeRef(false, k, iv, pkt.subarray(24));
  return { sess: pl.subarray(8, 16), mid: pl.readBigUInt64LE(16), body: pl.subarray(32, 32 + pl.readUInt32LE(28)) };
}
const container = (msgs: { mid: bigint; seq: number; body: Buffer }[]) =>
  Buffer.concat([le32(0x73f1f8dc), le32(msgs.length), ...msgs.map((m) => Buffer.concat([le64(m.mid), le32(m.seq), le32(m.body.length), m.body]))]);
const UPD = le32(0xe317af7e); // updatesTooLong

// `script(now, ping, send)` decides what the mock server answers to the client's ping (events kinds: 2 = update, 3 = pong, 5 = bad_msg)
async function scenario(script: (now: bigint, pong: (mid: bigint) => Buffer, send: (mid: bigint, seq: number, body: Buffer) => Buffer, req: bigint) => Buffer[]) {
  const key = crypto.randomBytes(256); const kid = crypto.createHash("sha1").update(key).digest().subarray(12, 20); const salt = crypto.randomBytes(8);
  let buf = Buffer.alloc(0), init = false;
  const now = BigInt(Math.floor(Date.now() / 1000));
  const server = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data(sock, data) {
    buf = Buffer.concat([buf, data]);
    if (!init) { if (buf.length < 4) return; buf = buf.subarray(4); init = true; }
    while (buf.length >= 4) {
      const len = buf.readUInt32LE(0); if (buf.length < 4 + len) return; const pkt = buf.subarray(4, 4 + len); buf = buf.subarray(4 + len);
      const m = dec(key, pkt); if (m.body.readUInt32LE(0) !== 0x7abe77ec) continue;
      const pingId = m.body.subarray(4, 12);
      const pong = (mid: bigint) => enc(key, kid, salt, m.sess, mid, 0, Buffer.concat([le32(0x347773c5), le64(m.mid), pingId]));
      const send = (mid: bigint, seq: number, body: Buffer) => enc(key, kid, salt, m.sess, mid, seq, body);
      sock.write(Buffer.concat(script(now, pong, send, m.mid)));
    } } } });
  try { return await runAsync(35, [Buffer.from("127.0.0.1"), u32(server.port), key, salt], { timeout: 60000 }); } finally { server.stop(true); }
}
const events = (r: { out: Buffer }) => [...r.out.subarray(8)];
const mid1 = (now: bigint, k = 0) => (now << 32n) | BigInt(1 + 4 * k);

beforeAll(() => { buildOnce(); });

describe("incoming msg_id checks", () => {
  test("replayed packet (same ciphertext twice) is delivered once", async () => {
    const r = await scenario((now, pong, send) => { const p = send(mid1(now), 1, UPD); return [p, p, pong(mid1(now, 1))]; });
    expect(r.status).toBe(0); expect(events(r)).toEqual([2, 3]);
  });
  test("even (client-parity) msg_id is ignored", async () => {
    const r = await scenario((now, pong, send) => [send(now << 32n | 4n, 1, UPD), pong(mid1(now, 1))]);
    expect(r.status).toBe(0); expect(events(r)).toEqual([3]);
  });
  test("msg_id 1 h in the past / 1 h in the future is ignored", async () => {
    const r = await scenario((now, pong, send) => [send(((now - 3600n) << 32n) | 1n, 1, UPD), send(((now + 3600n) << 32n) | 1n, 1, UPD), pong(mid1(now, 1))]);
    expect(r.status).toBe(0); expect(events(r)).toEqual([3]);
  });
  test("window edges: now-200 s and now+10 s are accepted", async () => {
    const r = await scenario((now, pong, send) => [send(((now - 200n) << 32n) | 1n, 1, UPD), send(((now + 10n) << 32n) | 1n, 1, UPD), pong(mid1(now, 1))]);
    expect(r.status).toBe(0); expect(events(r)).toEqual([2, 2, 3]);
  });
  test("a duplicated message inside a container is dropped; a replayed container packet is dropped as a whole", async () => {
    const r = await scenario((now, pong, send) => {
      const c = container([{ mid: mid1(now, 1), seq: 1, body: UPD }, { mid: mid1(now, 1), seq: 1, body: UPD }, { mid: mid1(now, 2), seq: 1, body: UPD }]);
      const cp = send(mid1(now, 3), 0, c);
      return [cp, cp, pong(mid1(now, 4))];
    });
    expect(r.status).toBe(0); expect(events(r)).toEqual([2, 2, 3]);
  });
  test("bad_msg_notification (16/17) is exempt from the time window only: clock resynced from its msg_id, then the pong at the server time is accepted", async () => {
    const r = await scenario((now, pong, send, req) => {
      const skew = now - 3600n;
      const bm = send((skew << 32n) | 1n, 0, Buffer.concat([le32(0xa7eff811), le64(req), le32(1), le32(17)]));
      return [bm, bm, pong((skew << 32n) | 5n)];
    });
    expect(r.status).toBe(0); expect(events(r)).toEqual([5, 3]);
  });
  test("full ring: an evicted (older than the oldest of the last 256) msg_id is not re-accepted", async () => {
    const r = await scenario((now, pong, send) => {
      const out: Buffer[] = [];
      for (let k = 1; k <= 300; k++) out.push(send(mid1(now, k), 1, UPD));
      out.push(send(mid1(now, 20), 1, UPD));      // replay of an id already evicted from the ring
      out.push(pong(mid1(now, 301)));
      return out;
    });
    expect(r.status).toBe(0);
    const ev = events(r);
    expect(ev.length).toBe(301); expect(ev.filter((e) => e === 2).length).toBe(300); expect(ev[300]).toBe(3);
  }, 90000);
});

describe("DH generator g (spec: must generate the subgroup of order (p-1)/2)", () => {
  const P = BigInt("0xc71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b");
  const modpow = (b: bigint, e: bigint, m: bigint) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; };
  test("dh_g_ok accepts exactly the quadratic residues of 2..7 for the pinned prime (3, 4, 7) and nothing else", () => {
    for (let g = 0; g <= 12; g++) {
      const expected = g >= 2 && g <= 7 && modpow(BigInt(g), (P - 1n) / 2n, P) === 1n;
      expect(run(17, [u32(g)]).status).toBe(expected ? 1 : 0);
    }
    expect([2, 3, 4, 5, 6, 7].filter((g) => run(17, [u32(g)]).status === 1)).toEqual([3, 4, 7]);
  });
});
