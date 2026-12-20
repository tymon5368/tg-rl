// M1: transport + MTProto 2.0 encrypted session, against an independent TS mock server (node:crypto), plus the real-DC tests.
import { beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import { buildOnce, haveGramjs, GRAMJS, igeRef, run, runAsync, u32 } from "./lib";

const sha256 = (...b: Buffer[]) => crypto.createHash("sha256").update(Buffer.concat(b)).digest();
const le32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const le64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt.asUintN(64, n)); return b; };

// ---- independent reference implementation of MTProto 2.0 (spec: core.telegram.org/mtproto/description) ----
function kdf(key: Buffer, msgKey: Buffer, x: number) {
  const a = sha256(msgKey, key.subarray(x, x + 36));
  const b = sha256(key.subarray(40 + x, 76 + x), msgKey);
  return { k: Buffer.concat([a.subarray(0, 8), b.subarray(8, 24), a.subarray(24, 32)]), iv: Buffer.concat([b.subarray(0, 8), a.subarray(8, 24), b.subarray(24, 32)]) };
}
function encryptPacket(key: Buffer, kid: Buffer, x: number, salt: Buffer, sess: Buffer, mid: bigint, seq: number, body: Buffer) {
  const padLen = 12 + ((16 - ((32 + body.length + 12) % 16)) % 16);
  const plain = Buffer.concat([salt, sess, le64(mid), le32(seq), le32(body.length), body, crypto.randomBytes(padLen)]);
  const msgKey = sha256(key.subarray(88 + x, 120 + x), plain).subarray(8, 24);
  const { k, iv } = kdf(key, msgKey, x);
  return Buffer.concat([kid, msgKey, igeRef(true, k, iv, plain)]);
}
function decryptPacket(key: Buffer, pkt: Buffer, x: number) {
  const msgKey = pkt.subarray(8, 24);
  const { k, iv } = kdf(key, msgKey, x);
  const plain = igeRef(false, k, iv, pkt.subarray(24));
  const ok = sha256(key.subarray(88 + x, 120 + x), plain).subarray(8, 24).equals(msgKey);
  const len = plain.readUInt32LE(28);
  return { ok, salt: plain.subarray(0, 8), sess: plain.subarray(8, 16), mid: plain.readBigUInt64LE(16), seq: plain.readUInt32LE(24), body: plain.subarray(32, 32 + len) };
}
const container = (msgs: { mid: bigint; seq: number; body: Buffer }[]) =>
  Buffer.concat([le32(0x73f1f8dc), le32(msgs.length), ...msgs.map((m) => Buffer.concat([le64(m.mid), le32(m.seq), le32(m.body.length), m.body]))]);

type Scenario = "plain" | "container" | "badsalt" | "badhash" | "badkid" | "transport404" | "close" | "badseq";
async function withMock(scn: Scenario, fn: (port: number, key: Buffer, salt: Buffer) => Promise<void>) {
  const key = crypto.randomBytes(256);
  const kid = crypto.createHash("sha1").update(key).digest().subarray(12, 20);
  const salt = crypto.randomBytes(8);
  const newSalt = crypto.randomBytes(8);
  let srvMid = BigInt(Math.floor(Date.now() / 1000)) << 32n | 1n;
  const nextMid = () => (srvMid += 4n);
  const seen: { saltOk: boolean }[] = [];
  let buf = Buffer.alloc(0); let init = false; let reqs = 0;
  const server = Bun.listen({
    hostname: "127.0.0.1", port: 0,
    socket: {
      data(sock, data) {
        buf = Buffer.concat([buf, data]);
        if (!init) { if (buf.length < 4) return; if (buf.readUInt32LE(0) !== 0xeeeeeeee) { sock.end(); return; } buf = buf.subarray(4); init = true; }
        while (buf.length >= 4) {
          const len = buf.readUInt32LE(0); if (buf.length < 4 + len) return;
          const pkt = buf.subarray(4, 4 + len); buf = buf.subarray(4 + len);
          const m = decryptPacket(key, pkt, 0);
          if (!m.ok || m.body.readUInt32LE(0) !== 0x7abe77ec) { sock.end(); return; }
          reqs++;
          const pingId = m.body.subarray(4, 12);
          const pong = Buffer.concat([le32(0x347773c5), le64(m.mid), pingId]);
          const sendEnc = (b: Buffer, seq = 1, curSalt = salt) => { const e = encryptPacket(key, kid, 8, curSalt, m.sess, nextMid(), seq, b); const f = Buffer.concat([le32(e.length), e]); return f; };
          const out = (f: Buffer) => sock.write(f);
          seen.push({ saltOk: m.salt.equals(reqs === 1 ? salt : scn === "badsalt" ? newSalt : salt) });
          if (scn === "plain") out(sendEnc(pong, 0));
          else if (scn === "container") {
            const ns = Buffer.concat([le32(0x9ec20908), le64(m.mid), le64(1234n), salt]);
            const ack = Buffer.concat([le32(0x62d6b459), le32(0x1cb5c415), le32(1), le64(m.mid)]);
            out(sendEnc(container([{ mid: nextMid(), seq: 1, body: ns }, { mid: nextMid(), seq: 0, body: ack }, { mid: nextMid(), seq: 0, body: pong }]), 0));
          } else if (scn === "badsalt") {
            if (reqs === 1) out(sendEnc(Buffer.concat([le32(0xedab447b), le64(m.mid), le32(1), le32(48), newSalt]), 0));
            else out(sendEnc(pong, 0, newSalt));
          } else if (scn === "badhash") { const f = sendEnc(pong, 0); f[4 + 40] ^= 1; out(f); }
          else if (scn === "badkid") { const f = sendEnc(pong, 0); f[4] ^= 1; out(f); }
          else if (scn === "transport404") out(le32(4)), out(le32(-404 >>> 0));
          else if (scn === "close") sock.end();
          else if (scn === "badseq") { const f = sendEnc(pong, 0); out(f.subarray(0, f.length - 8)); sock.end(); }
        }
      },
    },
  });
  try { await fn(server.port, key, salt); } finally { server.stop(true); }
  return seen;
}
const ping = (port: number, key: Buffer, salt: Buffer) => runAsync(35, [Buffer.from("127.0.0.1"), u32(port), key, salt], { timeout: 30000 });

beforeAll(() => { buildOnce(); });

describe("tg_mtproto against a mock server (independent TS reference of MTProto 2.0)", () => {
  test("ping -> pong (plain reply)", async () => {
    await withMock("plain", async (port, key, salt) => { const r = await ping(port, key, salt); expect(r.status).toBe(0); expect([...r.out.subarray(8)]).toEqual([3]); });
  });
  test("container(new_session_created, msgs_ack, pong) is unpacked in order", async () => {
    await withMock("container", async (port, key, salt) => { const r = await ping(port, key, salt); expect(r.status).toBe(0); expect([...r.out.subarray(8)]).toEqual([7, 3]); });
  });
  test("bad_server_salt: salt replaced and the ping is resent with the new salt", async () => {
    const seen = await withMock("badsalt", async (port, key, salt) => { const r = await ping(port, key, salt); expect(r.status).toBe(0); expect([...r.out.subarray(8)]).toEqual([4, 3]); });
    expect(seen.length).toBe(2); expect(seen.every((s) => s.saltOk)).toBe(true);
  });
  test("tampered ciphertext is rejected (TG_ERR_HASH -18)", async () => {
    await withMock("badhash", async (port, key, salt) => { expect((await ping(port, key, salt)).status).toBe(-18); });
  });
  test("wrong auth_key_id is rejected (TG_ERR_AUTH -4)", async () => {
    await withMock("badkid", async (port, key, salt) => { expect((await ping(port, key, salt)).status).toBe(-4); });
  });
  test("4-byte transport error -404 surfaces as TG_ERR_SERVER (-14)", async () => {
    await withMock("transport404", async (port, key, salt) => { expect((await ping(port, key, salt)).status).toBe(-14); });
  });
  test("server closing the socket -> TG_ERR_NET (-10); truncated packet is not accepted", async () => {
    await withMock("close", async (port, key, salt) => { expect((await ping(port, key, salt)).status).toBe(-10); });
    await withMock("badseq", async (port, key, salt) => { expect((await ping(port, key, salt)).status).toBeLessThan(0); });
  });
});

describe("tg_net", () => {
  test("connect refused / invalid host fail closed", () => {
    expect(run(32, [Buffer.from("127.0.0.1"), u32(1)]).status).toBeLessThan(0);
    expect(run(32, [Buffer.from("not-an-ip"), u32(443)]).status).toBe(-1);
    expect(run(32, [Buffer.from("1.2.3.4"), u32(0)]).status).toBe(-1);
  });
  test("msg_id is strictly increasing, divisible by 4, and tracks the unix time", () => {
    const r = run(33, []);
    expect(r.status).toBe(0);
    const last = r.out.readBigInt64LE(0); const now = r.out.readBigInt64LE(8);
    expect(Number(last >> 32n)).toBeGreaterThanOrEqual(Number(now) - 2);
    expect(Math.abs(Number(last >> 32n) - Math.floor(Date.now() / 1000))).toBeLessThan(5);
  });
});

describe("auth_key exchange vs the real Telegram DC2 (149.154.167.50:443)", () => {
  const online = !process.env.TG_RL_OFFLINE;
  (online ? test : test.skip)("DH exchange completes (dh_gen_ok, new_nonce_hash1 verified)", () => {
    const r = run(30, [Buffer.from("149.154.167.50"), u32(443)], { timeout: 90000 });
    expect(r.status).toBe(0);
    expect(r.out.length).toBe(280);
    const key = r.out.subarray(0, 256);
    expect(key.some((b) => b !== 0)).toBe(true);
    const kid = crypto.createHash("sha1").update(key).digest().subarray(12, 20);
    expect(r.out.subarray(256, 264).equals(kid)).toBe(true);
    expect(Math.abs(Number(r.out.readBigInt64LE(272)))).toBeLessThan(600);
  }, 120000);
  (online ? test : test.skip)("fresh auth_key + encrypted ping -> pong (proves msg_key v2 / IGE / session)", () => {
    const r = run(34, [Buffer.from("149.154.167.50"), u32(443)], { timeout: 90000 });
    expect(r.status).toBe(0);
    expect([...r.out.subarray(8)]).toContain(3);
  }, 120000);
});

(haveGramjs ? describe : describe.skip)("tmp_aes_key/iv derivation vs gramjs", () => {
  test("generateKeyDataFromNonce matches", async () => {
    const H = require(GRAMJS + "/Helpers.js");
    for (let i = 0; i < 20; i++) {
      const nn = crypto.randomBytes(32), sn = crypto.randomBytes(16);
      const bi = (b: Buffer) => H.readBigIntFromBuffer(b, true, true);
      const g = await H.generateKeyDataFromNonce(bi(sn), bi(nn));
      const r = run(31, [nn, sn]);
      expect(r.status).toBe(64);
      expect(r.out.subarray(0, 32).toString("hex")).toBe(Buffer.from(g.key).toString("hex"));
      expect(r.out.subarray(32, 64).toString("hex")).toBe(Buffer.from(g.iv).toString("hex"));
    }
  });
});
