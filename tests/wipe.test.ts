// QA note N1 of PR #2: every secret of the auth_key exchange (new_nonce, b, g^ab, temp key/iv, p_q_inner_data, temp_key_xor block, hashes)
// is wiped on the success path AND on every error path. The harness dumps the tg_auth scratch (0x5000..0xA000) after the exchange.
import { beforeAll, describe, expect, test } from "bun:test";
import { buildOnce, run, runAsync, u32 } from "./lib";

beforeAll(() => { buildOnce(); });
const BASE = 0x5000;
const region = (dump: Buffer, off: number, len: number) => dump.subarray(8 + off - BASE, 8 + off - BASE + len);
const zeroed = (b: Buffer) => b.every((x) => x === 0);
// [offset, length] of every secret buffer in tg_auth (see the A_* map)
const SECRETS: [string, number, number][] = [
  ["new_nonce", 0x5020, 32], ["tmp_key(RSA_PAD)", 0x5300, 32], ["tmp_aes_key", 0x5320, 32], ["tmp_aes_iv", 0x5340, 32],
  ["hashes", 0x5500, 96], ["scratch hash", 0x5580, 32], ["work buffers W..W4", 0x7800, 0x1000], ["temp_key_xor block", 0x8900, 256],
  ["rsa ciphertext", 0x8A00, 256], ["b", 0x9200, 256], ["g_b", 0x9300, 256], ["g^ab", 0x9400, 256], ["diff", 0x9500, 256],
];
const le32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };

describe("auth exchange wipes its secrets", () => {
  test("error path: server drops the connection after resPQ (new_nonce, p_q_inner_data, temp_key_xor already built)", async () => {
    const fp = Buffer.from("85fd64de851d9dd0", "hex");
    let stage = 0;
    const srv = Bun.listen({
      hostname: "127.0.0.1", port: 0,
      socket: {
        data(sock, d) {
          let b = Buffer.from(d);
          if (stage === 0) { b = b.subarray(4); stage = 1; } // 0xeeeeeeee transport init
          if (stage === 1 && b.length >= 28) {
            stage = 2;
            const nonce = b.subarray(4 + 20 + 4, 4 + 20 + 4 + 16); // len(4) | authkey_id(8) msg_id(8) len(4) | ctor(4) | nonce
            const pq = Buffer.from([8, 0x17, 0xed, 0x48, 0x94, 0x1a, 0x08, 0xf9, 0x81, 0, 0, 0]);
            const body = Buffer.concat([le32(0x05162463), nonce, Buffer.alloc(16, 7), pq, le32(0x1cb5c415), le32(1), fp]);
            const mid = Buffer.alloc(8); mid.writeBigUInt64LE((BigInt(Math.floor(Date.now() / 1000)) << 32n) | 1n);
            const pl = Buffer.concat([Buffer.alloc(8), mid, le32(body.length), body]);
            sock.write(Buffer.concat([le32(pl.length), pl]));
            return;
          }
          if (stage === 2) { stage = 3; sock.end(); }
        },
      },
    });
    try {
      const r = await runAsync(36, [Buffer.from("127.0.0.1"), u32(srv.port)], { timeout: 30000 });
      expect(r.status).toBe(0);
      expect(Number(r.out.readBigInt64LE(0))).toBeLessThan(0);
      expect(stage).toBe(3);                              // the client really got as far as req_DH_params
      for (const [name, off, len] of SECRETS) expect([name, zeroed(region(r.out, off, len))]).toEqual([name, true]);
      expect(zeroed(region(r.out, 0x5100, 256))).toBe(true); // no auth_key on failure
      expect(zeroed(region(r.out, 0x5208, 8))).toBe(true);
    } finally { srv.stop(true); }
  }, 60000);

  const online = !process.env.TG_RL_OFFLINE;
  (online ? test : test.skip)("success path (real DC2): only auth_key, key id and salt remain", () => {
    const r = run(36, [Buffer.from("149.154.167.50"), u32(443)], { timeout: 90000 });
    expect(r.status).toBe(0);
    expect(Number(r.out.readBigInt64LE(0))).toBe(0);
    for (const [name, off, len] of SECRETS) expect([name, zeroed(region(r.out, off, len))]).toEqual([name, true]);
    expect(zeroed(region(r.out, 0x5100, 256))).toBe(false);
  }, 120000);
});
