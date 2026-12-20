// Independent TS reference of the MTProto 2.0 server side (node:crypto) + a scriptable mock DC for the client tests.
import crypto from "node:crypto";
import { igeRef } from "./lib";

export const sha256 = (...b: Buffer[]) => crypto.createHash("sha256").update(Buffer.concat(b)).digest();
export const le32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
export const le64 = (n: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt.asUintN(64, n)); return b; };

function kdf(key: Buffer, msgKey: Buffer, x: number) {
  const a = sha256(msgKey, key.subarray(x, x + 36));
  const b = sha256(key.subarray(40 + x, 76 + x), msgKey);
  return { k: Buffer.concat([a.subarray(0, 8), b.subarray(8, 24), a.subarray(24, 32)]), iv: Buffer.concat([b.subarray(0, 8), a.subarray(8, 24), b.subarray(24, 32)]) };
}
export function encryptPacket(key: Buffer, kid: Buffer, x: number, salt: Buffer, sess: Buffer, mid: bigint, seq: number, body: Buffer) {
  const padLen = 12 + ((16 - ((32 + body.length + 12) % 16)) % 16);
  const plain = Buffer.concat([salt, sess, le64(mid), le32(seq), le32(body.length), body, crypto.randomBytes(padLen)]);
  const msgKey = sha256(key.subarray(88 + x, 120 + x), plain).subarray(8, 24);
  const { k, iv } = kdf(key, msgKey, x);
  return Buffer.concat([kid, msgKey, igeRef(true, k, iv, plain)]);
}
export function decryptPacket(key: Buffer, pkt: Buffer, x: number) {
  const msgKey = pkt.subarray(8, 24);
  const { k, iv } = kdf(key, msgKey, x);
  const plain = igeRef(false, k, iv, pkt.subarray(24));
  const ok = sha256(key.subarray(88 + x, 120 + x), plain).subarray(8, 24).equals(msgKey);
  const len = plain.readUInt32LE(28);
  return { ok, salt: plain.subarray(0, 8), sess: plain.subarray(8, 16), mid: plain.readBigUInt64LE(16), seq: plain.readUInt32LE(24), body: plain.subarray(32, 32 + len) };
}

// ---- TL helpers (tests only) ----
export const tlstr = (b: Buffer | string) => {
  const d = typeof b === "string" ? Buffer.from(b) : b;
  const hdr = d.length < 254 ? Buffer.from([d.length]) : Buffer.from([254, d.length & 255, (d.length >> 8) & 255, (d.length >> 16) & 255]);
  const pad = (4 - ((hdr.length + d.length) % 4)) % 4;
  return Buffer.concat([hdr, d, Buffer.alloc(pad)]);
};
export const rpcResult = (reqMid: bigint, result: Buffer) => Buffer.concat([le32(0xf35c6d01), le64(reqMid), result]);
export const rpcError = (reqMid: bigint, code: number, msg: string) => rpcResult(reqMid, Buffer.concat([le32(0x2144ca19), le32(code), tlstr(msg)]));
export const BOOL_TRUE = le32(0x997275b5);

export class Rd { // minimal TL reader for the request side
  constructor(public b: Buffer, public p = 0) {}
  u32() { const v = this.b.readUInt32LE(this.p); this.p += 4; return v; }
  i64() { const v = this.b.readBigInt64LE(this.p); this.p += 8; return v; }
  str() { let l = this.b[this.p]; let h = 1; if (l === 254) { l = this.b[this.p + 1] | (this.b[this.p + 2] << 8) | (this.b[this.p + 3] << 16); h = 4; } const d = this.b.subarray(this.p + h, this.p + h + l); this.p += (h + l + 3) & ~3; return d; }
  rest() { return this.b.subarray(this.p); }
}
// decode invokeWithLayer(initConnection(...query)) ; null if the body is not wrapped
export function unwrapInit(body: Buffer) {
  const r = new Rd(body);
  if (r.u32() !== 0xda9b0d0d) return null;
  const layer = r.u32();
  if (r.u32() !== 0xc1cd5ea9) return null;
  const flags = r.u32(); const apiId = r.u32();
  const [deviceModel, systemVersion, appVersion, systemLangCode, langPack, langCode] = [0, 1, 2, 3, 4, 5].map(() => r.str().toString());
  return { layer, flags, apiId, deviceModel, systemVersion, appVersion, systemLangCode, langPack, langCode, query: r.rest() };
}

export type Req = { n: number; mid: bigint; seq: number; salt: Buffer; sess: Buffer; body: Buffer };
export type Reply = { body: Buffer; seq?: number; salt?: Buffer };
export type Handler = (r: Req, ctx: { key: Buffer; salt: Buffer }) => (Reply | Buffer)[] | "close";

export async function withDc(handler: Handler, fn: (port: number, key: Buffer, salt: Buffer, seen: Req[]) => Promise<void>) {
  const key = crypto.randomBytes(256);
  const kid = crypto.createHash("sha1").update(key).digest().subarray(12, 20);
  const salt = crypto.randomBytes(8);
  let srvMid = (BigInt(Math.floor(Date.now() / 1000)) << 32n) | 1n;
  const nextMid = () => (srvMid += 4n);
  const seen: Req[] = [];
  const conns = new WeakMap<object, { buf: Buffer; init: boolean }>();
  const server = Bun.listen({
    hostname: "127.0.0.1", port: 0,
    socket: {
      open(sock) { conns.set(sock, { buf: Buffer.alloc(0), init: false }); },
      data(sock, data) {
        const c = conns.get(sock) ?? { buf: Buffer.alloc(0), init: false }; conns.set(sock, c);
        c.buf = Buffer.concat([c.buf, data]);
        if (!c.init) { if (c.buf.length < 4) return; if (c.buf.readUInt32LE(0) !== 0xeeeeeeee) { sock.end(); return; } c.buf = c.buf.subarray(4); c.init = true; }
        while (c.buf.length >= 4) {
          const len = c.buf.readUInt32LE(0); if (c.buf.length < 4 + len) return;
          const pkt = c.buf.subarray(4, 4 + len); c.buf = c.buf.subarray(4 + len);
          const m = decryptPacket(key, pkt, 0);
          if (!m.ok) { sock.end(); return; }
          const req: Req = { n: seen.length + 1, mid: m.mid, seq: m.seq, salt: m.salt, sess: m.sess, body: m.body };
          seen.push(req);
          // pure acks / service messages from the client: nothing to answer
          if (m.body.readUInt32LE(0) === 0x62d6b459) continue;
          const rep = handler(req, { key, salt });
          if (rep === "close") { sock.end(); return; }
          for (const r0 of rep) {
            const r: Reply = Buffer.isBuffer(r0) ? { body: r0 } : r0;
            const e = encryptPacket(key, kid, 8, r.salt ?? salt, m.sess, nextMid(), r.seq ?? 1, r.body);
            sock.write(Buffer.concat([le32(e.length), e]));
          }
        }
      },
    },
  });
  try { await fn(server.port, key, salt, seen); } finally { server.stop(true); }
  return seen;
}
export const keyBlob = (key: Buffer, salt: Buffer) => Buffer.concat([key, crypto.createHash("sha1").update(key).digest().subarray(12, 20), salt]);
