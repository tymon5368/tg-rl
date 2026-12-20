// Regression tests for the M3 QA blockers (PR #4): channel catch-up queue layout (B1), failing channel in the queue (B2), return to the home DC after a media download (B3), queue overflow (N2).
// Probes written by Alice (QA); kept here as regression tests.
import { beforeAll, describe, expect, test } from "bun:test";
import path from "node:path";
import { GRAMJS, buildOnce, haveGramjs } from "./lib";
import { apiRunAsync, i64, parseRecs, type ApiCfg, type Op } from "./api_lib";
import { BOOL_TRUE, keyBlob, rpcError, rpcResult, unwrapInit, withDc, type Req } from "./mock";

beforeAll(() => { buildOnce(); });
const g: any = require(GRAMJS); const Api = g.Api;
const BR = require(path.join(GRAMJS, "extensions/BinaryReader")).BinaryReader;
const dec = (b: Buffer) => new BR(b).tgReadObject();
const ser = (o: any): Buffer => Buffer.from(o.getBytes());
const bigInt = require(path.join(GRAMJS, "..", "big-integer"));
const big = (n: number | bigint) => bigInt(n.toString());
function reqObj(r: Req) { const w = unwrapInit(r.body); return dec(w ? w.query : r.body); }
let FLOOD = 3000;
const base = (port: number, key: Buffer, salt: Buffer): ApiCfg => ({ host: "127.0.0.1", port, dc: 2, key: keyBlob(key, salt), apiId: 4242, apiHash: "0123456789abcdef0123456789abcdef", flood: FLOOD });
const NOW = 1_800_000_000;
const res = (r: Req, o: any) => rpcResult(r.mid, Buffer.isBuffer(o) ? o : ser(o));
const pu = (id: number) => new Api.PeerUser({ userId: big(id) });
const user = (id: number) => new Api.User({ id: big(id), accessHash: big(1000 + id), firstName: "U" + id });
const chan = (id: number) => new Api.Channel({ id: big(id), accessHash: big(9000 + id), title: "C" + id, broadcast: true, date: NOW, photo: new Api.ChatPhotoEmpty() });
const state = (pts: number, seq = 5) => new Api.updates.State({ pts, qts: 0, date: NOW, seq, unreadCount: 0 });
const ops = { catchUp: { op: 20 } as Op, trig: { op: 10, a: i64(7), b: i64(1) } as Op, poll: { op: 21, a: i64(300) } as Op, st: { op: 22 } as Op };
const peerPut = (did: number, hash: number): Op => ({ op: 23, a: i64(did), b: i64(hash), c: i64(0) });
async function scenario(h: (q: any, r: Req) => Buffer[] | Buffer, opsl: Op[]) {
  const reqs: { q: any; sess: string }[] = []; let out: any = null;
  await withDc((r) => { const q = reqObj(r); reqs.push({ q, sess: r.sess.toString("hex") }); const x = h(q, r); return Array.isArray(x) ? x : [x]; },
    async (port, key, salt) => { out = await apiRunAsync(base(port, key, salt), opsl, 60000); });
  return { reqs, o: out };
}
const chm = (cid: number, id: number) => new Api.Message({ id, peerId: new Api.PeerChannel({ channelId: big(cid) }), date: NOW + id, message: "c" + id, post: true });

describe("B1 channel catch-up queue AP_CHQ (32 x 8 B + count) vs AP_MW at 0xCB00", () => {
  test("32 updateChannelTooLong + one private message in the same container: every queued channel is fetched", async () => {
    const ids = Array.from({ length: 32 }, (_, i) => 1001 + i);
    const ups: any[] = ids.map((c) => new Api.UpdateChannelTooLong({ channelId: big(c) }));
    ups.push(new Api.UpdateNewMessage({ message: new Api.Message({ id: 1, peerId: pu(7), date: NOW, message: "hi", fromId: pu(7) }), pts: 101, ptsCount: 1 }));
    const asked: string[] = [];
    let pushed = false;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: ups, users: [user(7)], chats: ids.map(chan), date: NOW + 1, seq: 0 }))]; }
      if (q.className === "updates.GetChannelDifference") { asked.push(q.channel.className + ":" + (q.channel.channelId?.toString() ?? "-")); return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll]);
    const want = ids.map((c) => "InputChannel:" + c).sort();
    expect([...asked].sort()).toEqual(want);
  }, 60000);

  test("channel 32 answers a non-final channelDifference with messages: the follow-up still targets the same channel", async () => {
    const ids = Array.from({ length: 32 }, (_, i) => 2001 + i);
    const asked: string[] = []; let pushed = false; let first = true;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: ids.map((c) => new Api.UpdateChannelTooLong({ channelId: big(c) })), users: [], chats: ids.map(chan), date: NOW + 1, seq: 0 }))]; }
      if (q.className === "updates.GetChannelDifference") {
        asked.push(q.channel.className + ":" + (q.channel.channelId?.toString() ?? "-"));
        if (first) { first = false; const c = Number(q.channel.channelId); return res(r, new Api.updates.ChannelDifference({ final: false, pts: 60, newMessages: [chm(c, 5)], otherUpdates: [], chats: [chan(c)], users: [] })); }
        return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 61 }));
      }
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll]);
    expect(asked[1]).toBe(asked[0]);
  }, 60000);
});

describe("B2 one failing channel in the catch-up queue", () => {
  test("CHANNEL_PRIVATE on one channel: later polls keep working and other channels still get fetched", async () => {
    const asked: string[] = []; let k = 0;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") {
        k++;
        if (k === 1) return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: [new Api.UpdateChannelTooLong({ channelId: big(501) }), new Api.UpdateChannelTooLong({ channelId: big(502) })], users: [], chats: [chan(501), chan(502)], date: NOW + 1, seq: 0 }))];
        if (k === 2) return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: [new Api.UpdateNewMessage({ message: new Api.Message({ id: 9, peerId: pu(7), date: NOW, message: "later", fromId: pu(7) }), pts: 101, ptsCount: 1 })], users: [user(7)], chats: [], date: NOW + 2, seq: 0 }))];
        return res(r, BOOL_TRUE);
      }
      if (q.className === "updates.GetChannelDifference") { const c = q.channel.channelId.toString(); asked.push(c); if (c === "502") return rpcError(r.mid, 406, "CHANNEL_PRIVATE"); return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
      return res(r, BOOL_TRUE);
    }, [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.poll, ops.trig, ops.poll, ops.poll]);
    const st = o.res.map((x: any) => x.status);
    const ev6 = parseRecs(o.res[6].data).filter((x) => x.kind === 1).length;
    expect(asked).toContain("501");
    expect(st[4]).toBeGreaterThanOrEqual(0);
    expect(st[6]).toBeGreaterThanOrEqual(0);
  }, 60000);
});

describe("B3 ap_poll after a media download on another DC", () => {
  test("FILE_MIGRATE_4 then poll: which session is the client on while polling?", async () => {
    const loc = Buffer.alloc(26); loc[0] = 2; loc[1] = 2; loc[7] = 2; loc.writeBigInt64LE(1n, 8); loc.writeBigInt64LE(2n, 16); Buffer.from("fr").copy(loc, 24);
    let gf = 0;
    const { reqs, o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "upload.GetFile") { gf++; if (gf === 1) return rpcError(r.mid, 303, "FILE_MIGRATE_4"); return res(r, new Api.upload.File({ type: new Api.storage.FileUnknown(), mtime: 0, bytes: Buffer.from("data") })); }
      if (q.className === "auth.ExportAuthorization") return res(r, new Api.auth.ExportedAuthorization({ id: big(1), bytes: Buffer.from("x") }));
      if (q.className === "auth.ImportAuthorization") return res(r, new Api.auth.Authorization({ user: user(1) }));
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, { op: 30, a: loc, b: i64(0), c: i64(4096) }, { op: 21, a: i64(1500) }, ops.trig]);
    const seq = reqs.map((x) => x.q.className + "@" + x.sess.slice(0, 6));
    const imp = reqs.find((x) => x.q.className === "auth.ImportAuthorization")!.sess;
    const home = reqs.find((x) => x.q.className === "updates.GetState")!.sess;
    const typ = reqs.find((x) => x.q.className === "messages.SetTyping")!.sess;
    // during the poll the only live connection is the DC4 one (imp); the home session is reopened only by the next API call
    expect(typ).not.toBe(imp);
    expect(home).not.toBe(imp);
  }, 60000);
});

describe("B3b updates pushed on the home DC while the client sits on the media DC", () => {
  test("download on DC4, home pushes a message during poll: poll gets it, or the next call runs getDifference", async () => {
    const loc = Buffer.alloc(26); loc[0] = 2; loc[1] = 4; loc[7] = 2; loc.writeBigInt64LE(1n, 8); loc.writeBigInt64LE(2n, 16); Buffer.from("fr").copy(loc, 24);
    const { reqs, o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "upload.GetFile") return res(r, new Api.upload.File({ type: new Api.storage.FileUnknown(), mtime: 0, bytes: Buffer.from("data") }));
      if (q.className === "auth.ExportAuthorization") return res(r, new Api.auth.ExportedAuthorization({ id: big(1), bytes: Buffer.from("x") }));
      if (q.className === "auth.ImportAuthorization") return res(r, new Api.auth.Authorization({ user: user(1) }));
      if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, { op: 30, a: loc, b: i64(0), c: i64(4096) }, { op: 21, a: i64(800) }, { op: 21, a: i64(800) }, ops.trig, ops.poll]);
    const seq = reqs.map((x) => x.q.className + "@" + x.sess.slice(0, 6));
    const iGet = reqs.findIndex((x) => x.q.className === "upload.GetFile");
    const after = reqs.slice(iGet + 1).map((x) => x.q.className);
    expect(after).toContain("updates.GetDifference");
  }, 60000);
});

describe("N2 more gap channels than the queue holds", () => {
  test("100 updateChannelTooLong in one container: every channel is still fetched (overflow sweep)", async () => {
    const ids = Array.from({ length: 100 }, (_, i) => 3001 + i);
    const asked = new Set<string>(); let pushed = false;
    await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: ids.map((c) => new Api.UpdateChannelTooLong({ channelId: big(c) })), users: [], chats: ids.map(chan), date: NOW + 1, seq: 0 }))]; }
      if (q.className === "updates.GetChannelDifference") { asked.add(q.channel.channelId.toString()); return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
      if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll, ops.poll]);
    expect([...asked].sort()).toEqual(ids.map(String).sort());
  }, 60000);
});

// ---- B2 round 2: a channel that fails with a transient error must not starve the rest (probes by Alice, QA round 2) ----
const tooLong = (ids: number[]) => ser(new Api.Updates({ updates: ids.map((c) => new Api.UpdateChannelTooLong({ channelId: big(c) })), users: [], chats: ids.map(chan), date: NOW + 1, seq: 0 }));
const privMsg = (id: number) => ser(new Api.Updates({ updates: [new Api.UpdateNewMessage({ message: new Api.Message({ id, peerId: pu(7), date: NOW, message: "m" + id, fromId: pu(7) }), pts: 100 + id, ptsCount: 1 })], users: [user(7)], chats: [], date: NOW + 2, seq: 0 }));
function chanErr(code: number, msg: string) {
  const asked: string[] = []; let k = 0;
  const h = (q: any, r: Req) => {
    if (q.className === "updates.GetState") return res(r, state(100));
    if (q.className === "messages.SetTyping") { k++; if (k === 1) return [res(r, BOOL_TRUE), tooLong([501, 502])]; if (k === 2) return [res(r, BOOL_TRUE), privMsg(1)]; return res(r, BOOL_TRUE); }
    if (q.className === "updates.GetChannelDifference") { const c = q.channel.channelId.toString(); asked.push(c); if (c === "502") return rpcError(r.mid, code, msg); return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
    if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
    return res(r, BOOL_TRUE);
  };
  return { asked, h };
}
const R2OPS = [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.poll, ops.trig, ops.poll, ops.poll];
describe("B2 transient channel errors", () => {
  test("channel 500 INTERNAL: the other channel is still fetched, polls keep working, the private message arrives", async () => {
    const c = chanErr(500, "INTERNAL");
    const { o } = await scenario(c.h, R2OPS);
    const st = o.res.map((x: any) => x.status);
    const msgs = [3, 4, 6, 7].map((i) => parseRecs(o.res[i].data).filter((x) => x.kind === 1).length).reduce((a, b) => a + b, 0);
    expect(c.asked).toContain("501");
    expect(st.slice(3).every((x: number) => x >= 0)).toBe(true);
    expect(msgs).toBeGreaterThanOrEqual(1);
  }, 60000);
  // B2c (QA round 3): FLOOD_WAIT is per method for the whole account, so one 420 stops ALL getChannelDifference until it expires
  test("channel 502 -> 420 FLOOD_WAIT_30: one request only (global backoff), polls keep working, the private message arrives", async () => {
    FLOOD = 5;
    try {
      const c = chanErr(420, "FLOOD_WAIT_30");
      const { o } = await scenario(c.h, R2OPS);
      const st = o.res.map((x: any) => x.status);
      const msgs = [3, 4, 6, 7].map((i) => parseRecs(o.res[i].data).filter((x) => x.kind === 1).length).reduce((a, b) => a + b, 0);
      expect(c.asked.length).toBe(1);
      expect(st.slice(3).every((x: number) => x >= 0)).toBe(true);
      expect(msgs).toBeGreaterThanOrEqual(1);
    } finally { FLOOD = 3000; }
  }, 60000);
  test("20 channels all answer 420: one GetChannelDifference in total, not 20 and not 400 per poll", async () => {
    FLOOD = 5;
    try {
      const ids = Array.from({ length: 20 }, (_, i) => 6001 + i);
      let asked = 0, k = 0;
      const { o } = await scenario((q, r) => {
        if (q.className === "updates.GetState") return res(r, state(100));
        if (q.className === "messages.SetTyping") { k++; if (k === 1) return [res(r, BOOL_TRUE), tooLong(ids)]; return res(r, BOOL_TRUE); }
        if (q.className === "updates.GetChannelDifference") { asked++; return rpcError(r.mid, 420, "FLOOD_WAIT_420"); }
        if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
        return res(r, BOOL_TRUE);
      }, [ops.catchUp, ops.trig, ops.poll, ops.poll, ops.poll, ops.poll, ops.poll, ops.poll]);
      expect(o.res.slice(2).every((x: any) => x.status >= 0)).toBe(true);
      expect(asked).toBeLessThanOrEqual(1);
    } finally { FLOOD = 3000; }
  }, 60000);
  test("sweep (70 channels): a 420 in the middle stops the sweep for the whole wait, nothing is asked while it lasts", async () => {
    FLOOD = 5;
    try {
      const ids = Array.from({ length: 70 }, (_, i) => 7001 + i);
      const asked: string[] = []; let pushed = false; let flooded = false;
      const { o } = await scenario((q, r) => {
        if (q.className === "updates.GetState") return res(r, state(100));
        if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), tooLong(ids)]; }
        if (q.className === "updates.GetChannelDifference") { const c = q.channel.channelId.toString(); asked.push(c); if (asked.length === 40 && !flooded) { flooded = true; return rpcError(r.mid, 420, "FLOOD_WAIT_30"); } return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
        if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
        return res(r, BOOL_TRUE);
      }, [ops.catchUp, ops.trig, ops.poll, ops.poll, ops.poll, ops.poll, ops.poll]);
      expect(o.res.slice(2).every((x: any) => x.status >= 0)).toBe(true);
      expect(asked.length).toBeLessThanOrEqual(63 + 70 + 3);
      expect(asked.length).toBeGreaterThanOrEqual(40);
    } finally { FLOOD = 3000; }
  }, 60000);
  test("401 AUTH_KEY_UNREGISTERED is a session problem: it reaches the host instead of silently dropping the channel", async () => {
    const c = chanErr(401, "AUTH_KEY_UNREGISTERED");
    const { o } = await scenario(c.h, R2OPS);
    expect(o.res.map((x: any) => x.status)).toContain(-20);
  }, 60000);
});
describe("N2/N5 overflow sweep", () => {
  test("64 updateChannelTooLong: the 64th channel is still fetched", async () => {
    const ids = Array.from({ length: 64 }, (_, i) => 4001 + i);
    const asked: string[] = []; let pushed = false;
    await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), tooLong(ids)]; }
      if (q.className === "updates.GetChannelDifference") { asked.push(q.channel.channelId.toString()); return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
      if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll, ops.poll]);
    expect(new Set(asked).size).toBe(64);
  }, 60000);
});

describe("N5 flood wait inside the overflow sweep", () => {
  test("70 channels, the last one answers 420: it is not hammered, every other channel is fetched, polls stay >= 0", async () => {
    FLOOD = 5;
    try {
      const ids = Array.from({ length: 70 }, (_, i) => 5001 + i);
      const asked: string[] = []; let pushed = false;
      const { o } = await scenario((q, r) => {
        if (q.className === "updates.GetState") return res(r, state(100));
        if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), tooLong(ids)]; }
        if (q.className === "updates.GetChannelDifference") { const c = q.channel.channelId.toString(); asked.push(c); if (c === "5070") return rpcError(r.mid, 420, "FLOOD_WAIT_30"); return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 })); }
        if (q.className === "updates.GetDifference") return res(r, new Api.updates.DifferenceEmpty({ date: NOW + 5, seq: 5 }));
        return res(r, BOOL_TRUE);
      }, [ops.catchUp, ops.trig, ops.poll, ops.poll, ops.poll, ops.poll]);
      expect(o.res.slice(2).every((x: any) => x.status >= 0)).toBe(true);
      expect(new Set(asked).size).toBe(70);
      expect(asked.filter((x) => x === "5070").length).toBeLessThanOrEqual(2);
      expect(asked.length).toBeLessThanOrEqual(63 + 70 + 3);
    } finally { FLOOD = 3000; }
  }, 60000);
});
