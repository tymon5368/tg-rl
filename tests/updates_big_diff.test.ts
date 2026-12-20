// Regression tests for QA blocker B4 (PR #4): a getDifference / getChannelDifference answer larger than the client's 2 MiB inflate buffer
// (TG_ERR_TOO_BIG, -7) must not make ap_poll fail forever. The request is repeated with a smaller limit; if even that is too big the
// channel is dropped / the gap is treated like differenceTooLong; events that are already queued are always delivered.
import { beforeAll, describe, expect, test } from "bun:test";
import path from "node:path";
import zlib from "node:zlib";
import { GRAMJS, buildOnce } from "./lib";
import { apiRunAsync, i64, parseRecs, type ApiCfg, type Op } from "./api_lib";
import { BOOL_TRUE, keyBlob, le32, rpcError, rpcResult, tlstr, unwrapInit, withDc, type Req } from "./mock";

beforeAll(() => { buildOnce(); });
const g: any = require(GRAMJS); const Api = g.Api;
const BR = require(path.join(GRAMJS, "extensions/BinaryReader")).BinaryReader;
const dec = (b: Buffer) => new BR(b).tgReadObject();
const ser = (o: any): Buffer => Buffer.from(o.getBytes());
const bigInt = require(path.join(GRAMJS, "..", "big-integer"));
const big = (n: number | bigint) => bigInt(n.toString());
function reqObj(r: Req) { const w = unwrapInit(r.body); return dec(w ? w.query : r.body); }
const base = (port: number, key: Buffer, salt: Buffer): ApiCfg => ({ host: "127.0.0.1", port, dc: 2, key: keyBlob(key, salt), apiId: 4242, apiHash: "0123456789abcdef0123456789abcdef", flood: 3000 });
const NOW = 1_800_000_000;
const res = (r: Req, o: any) => rpcResult(r.mid, Buffer.isBuffer(o) ? o : ser(o));
// the object serialised, gzip_packed, inflating to > 2 MiB (the text compresses to a few KB)
const huge = (r: Req, o: any) => rpcResult(r.mid, Buffer.concat([le32(0x3072cfa1), tlstr(zlib.gzipSync(Buffer.concat([ser(o), Buffer.alloc(3_000_000, 0)])))]));
const pu = (id: number) => new Api.PeerUser({ userId: big(id) });
const user = (id: number) => new Api.User({ id: big(id), accessHash: big(1000 + id), firstName: "U" + id });
const chan = (id: number) => new Api.Channel({ id: big(id), accessHash: big(9000 + id), title: "C" + id, broadcast: true, date: NOW, photo: new Api.ChatPhotoEmpty() });
const state = (pts: number, seq = 5) => new Api.updates.State({ pts, qts: 0, date: NOW, seq, unreadCount: 0 });
const pm = (id: number, text: string) => new Api.Message({ id, peerId: pu(7), date: NOW + id, message: text, fromId: pu(7) });
const chm = (cid: number, id: number) => new Api.Message({ id, peerId: new Api.PeerChannel({ channelId: big(cid) }), date: NOW + id, message: "c" + id, post: true });
const ops = { catchUp: { op: 20 } as Op, trig: { op: 10, a: i64(7), b: i64(1) } as Op, poll: { op: 21, a: i64(300) } as Op };
async function scenario(h: (q: any, r: Req) => Buffer[] | Buffer, opsl: Op[]) {
  const reqs: any[] = []; let out: any = null;
  await withDc((r) => { const q = reqObj(r); reqs.push(q); const x = h(q, r); return Array.isArray(x) ? x : [x]; },
    async (port, key, salt) => { out = await apiRunAsync(base(port, key, salt), opsl, 60000); });
  return { reqs, o: out };
}
const kinds = (o: any, i: number, k: number) => parseRecs(o.res[i].data).filter((x) => x.kind === k).length;
const tooLong = () => ser(new Api.UpdatesTooLong());

describe("B4 getDifference answer over 2 MiB", () => {
  test("the request is repeated with a small pts_total_limit and the messages arrive", async () => {
    const lims: any[] = []; let pushed = false;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), tooLong()]; }
      if (q.className === "updates.GetDifference") {
        lims.push(q.ptsTotalLimit ?? 0);
        if (!q.ptsTotalLimit || q.ptsTotalLimit > 10) return huge(r, new Api.updates.DifferenceEmpty({ date: NOW, seq: 5 }));
        return res(r, new Api.updates.Difference({ newMessages: [pm(5, "hello")], newEncryptedMessages: [], otherUpdates: [], chats: [], users: [user(7)], state: state(101) }));
      }
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll, ops.poll]);
    const st = o.res.map((x: any) => x.status);
    expect(lims).toEqual([0, 100, 10]);
    expect(st.filter((s: number) => s < 0)).toEqual([]);
    expect(kinds(o, 2, 1) + kinds(o, 3, 1)).toBeGreaterThanOrEqual(1);
  }, 60000);

  test("always too big: the gap is taken as differenceTooLong (getState baseline + resync record), polls keep working", async () => {
    let pushed = false; let gs = 0; let gd = 0;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") { gs++; return res(r, state(100 + gs * 10)); }
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), tooLong()]; }
      if (q.className === "updates.GetDifference") { gd++; return huge(r, new Api.updates.DifferenceEmpty({ date: NOW, seq: 5 })); }
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll, ops.poll, ops.poll]);
    const st = o.res.map((x: any) => x.status);
    expect(st.filter((s: number) => s < 0)).toEqual([]);
    expect(gs).toBeGreaterThanOrEqual(2);
    expect(gd).toBe(3);
    expect(kinds(o, 2, 30) + kinds(o, 3, 30) + kinds(o, 4, 30)).toBeGreaterThanOrEqual(1);
  }, 60000);
});

describe("B4 getChannelDifference answer over 2 MiB", () => {
  test("the limit drops 100 -> 20 -> 5 and the channel messages arrive", async () => {
    const lims: number[] = []; let pushed = false;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") { if (pushed) return res(r, BOOL_TRUE); pushed = true; return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: [new Api.UpdateChannelTooLong({ channelId: big(501) })], users: [], chats: [chan(501)], date: NOW + 1, seq: 0 }))]; }
      if (q.className === "updates.GetChannelDifference") {
        lims.push(q.limit);
        if (q.limit > 5) return huge(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 }));
        return res(r, new Api.updates.ChannelDifference({ final: true, pts: 60, newMessages: [chm(501, 5)], otherUpdates: [], chats: [chan(501)], users: [] }));
      }
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll, ops.poll]);
    expect(lims).toEqual([100, 20, 5]);
    expect(o.res.map((x: any) => x.status).filter((s: number) => s < 0)).toEqual([]);
    expect(kinds(o, 2, 1) + kinds(o, 3, 1)).toBeGreaterThanOrEqual(1);
  }, 60000);

  test("one channel always too big: it is dropped, the other channel is fetched and a later private message still arrives", async () => {
    const asked: string[] = []; let k = 0;
    const { o } = await scenario((q, r) => {
      if (q.className === "updates.GetState") return res(r, state(100));
      if (q.className === "messages.SetTyping") {
        k++;
        if (k === 1) return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: [new Api.UpdateChannelTooLong({ channelId: big(501) }), new Api.UpdateChannelTooLong({ channelId: big(502) })], users: [], chats: [chan(501), chan(502)], date: NOW + 1, seq: 0 }))];
        if (k === 2) return [res(r, BOOL_TRUE), ser(new Api.Updates({ updates: [new Api.UpdateNewMessage({ message: pm(9, "later"), pts: 101, ptsCount: 1 })], users: [user(7)], chats: [], date: NOW + 2, seq: 0 }))];
        return res(r, BOOL_TRUE);
      }
      if (q.className === "updates.GetChannelDifference") {
        const c = q.channel.channelId.toString(); asked.push(c + ":" + q.limit);
        if (c === "502") return huge(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 }));
        return res(r, new Api.updates.ChannelDifferenceEmpty({ final: true, pts: 50 }));
      }
      return res(r, BOOL_TRUE);
    }, [ops.catchUp, ops.trig, ops.poll, ops.poll, ops.trig, ops.poll, ops.poll]);
    const st = o.res.map((x: any) => x.status);
    expect(st.filter((s: number) => s < 0)).toEqual([]);
    expect(asked).toContain("501:100");
    expect(asked.filter((a) => a.startsWith("502:")).length).toBe(3);
    const msgs = [2, 3, 5, 6].reduce((n, i) => n + kinds(o, i, 1), 0);
    expect(msgs).toBeGreaterThanOrEqual(1);
  }, 60000);
});
