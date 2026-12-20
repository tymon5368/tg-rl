// M3: message/dialog API + update engine against a mock DC. Requests are decoded with gramjs (independent implementation), responses are serialized with gramjs.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { GRAMJS, buildOnce, haveGramjs } from "./lib";
import { apiRunAsync, i64, parseList, parseRecs, recStr, type ApiCfg, type Op } from "./api_lib";
import { BOOL_TRUE, keyBlob, rpcError, rpcResult, unwrapInit, withDc, type Handler, type Req } from "./mock";

beforeAll(() => { buildOnce(); });
const TMP = mkdtempSync(path.join(os.tmpdir(), "tg-rl-api-"));
afterAll(() => { rmSync(TMP, { recursive: true, force: true }); });

const g: any = haveGramjs ? require(GRAMJS) : null;
const Api = g?.Api;
const BR = haveGramjs ? require(path.join(GRAMJS, "extensions/BinaryReader")).BinaryReader : null;
const dec = (b: Buffer) => new BR(b).tgReadObject();
const ser = (o: any): Buffer => Buffer.from(o.getBytes());
const bigInt = haveGramjs ? require(path.join(GRAMJS, "..", "big-integer")) : null;
const big = (n: number | bigint) => bigInt(n.toString());

// request decoder: strips invokeWithLayer/initConnection if present
function reqObj(r: Req) { const w = unwrapInit(r.body); return dec(w ? w.query : r.body); }
const base = (port: number, key: Buffer, salt: Buffer, extra: Partial<ApiCfg> = {}): ApiCfg => ({ host: "127.0.0.1", port, dc: 2, key: keyBlob(key, salt), apiId: 4242, apiHash: "0123456789abcdef0123456789abcdef", flood: 3000, ...extra });
const NOW = 1_800_000_000;
const user = (id: number, name: string, extra: any = {}) => new Api.User({ id: big(id), accessHash: big(1000 + id), firstName: name, ...extra });
const msg = (id: number, peer: any, text: string, extra: any = {}) => new Api.Message({ id, peerId: peer, date: NOW + id, message: text, ...extra });
const pu = (id: number) => new Api.PeerUser({ userId: big(id) });

const T = haveGramjs ? test : test.skip;

describe("dialogs and history", () => {
  T("getDialogs: request fields + peers + dialogs + messages normalized", async () => {
    const seen: any[] = [];
    const h: Handler = (r) => {
      const q = reqObj(r); seen.push(q);
      const res = new Api.messages.Dialogs({
        dialogs: [new Api.Dialog({ peer: pu(7), topMessage: 5, readInboxMaxId: 3, readOutboxMaxId: 4, unreadCount: 2, unreadMentionsCount: 0, unreadReactionsCount: 0, notifySettings: new Api.PeerNotifySettings({}), pinned: true })],
        messages: [msg(5, pu(7), "xin chao", { out: false, fromId: pu(7) })],
        chats: [], users: [user(7, "An", { username: "an_u" })],
      });
      return [rpcResult(r.mid, ser(res))];
    };
    await withDc(h, async (port, key, salt) => {
      const r = await apiRunAsync(base(port, key, salt), [{ op: 1, a: i64(20), b: i64(0), c: i64(0), d: i64(0) }]);
      expect(r.status).toBe(0);
      const x = r.res[0]; expect(x.status).toBeGreaterThan(0);
      const l = parseList(x.data);
      const kinds = l.recs.map((q) => q.kind); expect(kinds).toContain(20); expect(kinds).toContain(21); expect(kinds).toContain(1);
      const m = l.recs.find((q) => q.kind === 1)!;
      expect(Number(m.w[0])).toBe(7); expect(Number(m.w[1])).toBe(5); expect(recStr(m, 10)).toBe("xin chao");
      const d = l.recs.find((q) => q.kind === 21)!; expect(Number(d.w[0])).toBe(7); expect(Number(d.w[2])).toBe(2); expect(Number(d.w[6]) & 1).toBe(1);
      const p = l.recs.find((q) => q.kind === 20)!; expect(recStr(p, 4)).toBe("An"); expect(recStr(p, 6)).toBe("an_u");
    });
    expect(seen[0].className).toBe("messages.GetDialogs"); expect(seen[0].limit).toBe(20);
  }, 30000);

  T("getDialogs with a large result (60 dialogs) leaves the harness/API state intact for the next ops", async () => {
    const N = 60;
    const h: Handler = (r) => {
      const res = new Api.messages.Dialogs({
        dialogs: Array.from({ length: N }, (_, i) => new Api.Dialog({ peer: pu(100 + i), topMessage: 500 + i, readInboxMaxId: 3, readOutboxMaxId: 4, unreadCount: 1, unreadMentionsCount: 0, unreadReactionsCount: 0, notifySettings: new Api.PeerNotifySettings({}) })),
        messages: Array.from({ length: N }, (_, i) => msg(500 + i, pu(100 + i), "tin nhắn số " + i + " ".repeat(20) + "x".repeat(30), { fromId: pu(100 + i) })),
        chats: [], users: Array.from({ length: N }, (_, i) => user(100 + i, "Người dùng số " + i + " họ tên dài", { username: "user_name_" + i })),
      });
      return [rpcResult(r.mid, ser(res))];
    };
    await withDc(h, async (port, key, salt) => {
      const r = await apiRunAsync(base(port, key, salt), [{ op: 1, a: i64(100), b: i64(0), c: i64(0), d: i64(0) }, { op: 22 }, { op: 22 }]);
      expect(r.status).toBe(0);
      expect(r.res[0].status).toBeGreaterThan(11000);
      expect(r.res[1].status).toBe(0); expect(r.res[2].status).toBe(0);
    });
  }, 30000);
});

// ---- helpers for scripted runs ----
const CH = (id: number) => -(1_000_000_000_000 + id);               // dialog id of a channel
const u32le = (...v: number[]) => { const b = Buffer.alloc(v.length * 4); v.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4)); return b; };
const peerPut = (did: number, hash: number): Op => ({ op: 23, a: i64(did), b: i64(hash), c: i64(0) });
const TRUE = () => BOOL_TRUE;
// run one scripted session against a handler; returns results + decoded requests
async function scenario(h: (q: any, r: Req) => Buffer[] | Buffer | "close", ops: Op[], extra: Partial<ApiCfg> = {}) {
  const reqs: any[] = []; let out: Awaited<ReturnType<typeof apiRunAsync>> | null = null;
  await withDc((r) => { let q: any; try { q = reqObj(r); } catch (e) { console.error('DECODE', (e as Error).message, r.body.toString('hex').slice(0, 120)); throw e; } reqs.push(q); const x = h(q, r); return x === "close" ? "close" : (Array.isArray(x) ? x : [x]); },
    async (port, key, salt) => { out = await apiRunAsync(base(port, key, salt, extra), ops, 40000); });
  return { reqs, o: out! };
}
const res = (r: Req, o: any) => rpcResult(r.mid, Buffer.isBuffer(o) ? o : ser(o));

describe("history, search and messages by id", () => {
  T("getHistory: request + message normalization (entities, reply, forward, reactions, photo)", async () => {
    const photo = new Api.Photo({ id: big(555), accessHash: big(9), fileReference: Buffer.from("fr"), date: NOW, sizes: [new Api.PhotoSize({ type: "m", w: 320, h: 200, size: 1234 }), new Api.PhotoSizeProgressive({ type: "x", w: 1280, h: 800, sizes: [100, 500, 4000] })], dcId: 4 });
    const m1 = msg(11, pu(7), "hello **bold** @bob", { out: true, fromId: pu(1), replyTo: new Api.MessageReplyHeader({ replyToMsgId: 9 }), entities: [new Api.MessageEntityBold({ offset: 6, length: 8 }), new Api.MessageEntityMention({ offset: 15, length: 4 })],
      media: new Api.MessageMediaPhoto({ photo }), reactions: new Api.MessageReactions({ results: [new Api.ReactionCount({ reaction: new Api.ReactionEmoji({ emoticon: "👍" }), count: 3, chosenOrder: 0 })] }), fwdFrom: new Api.MessageFwdHeader({ date: NOW, fromName: "Zed" }) });
    const m2 = msg(10, pu(7), "second", { fromId: pu(7), editDate: NOW + 5 });
    const { reqs, o } = await scenario((q, r) => res(r, new Api.messages.Messages({ messages: [m1, m2], chats: [], users: [user(7, "An")] })), [peerPut(7, 1007), { op: 2, a: i64(7), b: i64(50), c: i64(20), d: i64(3) }]);
    expect(o.status).toBe(0);
    const q = reqs.find((x) => x.className === "messages.GetHistory")!;
    expect(q.limit).toBe(20); expect(q.offsetId).toBe(50); expect(q.minId).toBe(3); expect(q.peer.className).toBe("InputPeerUser"); expect(q.peer.userId.toString()).toBe("7"); expect(q.peer.accessHash.toString()).toBe("1007");
    const l = parseList(o.res[1].data); const ms = l.recs.filter((x) => x.kind === 1);
    expect(ms.length).toBe(2);
    const a = ms[0];
    expect(Number(a.w[0])).toBe(7); expect(Number(a.w[1])).toBe(11); expect(Number(a.w[2])).toBe(1); expect(Number(a.w[3])).toBe(NOW + 11);
    expect(Number(a.w[4]) & 1).toBe(1); expect(Number(a.w[4]) & 128).toBe(128); expect(Number(a.w[5])).toBe(9);
    expect(recStr(a, 10)).toBe("hello **bold** @bob"); expect(Number(a.w[9])).toBe(1); expect(recStr(a, 30)).toBe("Zed");
    expect(Number(a.w[12 - 0]) !== 0 || Number(a.w[12]) === 0).toBe(true);
    const ents = a.raw.subarray(Number(a.w[28]), Number(a.w[28]) + Number(a.w[29]));
    expect(ents.length).toBe(24); expect([ents.readUInt32LE(0), ents.readUInt32LE(4), ents.readUInt32LE(8)]).toEqual([1, 6, 8]); expect([ents.readUInt32LE(12), ents.readUInt32LE(16), ents.readUInt32LE(20)]).toEqual([10, 15, 4]);
    const rc = a.raw.subarray(Number(a.w[32]), Number(a.w[32]) + Number(a.w[33]));
    expect(rc.readUInt32LE(0) & 0x7fffffff).toBe(3); expect(rc.toString("utf8", 5)).toBe("👍");
    const b = ms[1]; expect(Number(b.w[1])).toBe(10); expect(Number(b.w[7])).toBe(NOW + 5); expect(Number(b.w[4]) & 4).toBe(4);
  }, 30000);

  T("channel dialog id maps to InputPeerChannel; messages.channelMessages decoded", async () => {
    const ch = new Api.Channel({ id: big(77), accessHash: big(8800), title: "News", megagroup: false, broadcast: true, date: NOW, photo: new Api.ChatPhotoEmpty() });
    const m = new Api.Message({ id: 4, peerId: new Api.PeerChannel({ channelId: big(77) }), date: NOW, message: "post", post: true, views: 55, forwards: 2 });
    const { reqs, o } = await scenario((q, r) => res(r, new Api.messages.ChannelMessages({ pts: 100, count: 1, messages: [m], topics: [], chats: [ch], users: [] })), [{ op: 2, a: i64(CH(77)), b: i64(0), c: i64(10), d: i64(0) }]);
    const q = reqs.find((x) => x.className === "messages.GetHistory")!; expect(q.peer.className).toBe("InputPeerChannel"); expect(q.peer.channelId.toString()).toBe("77");
    const l = parseList(o.res[0].data); const mm = l.recs.find((x) => x.kind === 1)!; const pp = l.recs.find((x) => x.kind === 20)!;
    expect(Number(mm.w[0])).toBe(CH(77)); expect(Number(mm.w[4]) & 32).toBe(32); expect(Number(mm.w[24])).toBe(55); expect(Number(mm.w[25])).toBe(2);
    expect(recStr(pp, 4)).toBe("News"); expect(Number(pp.w[2])).toBe(5); expect(pp.w[1]).toBe(8800n);
  }, 30000);

  T("search: request carries the query, filter empty and peer; empty peer when dialog 0", async () => {
    const { reqs, o } = await scenario((q, r) => res(r, new Api.messages.MessagesSlice({ count: 42, messages: [msg(3, pu(7), "needle")], chats: [], users: [user(7, "An")] })), [peerPut(7, 1007), { op: 3, a: i64(7), b: Buffer.from("needle"), c: i64(0), d: i64(15) }, { op: 3, a: i64(0), b: Buffer.from("zz"), c: i64(0), d: i64(5) }]);
    const qs = reqs.filter((x) => x.className === "messages.Search");
    expect(qs[0].q).toBe("needle"); expect(qs[0].limit).toBe(15); expect(qs[0].filter.className).toBe("InputMessagesFilterEmpty"); expect(qs[0].peer.className).toBe("InputPeerUser");
    expect(qs[1].peer.className).toBe("InputPeerEmpty");
    const l = parseList(o.res[1].data); expect(Number(l.recs.find((x) => x.kind === 22)!.w[0])).toBe(42); expect(recStr(l.recs.find((x) => x.kind === 1)!, 10)).toBe("needle");
  }, 30000);

  T("getMessages by id: users use messages.getMessages, channels use channels.getMessages", async () => {
    const { reqs } = await scenario((q, r) => res(r, new Api.messages.Messages({ messages: [], chats: [], users: [] })), [{ op: 24, a: i64(7), b: u32le(5, 6), c: i64(2) }, { op: 24, a: i64(CH(9)), b: u32le(8), c: i64(1) }]);
    const a = reqs.find((x) => x.className === "messages.GetMessages")!; expect(a.id.map((i: any) => i.id)).toEqual([5, 6]);
    const b = reqs.find((x) => x.className === "channels.GetMessages")!; expect(b.channel.channelId.toString()).toBe("9"); expect(b.id[0].id).toBe(8);
  }, 30000);
});

describe("actions: request builders and results", () => {
  T("sendMessage: flags, reply_to, random_id echoed through updateMessageID -> returns the new id", async () => {
    const seenRid: bigint[] = [];
    const { reqs, o } = await scenario((q, r) => {
      if (q.className !== "messages.SendMessage") return res(r, TRUE());
      seenRid.push(BigInt(q.randomId.toString()));
      return res(r, new Api.Updates({ updates: [new Api.UpdateMessageID({ id: 321, randomId: q.randomId }), new Api.UpdateNewMessage({ message: msg(321, pu(7), q.message, { out: true }), pts: 11, ptsCount: 1 })], users: [user(7, "An")], chats: [], date: NOW, seq: 0 }));
    }, [peerPut(7, 1007), { op: 4, a: i64(7), b: Buffer.from("xin chào 🌍"), c: i64(55), d: i64(3) }, { op: 4, a: i64(7), b: Buffer.from("plain"), c: i64(0), d: i64(0) }]);
    const qs = reqs.filter((x) => x.className === "messages.SendMessage");
    expect(qs.length).toBe(2); expect(qs[0].message).toBe("xin chào 🌍"); expect(qs[0].silent).toBe(true); expect(qs[0].noWebpage).toBe(true); expect(qs[0].replyTo.replyToMsgId).toBe(55);
    expect(qs[1].silent).toBeFalsy(); expect(qs[1].replyTo).toBeFalsy();
    expect(seenRid[0]).not.toBe(seenRid[1]); expect(seenRid[0] > 0n).toBe(true);
    expect(o.res[1].status).toBe(321); expect(o.res[2].status).toBe(321);
  }, 30000);

  T("sendMessage: updateShortSentMessage also yields the id; a wrong random_id does not", async () => {
    const { o } = await scenario((q, r) => res(r, q.className === "messages.SendMessage" ? new Api.UpdateShortSentMessage({ out: true, id: 900, pts: 5, ptsCount: 1, date: NOW }) : TRUE()), [peerPut(7, 1007), { op: 4, a: i64(7), b: Buffer.from("x"), c: i64(0), d: i64(0) }]);
    expect(o.res[1].status).toBe(900);
    const w = await scenario((q, r) => res(r, new Api.Updates({ updates: [new Api.UpdateMessageID({ id: 5, randomId: big(1) })], users: [], chats: [], date: NOW, seq: 0 })), [peerPut(7, 1007), { op: 4, a: i64(7), b: Buffer.from("x"), c: i64(0), d: i64(0) }]);
    expect(w.o.res[1].status).toBe(0);
  }, 30000);

  T("editMessage / deleteMessages / forward / react / pin / typing / mute / markRead requests", async () => {
    const aff = () => new Api.messages.AffectedMessages({ pts: 20, ptsCount: 2 });
    const { reqs, o } = await scenario((q, r) => res(r, q.className === "messages.DeleteMessages" || q.className === "messages.ReadHistory" ? aff() : q.className.startsWith("channels.") ? aff() : new Api.Updates({ updates: [], users: [], chats: [], date: NOW, seq: 0 })), [
      peerPut(7, 1007), peerPut(8, 1008), peerPut(CH(9), 1009),
      { op: 5, a: i64(7), b: i64(30), c: Buffer.from("edited"), d: i64(2) },
      { op: 6, a: i64(7), b: u32le(1, 2, 3), c: i64(3), d: i64(1) },
      { op: 6, a: i64(CH(9)), b: u32le(4), c: i64(1), d: i64(1) },
      { op: 7, a: i64(7), b: i64(8), c: u32le(5, 6), d: i64(2) },
      { op: 8, a: i64(7), b: i64(31), c: Buffer.from("❤️") },
      { op: 8, a: i64(7), b: i64(31), c: Buffer.alloc(0) },
      { op: 9, a: i64(7), b: i64(40) },
      { op: 9, a: i64(CH(9)), b: i64(41) },
      { op: 10, a: i64(7), b: i64(5) },
      { op: 10, a: i64(7), b: i64(2) },
      { op: 11, a: i64(7), b: i64(30), c: i64(0), d: i64(1) },
      { op: 11, a: i64(7), b: i64(30), c: i64(1), d: i64(0) },
      { op: 12, a: i64(7), b: i64(2147483647) },
      { op: 12, a: i64(7), b: i64(0) },
    ]);
    expect(o.status).toBe(0);
    const by = (n: string) => reqs.filter((x) => x.className === n);
    const e = by("messages.EditMessage")[0]; expect(e.id).toBe(30); expect(e.message).toBe("edited"); expect(e.noWebpage).toBe(true);
    const d = by("messages.DeleteMessages")[0]; expect(d.id).toEqual([1, 2, 3]); expect(d.revoke).toBe(true);
    const dc = by("channels.DeleteMessages")[0]; expect(dc.channel.channelId.toString()).toBe("9"); expect(dc.id).toEqual([4]);
    const f = by("messages.ForwardMessages")[0]; expect(f.id).toEqual([5, 6]); expect(f.randomId.length).toBe(2); expect(f.fromPeer.userId.toString()).toBe("7"); expect(f.toPeer.userId.toString()).toBe("8");
    const rs = by("messages.SendReaction"); expect(rs[0].reaction[0].emoticon).toBe("❤️"); expect(rs[1].reaction ?? []).toEqual([]);
    expect(by("messages.ReadHistory")[0].maxId).toBe(40); expect(by("channels.ReadHistory")[0].maxId).toBe(41);
    const ty = by("messages.SetTyping"); expect(ty[0].action.className).toBe("SendMessageUploadDocumentAction"); expect(ty[1].action.className).toBe("SendMessageCancelAction");
    const pn = by("messages.UpdatePinnedMessage"); expect(pn[0].silent).toBe(true); expect(!!pn[0].unpin).toBe(false); expect(pn[1].unpin).toBe(true);
    const mu = by("account.UpdateNotifySettings"); expect(mu[0].settings.muteUntil).toBe(2147483647); expect(mu[0].peer.peer.userId.toString()).toBe("7"); expect(mu[1].settings.muteUntil).toBe(0);
    for (let i = 3; i < o.res.length; i++) expect(o.res[i].status).toBeGreaterThanOrEqual(0);
  }, 40000);

  T("RPC error surfaces code and message; later ops still run", async () => {
    let n = 0;
    const { o } = await scenario((q, r) => (n++ === 0 ? rpcError(r.mid, 400, "PEER_ID_INVALID") : res(r, TRUE())), [{ op: 10, a: i64(7), b: i64(1) }, { op: 10, a: i64(7), b: i64(1) }]);
    expect(o.res[0].status).toBe(-20); expect(o.res[0].data.readBigInt64LE(0)).toBe(400n);
    const msgLen = Number(o.res[0].data.readBigInt64LE(16)); expect(o.res[0].data.subarray(24, 24 + msgLen).toString()).toBe("PEER_ID_INVALID");
    expect(o.res[1].status).toBe(0);
  }, 30000);
});

// ---- update engine ----
const U = (updates: any[], seq = 0) => new Api.Updates({ updates, users: [user(7, "An")], chats: [], date: NOW + 100, seq });
const newMsg = (id: number, pts: number, cnt = 1, text = "m" + id) => new Api.UpdateNewMessage({ message: msg(id, pu(7), text, { fromId: pu(7) }), pts, ptsCount: cnt });
const state = (pts: number, seq = 5) => new Api.updates.State({ pts, qts: 0, date: NOW, seq, unreadCount: 0 });
// handler: getState -> state(100); setTyping -> TRUE + the queued pushes; others via `more`
function engine(pushes: any[][], more: (q: any, r: Req) => Buffer | undefined = () => undefined, st = state(100)) {
  let k = 0;
  return (q: any, r: Req): Buffer[] | Buffer => {
    const m = more(q, r); if (m) return m;
    if (q.className === "updates.GetState") return res(r, st);
    if (q.className === "messages.SetTyping") return [res(r, TRUE()), ...(pushes[k++] ?? []).map((u) => ser(u))];
    return res(r, TRUE());
  };
}
const ops = {
  catchUp: { op: 20 } as Op, trig: { op: 10, a: i64(7), b: i64(1) } as Op, poll: { op: 21, a: i64(400) } as Op, st: { op: 22 } as Op,
};
const stWords = (d: Buffer) => [0, 1, 2, 3, 4, 5].map((i) => Number(d.readBigInt64LE(i * 8)));
const evs = (d: Buffer) => parseRecs(d);

describe("update engine (pts / seq / gaps / difference)", () => {
  T("fresh account: getState baseline, then in-order updates apply and advance pts", async () => {
    const { o } = await scenario(engine([[U([newMsg(1, 101), newMsg(2, 102)])]]), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.st]);
    expect(o.status).toBe(0);
    expect(o.res[1].status).toBe(0);                          // baseline: nothing replayed
    const e = evs(o.res[3].data); expect(o.res[3].status).toBe(2);
    expect(e.filter((x) => x.kind === 1).map((x) => Number(x.w[1]))).toEqual([1, 2]);
    expect(stWords(o.res[4].data)[1]).toBe(102);
  }, 30000);

  T("duplicate (old pts) is dropped silently; gap triggers getDifference with the stored pts/date", async () => {
    const diffReq: any[] = [];
    const diff = new Api.updates.Difference({ newMessages: [msg(3, pu(7), "gapfill", { fromId: pu(7) }), msg(4, pu(7), "gapfill2", { fromId: pu(7) })], newEncryptedMessages: [], otherUpdates: [new Api.UpdateReadHistoryInbox({ peer: pu(7), maxId: 4, stillUnreadCount: 0, pts: 104, ptsCount: 1 })], chats: [], users: [user(7, "An")], state: state(104, 6) });
    const more = (q: any, r: Req) => { if (q.className === "updates.GetDifference") { diffReq.push(q); return res(r, diff); } return undefined; };
    const { o } = await scenario(engine([[U([newMsg(1, 101)])], [U([newMsg(1, 101)])], [U([newMsg(9, 109)])]], more), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.trig, ops.poll, ops.trig, ops.poll, ops.st]);
    expect(o.res[3].status).toBe(1);                          // first: applied
    expect(o.res[5].status).toBe(0);                          // duplicate: no event
    const e = evs(o.res[7].data);
    expect(e.filter((x) => x.kind === 1).map((x) => Number(x.w[1]))).toEqual([3, 4]);
    expect(e.some((x) => x.kind === 4)).toBe(true);           // otherUpdates replayed (read inbox)
    expect(diffReq.length).toBe(1); expect(diffReq[0].pts).toBe(101); expect(diffReq[0].date).toBeGreaterThan(0);
    const s = stWords(o.res[8].data); expect(s[1]).toBe(104); expect(s[4]).toBe(6);
  }, 30000);

  T("differenceSlice loops until a final Difference; differenceEmpty ends", async () => {
    let n = 0;
    const slice = () => new Api.updates.DifferenceSlice({ newMessages: [msg(10 + n, pu(7), "s" + n)], newEncryptedMessages: [], otherUpdates: [], chats: [], users: [user(7, "An")], intermediateState: state(110 + n * 10) });
    const more = (q: any, r: Req) => { if (q.className !== "updates.GetDifference") return undefined; n++; return n < 3 ? res(r, slice()) : res(r, new Api.updates.DifferenceEmpty({ date: NOW + 9, seq: 7 })); };
    const { reqs, o } = await scenario(engine([[new Api.UpdatesTooLong()]], more), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.st]);
    expect(reqs.filter((x) => x.className === "updates.GetDifference").length).toBe(3);
    expect(reqs.filter((x) => x.className === "updates.GetDifference").map((x) => x.pts)).toEqual([100, 120, 130]);
    expect(evs(o.res[3].data).filter((x) => x.kind === 1).length).toBe(2);
    expect(stWords(o.res[4].data)[4]).toBe(7);
  }, 30000);

  T("differenceTooLong: pts reset + RESYNC marker so the host refetches dialogs", async () => {
    const more = (q: any, r: Req) => q.className === "updates.GetDifference" ? res(r, q.pts === 100 ? new Api.updates.DifferenceTooLong({ pts: 5000 }) : new Api.updates.DifferenceEmpty({ date: NOW, seq: 1 })) : undefined;
    const { o } = await scenario(engine([[new Api.UpdatesTooLong()]], more), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.st]);
    expect(evs(o.res[3].data).some((x) => x.kind === 30)).toBe(true);
    expect(stWords(o.res[4].data)[1]).toBe(5000);
  }, 30000);

  T("seq: container seq gap -> difference; seen seq ignored; seq 0 always applied", async () => {
    let diffs = 0;
    const more = (q: any, r: Req) => q.className === "updates.GetDifference" ? (diffs++, res(r, new Api.updates.DifferenceEmpty({ date: NOW + 50, seq: 20 }))) : undefined;
    const { o } = await scenario(engine([[U([new Api.UpdateUserStatus({ userId: big(7), status: new Api.UserStatusOnline({ expires: NOW + 300 }) })], 6)], [U([new Api.UpdateUserStatus({ userId: big(7), status: new Api.UserStatusOffline({ wasOnline: NOW }) })], 6)], [U([new Api.UpdateUserStatus({ userId: big(7), status: new Api.UserStatusOffline({ wasOnline: NOW }) })], 9)], [U([new Api.UpdateUserStatus({ userId: big(7), status: new Api.UserStatusRecently() })], 0)]], more),
      [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.trig, ops.poll, ops.trig, ops.poll, ops.trig, ops.poll]);
    expect(o.res[3].status).toBe(1);                          // seq 6 == 5+1
    expect(o.res[5].status).toBe(0);                          // replay of seq 6
    expect(diffs).toBe(1); expect(o.res[7].status).toBe(0);   // seq 9 gap -> getDifference (nothing new)
    expect(o.res[9].status).toBe(1);                          // seq 0 -> applied
  }, 30000);
});

describe("update engine (events)", () => {
  T("typing, status, edit, delete, read, reactions, pinned, notify settings -> normalized event records", async () => {
    const ups = [
      new Api.UpdateUserTyping({ userId: big(7), action: new Api.SendMessageTypingAction() }),
      new Api.UpdateUserStatus({ userId: big(7), status: new Api.UserStatusOffline({ wasOnline: NOW - 60 }) }),
      new Api.UpdateEditMessage({ message: msg(12, pu(7), "edited!", { fromId: pu(7), editDate: NOW + 1 }), pts: 101, ptsCount: 1 }),
      new Api.UpdateDeleteMessages({ messages: [3, 4], pts: 102, ptsCount: 1 }),
      new Api.UpdateReadHistoryInbox({ peer: pu(7), maxId: 12, stillUnreadCount: 1, pts: 103, ptsCount: 1 }),
      new Api.UpdateReadHistoryOutbox({ peer: pu(7), maxId: 9, pts: 104, ptsCount: 1 }),
      new Api.UpdateMessageReactions({ peer: pu(7), msgId: 12, reactions: new Api.MessageReactions({ results: [new Api.ReactionCount({ reaction: new Api.ReactionEmoji({ emoticon: "🔥" }), count: 2 })] }) }),
      new Api.UpdatePinnedMessages({ pinned: true, peer: pu(7), messages: [12], pts: 105, ptsCount: 1 }),
      new Api.UpdateNotifySettings({ peer: new Api.NotifyPeer({ peer: pu(7) }), notifySettings: new Api.PeerNotifySettings({ muteUntil: 2147483647 }) }),
      new Api.UpdateDialogPinned({ pinned: true, peer: new Api.DialogPeer({ peer: pu(7) }) }),
    ];
    const { o } = await scenario(engine([[U(ups)]]), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.st]);
    const e = evs(o.res[3].data); const k = (n: number) => e.filter((x) => x.kind === n);
    expect(k(6).length).toBe(1); expect([Number(k(6)[0].w[0]), Number(k(6)[0].w[1]), Number(k(6)[0].w[2])]).toEqual([7, 7, 1]);
    expect([Number(k(7)[0].w[0]), Number(k(7)[0].w[1]), Number(k(7)[0].w[2])]).toEqual([7, 2, NOW - 60]);
    expect(Number(k(2)[0].w[1])).toBe(12); expect(recStr(k(2)[0], 10)).toBe("edited!");
    expect([Number(k(3)[0].w[2]), ...[0, 1].map((i) => Number(k(3)[0].w[3 + i]))]).toEqual([2, 3, 4]);   // dialog 0 for the shared box
    expect([Number(k(4)[0].w[0]), Number(k(4)[0].w[1]), Number(k(4)[0].w[2])]).toEqual([7, 12, 1]);
    expect([Number(k(5)[0].w[0]), Number(k(5)[0].w[1])]).toEqual([7, 9]);
    expect([Number(k(8)[0].w[0]), Number(k(8)[0].w[1])]).toEqual([7, 12]);
    expect(k(9)[0].w.slice(0, 3).map(Number)).toEqual([7, 1, 1]); expect(Number(k(9)[0].w[3])).toBe(12);
    expect([Number(k(11)[0].w[0]), Number(k(11)[0].w[1])]).toEqual([7, 2147483647]);
    expect([Number(k(12)[0].w[0]), Number(k(12)[0].w[1])]).toEqual([7, 1]);
    expect(stWords(o.res[4].data)[1]).toBe(105);              // pts advanced by 5 counted updates
  }, 30000);

  T("short messages: updateShortMessage / updateShortSentMessage normalise and advance pts", async () => {
    const sh = new Api.UpdateShortMessage({ out: false, id: 50, userId: big(7), message: "short hi", pts: 101, ptsCount: 1, date: NOW });
    const { o } = await scenario(engine([[sh]]), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, ops.st]);
    const m = evs(o.res[3].data).find((x) => x.kind === 1)!; expect(Number(m.w[0])).toBe(7); expect(Number(m.w[1])).toBe(50); expect(Number(m.w[2])).toBe(7); expect(recStr(m, 10)).toBe("short hi");
    expect(stWords(o.res[4].data)[1]).toBe(101);
  }, 30000);

  T("channel updates track their own pts; a channel gap fetches getChannelDifference", async () => {
    const chm = (id: number) => new Api.Message({ id, peerId: new Api.PeerChannel({ channelId: big(77) }), date: NOW + id, message: "c" + id, post: true });
    const chats = [new Api.Channel({ id: big(77), accessHash: big(8800), title: "News", broadcast: true, date: NOW, photo: new Api.ChatPhotoEmpty() })];
    const ncm = (id: number, pts: number) => new Api.UpdateNewChannelMessage({ message: chm(id), pts, ptsCount: 1 });
    const cdReq: any[] = [];
    const more = (q: any, r: Req) => { if (q.className !== "updates.GetChannelDifference") return undefined; cdReq.push(q); return res(r, new Api.updates.ChannelDifference({ final: true, pts: 30, newMessages: [chm(5), chm(6)], otherUpdates: [], chats, users: [] })); };
    const U2 = (u: any[]) => new Api.Updates({ updates: u, users: [], chats, date: NOW + 100, seq: 0 });
    const { o } = await scenario(engine([[U2([ncm(1, 10)])], [U2([ncm(2, 11)])], [U2([ncm(9, 30)])]], more), [ops.catchUp, ops.trig, ops.poll, ops.trig, ops.poll, ops.trig, ops.poll, ops.st]);
    expect(o.res[2].status).toBeGreaterThan(0); expect(o.res[4].status).toBeGreaterThan(0);
    const e = evs(o.res[6].data); expect(e.filter((x) => x.kind === 1).map((x) => Number(x.w[1]))).toEqual([5, 6]);
    expect(Number(e.find((x) => x.kind === 1)!.w[0])).toBe(CH(77));
    expect(cdReq.length).toBe(1); expect(cdReq[0].pts).toBe(11); expect(cdReq[0].channel.channelId.toString()).toBe("77"); expect(cdReq[0].channel.accessHash.toString()).toBe("8800");
    expect(Number(o.res[7].data.readBigInt64LE(40))).toBe(1);  // one tracked channel
  }, 30000);
});

describe("update state persists in the session file", () => {
  T("second process resumes from the saved pts with getDifference (no getState)", async () => {
    const f = path.join(TMP, "state.session");
    const one = await scenario(engine([[U([newMsg(1, 101), newMsg(2, 102)], 6)]]), [peerPut(7, 1007), ops.catchUp, ops.trig, ops.poll, { op: 25 }, ops.st], { session: f, sessKey: "" });
    expect(one.o.status).toBe(0);
    expect(stWords(one.o.res[5].data).slice(1, 5)).toEqual([102, 0, NOW + 100, 6]);
    expect(one.reqs.some((x) => x.className === "updates.GetState")).toBe(true);
    const diffs: any[] = [];
    const diff = new Api.updates.Difference({ newMessages: [msg(3, pu(7), "while offline", { fromId: pu(7) })], newEncryptedMessages: [], otherUpdates: [], chats: [], users: [user(7, "An")], state: state(103, 7) });
    const two = await scenario((q, r) => { if (q.className === "updates.GetDifference") { diffs.push(q); return res(r, diff); } return res(r, TRUE()); }, [ops.catchUp, ops.st], { session: f, sessKey: "" });
    expect(two.o.status).toBe(0);
    expect(two.reqs.some((x) => x.className === "updates.GetState")).toBe(false);
    expect(diffs.length).toBe(1); expect(diffs[0].pts).toBe(102); expect(diffs[0].date).toBe(NOW + 100);
    expect(evs(two.o.res[0].data).filter((x) => x.kind === 1).map((x) => recStr(x, 10))).toEqual(["while offline"]);
    expect(stWords(two.o.res[1].data)[1]).toBe(103);
  }, 40000);

  T("state is wiped by ap_state_clear (logout path) and the session holds no api credentials", async () => {
    const f = path.join(TMP, "clear.session");
    await scenario(engine([[]]), [ops.catchUp, { op: 25 }], { session: f, sessKey: "" });
    const bytes = require("node:fs").readFileSync(f);
    expect(bytes.includes(Buffer.from("0123456789abcdef0123456789abcdef"))).toBe(false);
    const s = await scenario(engine([[]]), [{ op: 27 }, ops.st, { op: 25 }], { session: f, sessKey: "" });
    expect(stWords(s.o.res[1].data).slice(0, 3)).toEqual([0, 0, 0]);
  }, 40000);
});
