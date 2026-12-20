// M3 (part 2): media download/upload, contacts, groups and channels against a mock DC. Requests decoded with gramjs, responses serialized with gramjs.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { GRAMJS, buildOnce, haveGramjs } from "./lib";
import { apiRunAsync, i64, parseList, type ApiCfg, type Op } from "./api_lib";
import { BOOL_TRUE, keyBlob, rpcError, rpcResult, unwrapInit, withDc, type Req } from "./mock";

beforeAll(() => { buildOnce(); });
const TMP = mkdtempSync(path.join(os.tmpdir(), "tg-rl-media-"));
afterAll(() => { rmSync(TMP, { recursive: true, force: true }); });

const g: any = haveGramjs ? require(GRAMJS) : null;
const Api = g?.Api;
const BR = haveGramjs ? require(path.join(GRAMJS, "extensions/BinaryReader")).BinaryReader : null;
const dec = (b: Buffer) => new BR(b).tgReadObject();
const ser = (o: any): Buffer => Buffer.from(o.getBytes());
const bigInt = haveGramjs ? require(path.join(GRAMJS, "..", "big-integer")) : null;
const big = (n: number | bigint) => bigInt(n.toString());
function reqObj(r: Req) { const w = unwrapInit(r.body); return dec(w ? w.query : r.body); }
const base = (port: number, key: Buffer, salt: Buffer, extra: Partial<ApiCfg> = {}): ApiCfg => ({ host: "127.0.0.1", port, dc: 2, key: keyBlob(key, salt), apiId: 4242, apiHash: "0123456789abcdef0123456789abcdef", flood: 3000, ...extra });
const NOW = 1_800_000_000;
const user = (id: number, name: string, extra: any = {}) => new Api.User({ id: big(id), accessHash: big(1000 + id), firstName: name, ...extra });
const CH = (id: number) => -(1_000_000_000_000 + id);
const peerPut = (did: number, hash: number): Op => ({ op: 23, a: i64(did), b: i64(hash), c: i64(0) });
const T = haveGramjs ? test : test.skip;
const res = (r: Req, o: any) => rpcResult(r.mid, Buffer.isBuffer(o) ? o : ser(o));

async function scenario(h: (q: any, r: Req, n: number) => Buffer[] | Buffer | "close", ops: Op[], extra: Partial<ApiCfg> = {}) {
  const reqs: any[] = []; let out: Awaited<ReturnType<typeof apiRunAsync>> | null = null;
  await withDc((r) => { const q = reqObj(r); reqs.push(q); const x = h(q, r, reqs.length); return x === "close" ? "close" : (Array.isArray(x) ? x : [x]); },
    async (port, key, salt) => { out = await apiRunAsync(base(port, key, salt, extra), ops, 40000); });
  return { reqs, o: out! };
}
// locator blob: kind, dc, thumb type, file reference, id, access_hash
function loc(kind: number, dc: number, id: bigint, hash: bigint, fref: string, thumb = "") {
  const b = Buffer.alloc(24 + fref.length); b[0] = kind; b[1] = dc; b[2] = thumb.length; Buffer.from(thumb).copy(b, 3); b[7] = fref.length;
  b.writeBigInt64LE(id, 8); b.writeBigInt64LE(hash, 16); Buffer.from(fref).copy(b, 24); return b;
}
const chunk = (d: Buffer) => ({ n: Number(d.readBigInt64LE(0)), err: Number(d.readBigInt64LE(8)), data: d.subarray(16, 16 + Number(d.readBigInt64LE(0))) });
const u32le = (...v: number[]) => { const b = Buffer.alloc(v.length * 4); v.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4)); return b; };

describe("media download", () => {
  T("getFile: document + photo locators, offset/limit, EOF as zero bytes", async () => {
    const payload = Buffer.from("0123456789abcdef");
    const { reqs, o } = await scenario((q, r) => res(r, new Api.upload.File({ type: new Api.storage.FileUnknown(), mtime: 0, bytes: q.offset.toString() === "16" ? Buffer.alloc(0) : payload })), [
      { op: 30, a: loc(2, 2, 777n, 888n, "fref1"), b: i64(0), c: i64(16) },
      { op: 30, a: loc(2, 2, 777n, 888n, "fref1"), b: i64(16), c: i64(16) },
      { op: 30, a: loc(1, 2, 555n, 666n, "pf", "x"), b: i64(4096), c: i64(8192) },
    ]);
    expect(o.status).toBe(0);
    const gf = reqs.filter((x) => x.className === "upload.GetFile");
    expect(gf[0].location.className).toBe("InputDocumentFileLocation"); expect(gf[0].location.id.toString()).toBe("777"); expect(gf[0].location.accessHash.toString()).toBe("888");
    expect(Buffer.from(gf[0].location.fileReference).toString()).toBe("fref1"); expect(gf[0].location.thumbSize).toBe(""); expect(gf[0].precise).toBe(true); expect(gf[0].limit).toBe(16);
    expect(gf[2].location.className).toBe("InputPhotoFileLocation"); expect(gf[2].location.thumbSize).toBe("x"); expect(gf[2].offset.toString()).toBe("4096");
    expect(chunk(o.res[0].data).data.toString()).toBe("0123456789abcdef"); expect(chunk(o.res[1].data).n).toBe(0);
  }, 30000);

  T("FILE_MIGRATE_4: export on the home DC, import on DC 4, retry; the next normal call goes back home", async () => {
    const order: string[] = [];
    const { o } = await scenario((q, r) => {
      order.push(q.className);
      if (q.className === "upload.GetFile" && order.filter((x) => x === "upload.GetFile").length === 1) return rpcError(r.mid, 303, "FILE_MIGRATE_4");
      if (q.className === "auth.ExportAuthorization") { expect(q.dcId).toBe(4); return res(r, new Api.auth.ExportedAuthorization({ id: big(4444), bytes: Buffer.from("exported-bytes") })); }
      if (q.className === "auth.ImportAuthorization") { expect(q.id.toString()).toBe("4444"); expect(Buffer.from(q.bytes).toString()).toBe("exported-bytes"); return res(r, new Api.auth.Authorization({ user: user(1, "Me") })); }
      if (q.className === "upload.GetFile") return res(r, new Api.upload.File({ type: new Api.storage.FileUnknown(), mtime: 0, bytes: Buffer.from("remote data") }));
      return res(r, new Api.messages.Messages({ messages: [], chats: [], users: [] }));
    }, [
      { op: 30, a: loc(2, 2, 1n, 2n, "fr"), b: i64(0), c: i64(4096) },
      { op: 30, a: loc(2, 4, 1n, 2n, "fr"), b: i64(0), c: i64(4096) },    // DC 4 already authorized: no second export
      { op: 2, a: i64(7), b: i64(0), c: i64(10), d: i64(0) },
    ]);
    expect(o.status).toBe(0);
    expect(order).toEqual(["upload.GetFile", "auth.ExportAuthorization", "auth.ImportAuthorization", "upload.GetFile", "upload.GetFile", "messages.GetHistory"]);
    expect(chunk(o.res[0].data).data.toString()).toBe("remote data"); expect(chunk(o.res[1].data).data.toString()).toBe("remote data"); expect(o.res[2].status).toBeGreaterThan(0);
  }, 40000);

  T("FILE_REFERENCE_EXPIRED comes back as an RPC error with code, message; limit/size checks", async () => {
    const { o } = await scenario((q, r) => rpcError(r.mid, 400, "FILE_REFERENCE_EXPIRED"), [
      { op: 30, a: loc(2, 2, 1n, 2n, "old"), b: i64(0), c: i64(1024) },
      { op: 30, a: loc(2, 2, 1n, 2n, "old"), b: i64(0), c: i64(0) },
      { op: 30, a: Buffer.alloc(8), b: i64(0), c: i64(1024) },
    ]);
    expect(o.res[0].status).toBe(-20); expect(Number(o.res[0].data.readBigInt64LE(0))).toBe(400); expect(o.res[0].data.subarray(24, 24 + Number(o.res[0].data.readBigInt64LE(16))).toString()).toBe("FILE_REFERENCE_EXPIRED");
    expect(o.res[1].status).toBe(-1); expect(o.res[2].status).toBe(-1);
  }, 30000);
});

describe("media upload", () => {
  T("saveFilePart / saveBigFilePart requests", async () => {
    const { reqs, o } = await scenario((q, r) => res(r, BOOL_TRUE), [
      { op: 31, a: i64(99), b: i64(0), c: i64(3 << 1), d: Buffer.from("part-zero") },
      { op: 31, a: i64(100), b: i64(2), c: i64((5 << 1) | 1), d: Buffer.from("big-part") },
      { op: 31, a: i64(101), b: i64(0), c: i64(2), d: Buffer.alloc(0) },
    ]);
    const a = reqs.find((x) => x.className === "upload.SaveFilePart")!; expect(a.fileId.toString()).toBe("99"); expect(a.filePart).toBe(0); expect(Buffer.from(a.bytes).toString()).toBe("part-zero");
    const b = reqs.find((x) => x.className === "upload.SaveBigFilePart")!; expect(b.fileId.toString()).toBe("100"); expect(b.filePart).toBe(2); expect(b.fileTotalParts).toBe(5);
    expect(o.res[0].status).toBe(0); expect(o.res[1].status).toBe(0); expect(o.res[2].status).toBe(-1);
  }, 30000);

  // descriptor: 14 words; strings referenced by offset into the blob after the descriptor
  const desc = (w: { fid: number; parts: number; big?: number; kind: number; w?: number; h?: number; dur?: number; flags?: number; name?: string; mime?: string; cap?: string }) => {
    const strs = Buffer.concat([Buffer.from(w.name ?? ""), Buffer.from(w.mime ?? ""), Buffer.from(w.cap ?? "")]);
    const d = Buffer.alloc(112);
    const set = (i: number, v: number) => d.writeBigInt64LE(BigInt(v), i * 8);
    const n = (w.name ?? "").length, m = (w.mime ?? "").length, c = (w.cap ?? "").length;
    set(0, w.fid); set(1, w.parts); set(2, w.big ?? 0); set(3, w.kind); set(4, w.w ?? 0); set(5, w.h ?? 0); set(6, w.dur ?? 0); set(7, w.flags ?? 0);
    set(8, 0); set(9, n); set(10, n); set(11, m); set(12, n + m); set(13, c);
    return { d, strs };
  };
  const sendIt = (x: ReturnType<typeof desc>, dialog = 7, reply = 0): Op => ({ op: 32, a: i64(dialog), b: x.d, c: x.strs, d: i64(reply) });
  const okUpd = (q: any, r: Req) => res(r, new Api.Updates({ updates: [new Api.UpdateMessageID({ id: 700, randomId: q.randomId })], users: [], chats: [], date: NOW, seq: 0 }));

  T("sendMedia: photo, document, video, voice, sticker, animation attribute sets", async () => {
    const ops = [peerPut(7, 1007),
      sendIt(desc({ fid: 1, parts: 3, kind: 1, name: "a.jpg", cap: "pic" }), 7, 55),
      sendIt(desc({ fid: 2, parts: 1, kind: 2, name: "r.pdf", mime: "application/pdf", cap: "doc", flags: 1 })),
      sendIt(desc({ fid: 3, parts: 2, big: 1, kind: 5, w: 1280, h: 720, dur: 125, name: "v.mp4", mime: "video/mp4", flags: 2 })),
      sendIt(desc({ fid: 4, parts: 1, kind: 3, dur: 7, name: "v.ogg", mime: "audio/ogg" })),
      sendIt(desc({ fid: 5, parts: 1, kind: 7, w: 512, h: 512, mime: "image/webp" })),
      sendIt(desc({ fid: 6, parts: 1, kind: 6, w: 100, h: 60, dur: 3, mime: "video/mp4" })),
      sendIt(desc({ fid: 7, parts: 1, kind: 8, w: 240, h: 240, dur: 9, mime: "video/mp4" })),
      { op: 32, a: i64(7), b: Buffer.alloc(112), c: Buffer.alloc(0), d: i64(0) }];
    const { reqs, o } = await scenario((q, r) => okUpd(q, r), ops);
    const sm = reqs.filter((x) => x.className === "messages.SendMedia");
    expect(sm.length).toBe(7);
    const [ph, doc, vid, voi, stk, gif, rnd] = sm;
    expect(ph.media.className).toBe("InputMediaUploadedPhoto"); expect(ph.media.file.className).toBe("InputFile"); expect(ph.media.file.id.toString()).toBe("1"); expect(ph.media.file.parts).toBe(3); expect(ph.media.file.name).toBe("a.jpg");
    expect(ph.message).toBe("pic"); expect(ph.replyTo.replyToMsgId).toBe(55);
    expect(doc.media.className).toBe("InputMediaUploadedDocument"); expect(doc.media.forceFile).toBe(true); expect(doc.media.mimeType).toBe("application/pdf"); expect(doc.silent).toBe(true);
    expect(doc.media.attributes.map((a: any) => a.className)).toEqual(["DocumentAttributeFilename"]); expect(doc.media.attributes[0].fileName).toBe("r.pdf");
    expect(vid.media.file.className).toBe("InputFileBig"); expect(vid.media.file.parts).toBe(2); expect(vid.media.spoiler).toBe(true);
    const va = vid.media.attributes[0]; expect(va.className).toBe("DocumentAttributeVideo"); expect(va.duration).toBe(125); expect(va.w).toBe(1280); expect(va.h).toBe(720); expect(va.supportsStreaming).toBe(true); expect(!!va.roundMessage).toBe(false);
    expect(vid.media.attributes[1].fileName).toBe("v.mp4");
    const ta = voi.media.attributes[0]; expect(ta.className).toBe("DocumentAttributeAudio"); expect(ta.voice).toBe(true); expect(ta.duration).toBe(7);
    expect(voi.media.attributes.length).toBe(1);   // voice: no file name attribute
    expect(stk.media.attributes[0].className).toBe("DocumentAttributeSticker"); expect(stk.media.attributes[0].stickerset.className).toBe("InputStickerSetEmpty");
    expect(gif.media.attributes.map((a: any) => a.className)).toEqual(["DocumentAttributeVideo", "DocumentAttributeAnimated"]);
    expect(rnd.media.attributes[0].roundMessage).toBe(true); expect(rnd.media.attributes[0].duration).toBe(9);
    for (let i = 1; i <= 7; i++) expect(o.res[i].status).toBe(700);
    expect(o.res[8].status).toBe(-1);
  }, 60000);
});

describe("contacts and groups", () => {
  const rec = (d: Buffer) => parseList(d).recs;
  T("contacts, resolveUsername, search", async () => {
    const { reqs, o } = await scenario((q, r) => {
      if (q.className === "contacts.GetContacts") return res(r, new Api.contacts.Contacts({ contacts: [new Api.Contact({ userId: big(5), mutual: true })], savedCount: 0, users: [user(5, "Cuong", { contact: true })] }));
      if (q.className === "contacts.ResolveUsername") return res(r, new Api.contacts.ResolvedPeer({ peer: new Api.PeerChannel({ channelId: big(9) }), chats: [new Api.Channel({ id: big(9), accessHash: big(99), title: "Chan", broadcast: true, date: NOW, photo: new Api.ChatPhotoEmpty() })], users: [] }));
      return res(r, new Api.contacts.Found({ myResults: [], results: [new Api.PeerUser({ userId: big(6) })], chats: [], users: [user(6, "Dung")] }));
    }, [{ op: 34 }, { op: 35, a: Buffer.from("somechan") }, { op: 36, a: Buffer.from("dun"), b: i64(10) }, { op: 35, a: Buffer.alloc(0) }]);
    expect(reqs.find((x) => x.className === "contacts.ResolveUsername")!.username).toBe("somechan"); expect(reqs.find((x) => x.className === "contacts.Search")!.q).toBe("dun");
    expect(rec(o.res[0].data).filter((x) => x.kind === 20).length).toBe(1); expect(rec(o.res[0].data)[0].w[0]).toBe(5n);
    const rp = rec(o.res[1].data).find((x) => x.kind === 20)!; expect(Number(rp.w[0])).toBe(CH(9)); expect(rp.w[1]).toBe(99n);
    expect(rec(o.res[2].data)[0].w[0]).toBe(6n); expect(o.res[3].status).toBe(-1);
  }, 30000);

  T("peer info: channel, group, user", async () => {
    const { reqs, o } = await scenario((q, r) => {
      if (q.className === "channels.GetFullChannel") return res(r, new Api.messages.ChatFull({ fullChat: new Api.ChannelFull({ id: big(9), about: "about chan", participantsCount: 1234, adminsCount: 3, kickedCount: 2, bannedCount: 1, readInboxMaxId: 0, readOutboxMaxId: 0, unreadCount: 0, chatPhoto: new Api.PhotoEmpty({ id: big(0) }), notifySettings: new Api.PeerNotifySettings({}), botInfo: [], pinnedMsgId: 88, linkedChatId: big(10), slowmodeSeconds: 30, pts: 1, canViewParticipants: true }), chats: [], users: [] }));
      if (q.className === "messages.GetFullChat") return res(r, new Api.messages.ChatFull({ fullChat: new Api.ChatFull({ id: big(3), about: "grp", participants: new Api.ChatParticipants({ chatId: big(3), participants: [new Api.ChatParticipantCreator({ userId: big(1) }), new Api.ChatParticipant({ userId: big(2), inviterId: big(1), date: NOW })], version: 1 }), notifySettings: new Api.PeerNotifySettings({}) }), chats: [], users: [user(1, "A"), user(2, "B")] }));
      return res(r, new Api.users.UserFull({ fullUser: new Api.UserFull({ id: big(7), about: "bio", settings: new Api.PeerSettings({}), notifySettings: new Api.PeerNotifySettings({}), commonChatsCount: 4, pinnedMsgId: 12 }), chats: [], users: [user(7, "An")] }));
    }, [peerPut(CH(9), 99), { op: 37, a: i64(CH(9)) }, { op: 37, a: i64(-3) }, peerPut(7, 1007), { op: 37, a: i64(7) }]);
    expect(reqs.map((x) => x.className)).toEqual(["channels.GetFullChannel", "messages.GetFullChat", "users.GetFullUser"]);
    const c = rec(o.res[1].data).find((x) => x.kind === 23)!;
    expect([c.w[0], c.w[3], c.w[4], c.w[5], c.w[6], c.w[7], c.w[10], c.w[11]]).toEqual([BigInt(CH(9)), 1234n, 3n, 88n, 10n, 30n, 2n, 1n]);
    expect(c.raw.subarray(Number(c.w[1]), Number(c.w[1]) + Number(c.w[2])).toString()).toBe("about chan");
    const gp = rec(o.res[2].data).find((x) => x.kind === 23)!; expect(gp.w[3]).toBe(2n);
    const up = rec(o.res[4].data).find((x) => x.kind === 23)!; expect(up.w[8]).toBe(4n); expect(up.w[5]).toBe(12n);
  }, 30000);

  T("members: channel participants (roles) and basic-group participants", async () => {
    const { reqs, o } = await scenario((q, r) => {
      if (q.className === "channels.GetParticipants") return res(r, new Api.channels.ChannelParticipants({ count: 4, participants: [
        new Api.ChannelParticipantCreator({ userId: big(1), adminRights: new Api.ChatAdminRights({}) }), new Api.ChannelParticipantAdmin({ userId: big(2), promotedBy: big(1), date: NOW, adminRights: new Api.ChatAdminRights({}), inviterId: big(1) }),
        new Api.ChannelParticipant({ userId: big(3), date: NOW + 1 }), new Api.ChannelParticipantBanned({ left: false, peer: new Api.PeerUser({ userId: big(4) }), kickedBy: big(1), date: NOW + 2, bannedRights: new Api.ChatBannedRights({ untilDate: 0 }) })], chats: [], users: [user(1, "A"), user(2, "B"), user(3, "C"), user(4, "D")] }));
      return res(r, new Api.messages.ChatFull({ fullChat: new Api.ChatFull({ id: big(3), about: "", participants: new Api.ChatParticipants({ chatId: big(3), participants: [new Api.ChatParticipantAdmin({ userId: big(8), inviterId: big(1), date: NOW }), new Api.ChatParticipant({ userId: big(9), inviterId: big(8), date: NOW + 3 })], version: 1 }), notifySettings: new Api.PeerNotifySettings({}) }), chats: [], users: [user(8, "H"), user(9, "I")] }));
    }, [peerPut(CH(9), 99), { op: 38, a: i64(CH(9)), b: i64(0), c: i64(50) }, { op: 38, a: i64(-3), b: i64(0), c: i64(50) }, { op: 38, a: i64(7), b: i64(0), c: i64(50) }]);
    const gp = reqs.find((x) => x.className === "channels.GetParticipants")!; expect(gp.filter.className).toBe("ChannelParticipantsRecent"); expect(gp.limit).toBe(50); expect(gp.channel.channelId.toString()).toBe("9");
    const m1 = rec(o.res[1].data).filter((x) => x.kind === 24).map((x) => [Number(x.w[1]), Number(x.w[2]), Number(x.w[3]), Number(x.w[4])]);
    expect(m1).toEqual([[1, 2, 0, 0], [2, 3, 1, NOW], [3, 1, 0, NOW + 1], [4, 4, 1, NOW + 2]]);
    const m2 = rec(o.res[2].data).filter((x) => x.kind === 24).map((x) => [Number(x.w[1]), Number(x.w[2]), Number(x.w[3])]);
    expect(m2).toEqual([[8, 3, 1], [9, 1, 8]]); expect(o.res[3].status).toBe(-1);
  }, 30000);

  T("join, leave, title, add/remove member, delete history", async () => {
    const upd = () => new Api.Updates({ updates: [], users: [], chats: [], date: NOW, seq: 0 });
    const { reqs, o } = await scenario((q, r) => {
      if (q.className === "messages.DeleteHistory") return res(r, new Api.messages.AffectedHistory({ pts: 30 + n_dh++, ptsCount: 1, offset: n_dh < 3 ? 5 : 0 }));
      if (q.className === "messages.AddChatUser") return res(r, new Api.messages.InvitedUsers({ updates: upd(), missingInvitees: [] }));
      if (q.className === "channels.InviteToChannel") return res(r, new Api.messages.InvitedUsers({ updates: upd(), missingInvitees: [] }));
      return res(r, upd());
    }, [peerPut(CH(9), 99), peerPut(7, 1007), peerPut(8, 1008),
      { op: 39, a: i64(CH(9)) }, { op: 40, a: i64(CH(9)) }, { op: 40, a: i64(-3) }, { op: 41, a: i64(CH(9)), b: Buffer.from("New title") }, { op: 41, a: i64(-3), b: Buffer.from("Grp") },
      { op: 42, a: i64(CH(9)), b: i64(7) }, { op: 42, a: i64(-3), b: i64(7) }, { op: 43, a: i64(CH(9)), b: i64(8) }, { op: 43, a: i64(-3), b: i64(8) },
      { op: 44, a: i64(7), b: i64(1), c: i64(3) }, { op: 39, a: i64(7) }]);
    const by = (n: string) => reqs.filter((x) => x.className === n);
    expect(by("channels.JoinChannel")[0].channel.channelId.toString()).toBe("9"); expect(by("channels.LeaveChannel")[0].channel.accessHash.toString()).toBe("99");
    const dcu = by("messages.DeleteChatUser"); expect(dcu[0].chatId.toString()).toBe("3"); expect(dcu[0].userId.className).toBe("InputUserSelf");
    expect(by("channels.EditTitle")[0].title).toBe("New title"); expect(by("messages.EditChatTitle")[0].title).toBe("Grp"); expect(by("messages.EditChatTitle")[0].chatId.toString()).toBe("3");
    expect(by("channels.InviteToChannel")[0].users[0].userId.toString()).toBe("7"); expect(by("messages.AddChatUser")[0].userId.userId.toString()).toBe("7"); expect(by("messages.AddChatUser")[0].fwdLimit).toBe(100);
    const eb = by("channels.EditBanned")[0]; expect(eb.participant.userId.toString()).toBe("8"); expect(eb.bannedRights.viewMessages).toBe(true);
    expect(dcu[1].userId.userId.toString()).toBe("8");
    const dh = by("messages.DeleteHistory"); expect(dh.length).toBe(3); expect(dh[0].justClear).toBe(true); expect(dh[0].revoke).toBeFalsy(); expect(dh[0].maxId).toBe(3);
    expect(o.res[12].status).toBe(0); expect(o.res[13].status).toBe(-1);
    for (let i = 3; i <= 12; i++) expect(o.res[i].status).toBeGreaterThanOrEqual(0);
  }, 60000);
});
let n_dh = 0;
