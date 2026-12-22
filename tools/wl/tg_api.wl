module tg_api;
cap DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_client::cl_call(4);
import tg_client::cl_res_off(4);
import tg_client::cl_state(4);
import tg_client::cl_req(4);
import tg_client::cl_ws_total(4);
import tg_client::cl_uq_pop(4);
import tg_client::cl_uq_count(4);
import tg_client::cl_uq_lost(4);
import tg_client::cl_decode(4);
import tg_client::cl_pump(4);
import tg_client::cl_save(4);
import tg_client::cl_home(4);
import tg_client::cl_dc(4);
import tg_client::cl_connect(4);
import tg_client::cl_close(4);
import tg_client::cl_key_drop(4);
import tg_tl::tl_decode(4);
import tg_tl::tl_count(4);
import tg_tl::tp_kind(4);
import tg_tl::tp_id(4);
import tg_tl::tp_w2(4);
import tg_tl::tp_w3(4);
import tg_tl::tp_next(4);
import tg_tl::tp_find(4);
import tg_tl::tp_i32(4);
import tg_tl::tp_i64(4);
import tg_tl::tp_span(4);
import tg_crypto::rand(4);
import tg_net::unix_now(0);
include "prelude.wl";
include "tl_ids.wl";

// API layer (M3): peers + access_hash cache, normalized message/dialog/peer records, history/dialogs/search, send/edit/delete/forward/react/
// read/typing/pin/mute, and (tg_api_upd section) the update engine: pts/qts/seq/date state, gap detection, getDifference/getChannelDifference
// catch-up and an event queue. Everything here is plain wl: i64 values, memory offsets, no floats, no allocation (workspace carved by ap_init).
//
// Output records (list calls and events) share one wire format, all words little-endian i64:
//   record = total_len | kind | word[0..n) | string bytes ...       (total_len is a multiple of 8; strings are referenced by (offset, len)
//   relative to the start of the record; offset 0 = absent)
// A list call answers with:  nrec | err | record*   (see ap_out).

const SSP = 0xE000;
const W_CUR = 0xC100; const W_END = 0xC108; const W_ERR = 0xC110;
const CL_REQ = 0xC200; const CL_REQCAP = 0xC208;
const DID_CH = 1000000000000;       // channel dialog id = -(DID_CH + channel_id); chat = -chat_id; user = user_id

// ---- state (fixed low memory, 0xC900..0xCFFF) ----
const AP_OBB = 0xC900; const AP_OBC = 0xC908; const AP_OBE = 0xC910; const AP_OBERR = 0xC918; const AP_OBN = 0xC920;
const AP_EQB = 0xC928; const AP_EQH = 0xC930; const AP_EQT = 0xC938; const AP_EQLOST = 0xC940; const AP_EQN = 0xC948;
const AP_PRB = 0xC950; const AP_PRN = 0xC958;
const AP_SV0 = 0xC960;     // saved sink: 5 words
const AP_DIRTY = 0xC9B0; const AP_NEEDDIFF = 0xC990; const AP_SENTID = 0xC998; const AP_RANDID = 0xC9A0; const AP_INIT = 0xC9A8;
const AP_CHQ = 0xD600;     // channel catch-up queue [512 B]: count + CHQ_N ids (8 + 63 * 8). Own block: at 0xCA00 32 ids (264 B) overran AP_MW
const CHQ_N = 63;
const AP_CHOVF = 0xD110;   // 1 = the queue was full at some point: a sweep over every known channel runs once it is drained
const AP_CHW = 0xD140;     // unix time before which no getChannelDifference is sent (account-wide FLOOD_WAIT); 0xD148..0xD1BF unused
const AP_CHWI = 0xD118;
const AP_CHSTALL = 0xD120; // 1 = the last catch-up stopped early (flood wait / transient server error): ap_poll must still pump for new updates
const AP_SWEEPI = 0xD128;  // overflow sweep progress: index into the pts table
const AP_SWEEPW = 0xD130;  // (unused)
const AP_SWEEPT = 0xD138;  // consecutive 5xx failures of the channel the sweep is on
const AP_MW = 0xCB00;      // message scratch: 40 words [320 B]
const AP_LOC1 = 0xCC40;    // [320 B]
const AP_LOC2 = 0xCD80;    // [320 B]
const AP_NAME = 0xCEC0;    // [320 B]
const AP_EVN = 0xD000;     // events produced by the last processing pass
const EQ_SZ = 2097152; const OB_SZ = 3145728; const PEERS_N = 8192;

func ap_ws_total() { return EQ_SZ + OB_SZ + PEERS_N * 32; }

// ---- tape helpers ----
func tf(r, f) { return tp_find(r, f, 0, 0); }
func tI(r) { return tp_i32(r, 0, 0, 0); }
func tL(r) { return tp_i64(r, 0, 0, 0); }
func tS(r) { return tp_span(r, 0, 0, 0); }
func tid(r) { return tp_id(r, 0, 0, 0); }
func tnx(r) { return tp_next(r, 0, 0, 0); }
func tcnt(r) { return tp_w2(r, 0, 0, 0); }
func gI(r, f, d) { let c = tp_find(r, f, 0, 0); if (c < 0) { return d; } return tp_i32(c, 0, 0, 0); }
func gL(r, f, d) { let c = tp_find(r, f, 0, 0); if (c < 0) { return d; } return tp_i64(c, 0, 0, 0); }
func has(r, f) { return tp_find(r, f, 0, 0) >= 0; }
func hb(r, f) { if (tp_find(r, f, 0, 0) >= 0) { return 1; } return 0; }
// IEEE-754 double (bits) -> non-negative integer (truncated); 0 for negative/NaN/huge
func f64i(bits) {
  let e = ((bits >> 52) & 0x7FF) - 1023;
  if (e < 0 || e > 62 || (bits >> 63) != 0) { return 0; }
  let m = (bits & 0xFFFFFFFFFFFFF) | 0x10000000000000;
  if (e >= 52) { return m << (e - 52); }
  return m >> (52 - e);
}

// ---- writer for requests (same cursor words as tg_client) ----
func w_at(o, cap) { st64le(W_CUR, o); st64le(W_END, o + cap); st64le(W_ERR, 0); return o; }
func w_room(n) { if (ld64le(W_CUR) + n > ld64le(W_END)) { st64le(W_ERR, TG_ERR_TOO_BIG); return 0; } return 1; }
func w_u32(v) { if (w_room(4)) { let c = ld64le(W_CUR); st32le(c, v); st64le(W_CUR, c + 4); } return 0; }
func w_i64(v) { if (w_room(8)) { let c = ld64le(W_CUR); st64le(c, v); st64le(W_CUR, c + 8); } return 0; }
func w_bytes(src, len) { if (w_room(len + 8)) { let c = ld64le(W_CUR); let n = tlw_bytes(c, src, len); st64le(W_CUR, c + n); } return 0; }
func w_raw(src, len) { if (w_room(len)) { let c = ld64le(W_CUR); cpy(c, src, len); st64le(W_CUR, c + len); } return 0; }
func w_done(base) { if (ld64le(W_ERR) < 0) { return ld64le(W_ERR); } return ld64le(W_CUR) - base; }
func rq_begin() { return w_at(ld64le(CL_REQ), ld64le(CL_REQCAP)); }
func w_bool(v) { if (v) { w_u32(0x997275b5); } else { w_u32(0xbc799737); } return 0; }
func w_vec_i32(off, n) { w_u32(0x1cb5c415); w_u32(n); let i = 0; while (i < n) { w_u32(ld32le(off + i * 4)); i += 1; } return 0; }

// ---- output builder (records) ----
func ob_room(n) { if (ld64le(AP_OBERR) < 0) { return 0; } if (ld64le(AP_OBC) + n > ld64le(AP_OBE)) { st64le(AP_OBERR, TG_ERR_TOO_BIG); return 0; } return 1; }
func ob_begin() {
  let b = ld64le(AP_OBB);
  st64le(AP_OBC, b + 16); st64le(AP_OBE, b + OB_SZ); st64le(AP_OBERR, 0); st64le(AP_OBN, 0);
  return 0;
}
func ob_finish() {
  let b = ld64le(AP_OBB);
  st64le(b, ld64le(AP_OBN)); st64le(b + 8, ld64le(AP_OBERR));
  if (ld64le(AP_OBERR) < 0) { return ld64le(AP_OBERR); }
  return ld64le(AP_OBC) - b;
}
func rec_open(kind, nw) {
  let need = 16 + nw * 8;
  if (ob_room(need + 8) == 0) { return -1; }
  let p = ld64le(AP_OBC);
  zero(p, need); st64le(p + 8, kind);
  st64le(AP_OBC, p + need);
  return p;
}
func rec_w(p, i, v) { if (p >= 0) { st64le(p + 16 + i * 8, v); } return 0; }
// append a string; returns its offset relative to the record (0 = empty/none)
func rec_str(p, src, len) {
  if (p < 0 || len <= 0) { return 0; }
  if (ob_room(len + 16) == 0) { return 0; }
  let c = ld64le(AP_OBC);
  cpy(c, src, len);
  st64le(AP_OBC, c + len);
  return c - p;
}
func rec_strw(p, wi, src, len) { let o = rec_str(p, src, len); rec_w(p, wi, o); rec_w(p, wi + 1, o == 0 ? 0 : len); return 0; }
func rec_close(p) {
  if (p < 0) { return 0; }
  let c = ld64le(AP_OBC);
  let e = (c + 7) & ~7;
  if (ob_room(e - c + 8)) { while (c < e) { mem[c] = 0; c += 1; } st64le(AP_OBC, e); st64le(p, e - p); st64le(AP_OBN, ld64le(AP_OBN) + 1); }
  return 0;
}

// ---- event queue (linear queue of records; sink swap) ----
func ev_begin() {
  if (ld64le(AP_EQH) >= ld64le(AP_EQT)) { st64le(AP_EQH, 0); st64le(AP_EQT, 0); }
  st64le(AP_SV0, ld64le(AP_OBC)); st64le(AP_SV0 + 8, ld64le(AP_OBE)); st64le(AP_SV0 + 16, ld64le(AP_OBERR)); st64le(AP_SV0 + 24, ld64le(AP_OBN));
  let b = ld64le(AP_EQB); let h = ld64le(AP_EQH); let t = ld64le(AP_EQT);
  if (EQ_SZ - t < 262144 && h > 0) { let i = 0; let n = t - h; while (i < n) { mem[b + i] = mem[b + h + i]; i += 1; } t -= h; h = 0; st64le(AP_EQH, 0); st64le(AP_EQT, t); }
  st64le(AP_OBC, b + t); st64le(AP_OBE, b + EQ_SZ); st64le(AP_OBERR, 0); st64le(AP_OBN, 0);
  if (EQ_SZ - t < 262144) { st64le(AP_OBERR, TG_ERR_TOO_BIG); }
  return 0;
}
func ev_end() {
  if (ld64le(AP_OBERR) < 0 || ld64le(AP_OBN) == 0) { if (ld64le(AP_OBERR) < 0) { st64le(AP_EQLOST, 1); } }
  else { st64le(AP_EQT, ld64le(AP_OBC) - ld64le(AP_EQB)); st64le(AP_EQN, ld64le(AP_EQN) + ld64le(AP_OBN)); st64le(AP_EVN, ld64le(AP_EVN) + ld64le(AP_OBN)); }
  st64le(AP_OBC, ld64le(AP_SV0)); st64le(AP_OBE, ld64le(AP_SV0 + 8)); st64le(AP_OBERR, ld64le(AP_SV0 + 16)); st64le(AP_OBN, ld64le(AP_SV0 + 24));
  return 0;
}

// ---- peers ----
func pr_slot(key) {
  let k = key ^ (key >> 20) ^ (key >> 40);
  return ((k * 2654435761) >> 3) & (PEERS_N - 1);
}
// entry address for key (existing or the free slot to use), 0 when the table is full
func pr_find(key) {
  let b = ld64le(AP_PRB);
  let i = pr_slot(key); let n = 0;
  while (n < PEERS_N) {
    let a = b + i * 32;
    let k = ld64le(a);
    if (k == key || k == 0) { return a; }
    i = (i + 1) & (PEERS_N - 1); n += 1;
  }
  return 0;
}
func pr_put(key, hash, info) {
  if (key == 0) { return TG_ERR_ARG; }
  let a = pr_find(key); if (a == 0) { return TG_ERR_TOO_BIG; }
  if (ld64le(a) == 0) { st64le(a, key); st64le(AP_PRN, ld64le(AP_PRN) + 1); }
  if (hash != 0 || ld64le(a + 8) == 0) { st64le(a + 8, hash); }
  if (info != 0) { st64le(a + 16, info); }
  return 0;
}
func pr_get(key) { let a = pr_find(key); if (a == 0 || ld64le(a) != key) { return 0; } return a; }

func peer_id(pr) {
  if (pr < 0) { return 0; }
  let id = tid(pr);
  if (id == C_peerUser) { return gL(pr, F_peerUser_user_id, 0); }
  if (id == C_peerChat) { return 0 - gL(pr, F_peerChat_chat_id, 0); }
  if (id == C_peerChannel) { return 0 - DID_CH - gL(pr, F_peerChannel_channel_id, 0); }
  return 0;
}
func did_is_user(d) { return d > 0; }
func did_is_chat(d) { return d < 0 && d > 0 - DID_CH; }
func did_is_channel(d) { return d <= 0 - DID_CH; }
func did_channel(d) { return 0 - d - DID_CH; }
func did_chat(d) { return 0 - d; }
func self_id() { return ld64le(SSP + 16); }

// ---- input peers ----
func w_input_user(uid) {
  if (uid == self_id()) { w_u32(C_inputUserSelf); return 0; }
  let a = pr_get(uid);
  w_u32(C_inputUser); w_i64(uid); w_i64(a == 0 ? 0 : ld64le(a + 8));
  return 0;
}
func w_input_channel(cid) {
  let a = pr_get(0 - DID_CH - cid);
  w_u32(C_inputChannel); w_i64(cid); w_i64(a == 0 ? 0 : ld64le(a + 8));
  return 0;
}
func w_input_peer(did) {
  if (did_is_user(did)) {
    if (did == self_id()) { w_u32(C_inputPeerSelf); return 0; }
    let a = pr_get(did);
    w_u32(C_inputPeerUser); w_i64(did); w_i64(a == 0 ? 0 : ld64le(a + 8));
  } else if (did_is_channel(did)) {
    let a = pr_get(did);
    w_u32(C_inputPeerChannel); w_i64(did_channel(did)); w_i64(a == 0 ? 0 : ld64le(a + 8));
  } else { w_u32(C_inputPeerChat); w_i64(did_chat(did)); }
  return 0;
}

// ---- peer records (kind 20): words 0 dialog_id 1 access_hash 2 kind(1 user 2 bot 3 group 4 supergroup 5 channel 6 forbidden) 3 flags
//   4/5 title (users: "first last") 6/7 username 8/9 phone 10 members 11 status(1 online 2 offline 3 recently 4 last week 5 last month) 12 status_ts 13 photo_id 14 photo_dc
const PEERW = 16;
func user_status(u, p) {
  let s = tf(u, F_user_status);
  if (s < 0) { return 0; }
  let id = tid(s);
  if (id == C_userStatusOnline) { rec_w(p, 11, 1); rec_w(p, 12, gI(s, F_userStatusOnline_expires, 0)); }
  else if (id == C_userStatusOffline) { rec_w(p, 11, 2); rec_w(p, 12, gI(s, F_userStatusOffline_was_online, 0)); }
  else if (id == C_userStatusRecently) { rec_w(p, 11, 3); }
  else if (id == C_userStatusLastWeek) { rec_w(p, 11, 4); }
  else if (id == C_userStatusLastMonth) { rec_w(p, 11, 5); }
  return 0;
}
func emit_user(u, only_new) {
  if (tid(u) != C_user) { return 0; }
  let id = gL(u, F_user_id, 0); if (id == 0) { return 0; }
  let min = hb(u, F_user_min);
  let hash = gL(u, F_user_access_hash, 0);
  let old = pr_get(id);
  if (min == 0 && has(u, F_user_access_hash)) { pr_put(id, hash, hb(u, F_user_bot) ? 2 : 1); }
  else if (old == 0) { pr_put(id, 0, hb(u, F_user_bot) ? 2 : 1); }
  if (only_new && old != 0) { return 0; }
  let p = rec_open(20, PEERW);
  rec_w(p, 0, id); rec_w(p, 1, min ? 0 : hash); rec_w(p, 2, hb(u, F_user_bot) ? 2 : 1);
  let fl = 0;
  if (hb(u, F_user_self)) { fl |= 1; } if (hb(u, F_user_contact)) { fl |= 2; } if (hb(u, F_user_mutual_contact)) { fl |= 4; }
  if (hb(u, F_user_deleted)) { fl |= 8; } if (hb(u, F_user_verified)) { fl |= 16; } if (hb(u, F_user_premium)) { fl |= 32; }
  if (hb(u, F_user_scam) || hb(u, F_user_fake)) { fl |= 64; } if (min) { fl |= 2048; } if (hb(u, F_user_restricted)) { fl |= 4096; } if (hb(u, F_user_support)) { fl |= 16384; }
  rec_w(p, 3, fl);
  // title = first [space] last
  let n = 0; let c = tf(u, F_user_first_name);
  if (c >= 0) { let sp = tS(c); let l = sp_len(sp); if (l > 140) { l = 140; } cpy(AP_NAME, sp_off(sp), l); n = l; }
  c = tf(u, F_user_last_name);
  if (c >= 0) { let sp = tS(c); let l = sp_len(sp); if (l > 140) { l = 140; } if (l > 0) { if (n > 0) { mem[AP_NAME + n] = 32; n += 1; } cpy(AP_NAME + n, sp_off(sp), l); n += l; } }
  rec_strw(p, 4, AP_NAME, n);
  c = tf(u, F_user_username); if (c >= 0) { let sp = tS(c); rec_strw(p, 6, sp_off(sp), sp_len(sp)); }
  c = tf(u, F_user_phone); if (c >= 0) { let sp = tS(c); rec_strw(p, 8, sp_off(sp), sp_len(sp)); }
  user_status(u, p);
  c = tf(u, F_user_photo);
  if (c >= 0 && tid(c) == C_userProfilePhoto) { rec_w(p, 13, gL(c, F_userProfilePhoto_photo_id, 0)); rec_w(p, 14, gI(c, F_userProfilePhoto_dc_id, 0)); }
  rec_close(p);
  return 1;
}
func emit_chat(ch, only_new) {
  let id = tid(ch);
  let did = 0; let kind = 3; let fl = 0; let hash = 0; let tt = -1; let un = -1; let members = 0; let ph = -1;
  if (id == C_chat) {
    did = 0 - gL(ch, F_chat_id, 0); tt = tf(ch, F_chat_title); members = gI(ch, F_chat_participants_count, 0); ph = tf(ch, F_chat_photo);
    if (hb(ch, F_chat_creator)) { fl |= 256; } if (hb(ch, F_chat_left)) { fl |= 128; } if (hb(ch, F_chat_deactivated)) { fl |= 8192; } if (hb(ch, F_chat_noforwards)) { fl |= 512; }
  } else if (id == C_chatForbidden) { did = 0 - gL(ch, F_chatForbidden_id, 0); kind = 6; tt = tf(ch, F_chatForbidden_title); }
  else if (id == C_channel) {
    did = 0 - DID_CH - gL(ch, F_channel_id, 0); kind = hb(ch, F_channel_broadcast) ? 5 : 4; tt = tf(ch, F_channel_title); un = tf(ch, F_channel_username);
    members = gI(ch, F_channel_participants_count, 0); ph = tf(ch, F_channel_photo); hash = gL(ch, F_channel_access_hash, 0);
    if (hb(ch, F_channel_creator)) { fl |= 256; } if (hb(ch, F_channel_left)) { fl |= 128; } if (hb(ch, F_channel_verified)) { fl |= 16; } if (hb(ch, F_channel_noforwards)) { fl |= 512; }
    if (hb(ch, F_channel_forum)) { fl |= 1024; } if (hb(ch, F_channel_min)) { fl |= 2048; } if (hb(ch, F_channel_restricted)) { fl |= 4096; } if (hb(ch, F_channel_scam) || hb(ch, F_channel_fake)) { fl |= 64; }
  } else if (id == C_channelForbidden) { did = 0 - DID_CH - gL(ch, F_channelForbidden_id, 0); kind = 6; tt = tf(ch, F_channelForbidden_title); hash = gL(ch, F_channelForbidden_access_hash, 0); }
  else { return 0; }
  if (did == 0) { return 0; }
  let old = pr_get(did);
  if (did_is_channel(did)) { if ((fl & 2048) == 0 && hash != 0) { pr_put(did, hash, kind); } else if (old == 0) { pr_put(did, 0, kind); } }
  else if (old == 0) { pr_put(did, 0, kind); }
  if (only_new && old != 0) { return 0; }
  let p = rec_open(20, PEERW);
  rec_w(p, 0, did); rec_w(p, 1, (fl & 2048) != 0 ? 0 : hash); rec_w(p, 2, kind); rec_w(p, 3, fl); rec_w(p, 10, members);
  if (tt >= 0) { let sp = tS(tt); rec_strw(p, 4, sp_off(sp), sp_len(sp)); }
  if (un >= 0) { let sp = tS(un); rec_strw(p, 6, sp_off(sp), sp_len(sp)); }
  if (ph >= 0 && tid(ph) == C_chatPhoto) { rec_w(p, 13, gL(ph, F_chatPhoto_photo_id, 0)); rec_w(p, 14, gI(ph, F_chatPhoto_dc_id, 0)); }
  rec_close(p);
  return 1;
}
// users / chats: tape records of the two vectors (or -1). only_new: emit only peers that were not cached yet.
func harvest(users, chats, only_new) {
  let n = 0;
  if (users >= 0) { let c = users + 1; let i = 0; let cnt = tcnt(users); while (i < cnt) { n += emit_user(c, only_new); c = tnx(c); i += 1; } }
  if (chats >= 0) { let c = chats + 1; let i = 0; let cnt = tcnt(chats); while (i < cnt) { n += emit_chat(c, only_new); c = tnx(c); i += 1; } }
  return n;
}

// ---- message scratch (AP_MW) -> record ----
// words: 0 dialog 1 msg_id 2 from 3 date 4 flags 5 reply_to 6 fwd_from 7 edit_date 8 grouped_id 9 media_kind 10/11 text 12/13 media locator 14 size 15 w 16 h
//   17 duration 18/19 mime 20/21 file name 22/23 thumb locator 24 views 25 forwards 26 service action ctor 27 reply_top 28/29 entities(packed 3 x u32: type,offset,length; UTF-16 units)
//   30/31 forward-from name 32/33 reactions(packed: u32 count|chosen<<31, u8 len, emoji utf8)
// flags: 1 out 2 mentioned 4 edited 8 pinned 16 silent 32 post 64 media_unread 128 forwarded 256 service 512 reply 1024 noforwards 2048 from_scheduled
const MWN = 36;
const MF_OUT = 1; const MF_MENT = 2; const MF_EDITED = 4; const MF_PINNED = 8; const MF_SILENT = 16; const MF_POST = 32; const MF_UNREAD = 64; const MF_FWD = 128; const MF_SVC = 256; const MF_REPLY = 512; const MF_NOFWD = 1024;
func mw_clear() { zero(AP_MW, 40 * 8); return 0; }
func mw(i, v) { st64le(AP_MW + i * 8, v); return 0; }
func mwg(i) { return ld64le(AP_MW + i * 8); }
func mw_str(i, sp) { mw(i, sp_off(sp)); mw(i + 1, sp_len(sp)); return 0; }

func ent_code(id) {
  if (id == C_messageEntityBold) { return 1; } if (id == C_messageEntityItalic) { return 2; } if (id == C_messageEntityCode) { return 3; }
  if (id == C_messageEntityPre) { return 4; } if (id == C_messageEntityUnderline) { return 5; } if (id == C_messageEntityStrike) { return 6; }
  if (id == C_messageEntitySpoiler) { return 7; } if (id == C_messageEntityTextUrl) { return 8; } if (id == C_messageEntityUrl) { return 9; } if (id == C_messageEntityMention) { return 10; }
  return 0;
}
func rec_pack_ents(p, wi, vec) {
  if (p < 0 || vec < 0) { return 0; }
  let cnt = tcnt(vec); if (cnt > 400) { cnt = 400; }
  let start = ld64le(AP_OBC); let n = 0;
  let c = vec + 1; let i = 0;
  while (i < tcnt(vec) && n < cnt) {
    let code = ent_code(tid(c));
    if (code != 0) {
      if (ob_room(24) == 0) { return 0; }
      let o = ld64le(AP_OBC);
      st32le(o, code); st32le(o + 4, gI(c, 0, 0)); st32le(o + 8, gI(c, 1, 0));    // every entity constructor starts with offset, length
      st64le(AP_OBC, o + 12); n += 1;
    }
    c = tnx(c); i += 1;
  }
  if (n > 0) { rec_w(p, wi, start - p); rec_w(p, wi + 1, n * 12); }
  return 0;
}
func rec_pack_reacts(p, wi, vec) {
  if (p < 0 || vec < 0) { return 0; }
  let start = ld64le(AP_OBC); let used = 0;
  let c = vec + 1; let i = 0; let cnt = tcnt(vec);
  while (i < cnt && i < 40) {
    let rr = tf(c, F_reactionCount_reaction);
    let cc = gI(c, F_reactionCount_count, 0);
    if (hb(c, F_reactionCount_chosen_order)) { cc |= 0x80000000; }
    if (rr >= 0 && tid(rr) == C_reactionEmoji) {
      let sp = tS(tf(rr, F_reactionEmoji_emoticon)); let l = sp_len(sp);
      if (l > 0 && l < 60 && ob_room(l + 16)) {
        let o = ld64le(AP_OBC);
        st32le(o, cc); mem[o + 4] = l; cpy(o + 5, sp_off(sp), l);
        st64le(AP_OBC, o + 5 + l); used += 5 + l;
      }
    }
    c = tnx(c); i += 1;
  }
  if (used > 0) { rec_w(p, wi, start - p); rec_w(p, wi + 1, used); }
  return 0;
}
func mw_flush(kind) {
  let p = rec_open(kind, MWN);
  if (p < 0) { return 0; }
  let i = 0;
  while (i < MWN) {
    if (i == 10 || i == 12 || i == 18 || i == 20 || i == 22 || i == 30) { rec_strw(p, i, mwg(i), mwg(i + 1)); i += 2; }
    else if (i == 28 || i == 32) { i += 2; }
    else { rec_w(p, i, mwg(i)); i += 1; }
  }
  if (mwg(28) > 0) { rec_pack_ents(p, 28, mwg(28) - 1); }
  if (mwg(32) > 0) { rec_pack_reacts(p, 32, mwg(32) - 1); }
  rec_close(p);
  return 1;
}

// ---- media ----
// locator blob: [0]=kind (1 photo, 2 document) [1]=dc [2]=thumb type length (0..4) [3..7)=thumb type [7]=file_reference length [8..16)=id [16..24)=access_hash [24..)=file_reference
func loc_make(dst, kinddc, id, hash) {
  zero(dst, 24);
  mem[dst] = kinddc & 255; mem[dst + 1] = (kinddc >> 8) & 255; st64le(dst + 8, id); st64le(dst + 16, hash);
  return 24;
}
func loc_set(dst, thumb_sp, fref_sp, z) {
  let tl = sp_len(thumb_sp); if (tl > 4) { tl = 4; }
  mem[dst + 2] = tl; cpy(dst + 3, sp_off(thumb_sp), tl);
  let fl = sp_len(fref_sp);
  if (fl > 250) { return 0; }
  mem[dst + 7] = fl; cpy(dst + 24, sp_off(fref_sp), fl);
  return 24 + fl;
}
// best photo size among a `sizes` / `thumbs` vector: out words in AP_TMPS: 0 full rec 1 thumb(<=320) rec
const AP_TMPS = 0xD080;
func pick_sizes(vec) {
  st64le(AP_TMPS, -1); st64le(AP_TMPS + 8, -1);
  if (vec < 0) { return 0; }
  let c = vec + 1; let i = 0; let cnt = tcnt(vec);
  let bf = 0; let bt = 0;
  while (i < cnt) {
    let id = tid(c);
    let w = 0; let h = 0; let ok = 0;
    if (id == C_photoSize) { w = gI(c, F_photoSize_w, 0); h = gI(c, F_photoSize_h, 0); ok = 1; }
    else if (id == C_photoSizeProgressive) { w = gI(c, F_photoSizeProgressive_w, 0); h = gI(c, F_photoSizeProgressive_h, 0); ok = 1; }
    else if (id == C_photoCachedSize) { w = gI(c, F_photoCachedSize_w, 0); h = gI(c, F_photoCachedSize_h, 0); ok = 0; }
    if (ok) {
      let a = w * h;
      if (a > bf) { bf = a; st64le(AP_TMPS, c); }
      let mx = w; if (h > mx) { mx = h; }
      if (mx <= 320 && a > bt) { bt = a; st64le(AP_TMPS + 8, c); }
    }
    c = tnx(c); i += 1;
  }
  if (ld64le(AP_TMPS + 8) < 0) { // nothing <= 320: take the smallest
    let c2 = vec + 1; let j = 0; let sm = 0;
    while (j < cnt) {
      let id2 = tid(c2); let w2 = 0; let h2 = 0; let ok2 = 0;
      if (id2 == C_photoSize) { w2 = gI(c2, F_photoSize_w, 0); h2 = gI(c2, F_photoSize_h, 0); ok2 = 1; }
      else if (id2 == C_photoSizeProgressive) { w2 = gI(c2, F_photoSizeProgressive_w, 0); h2 = gI(c2, F_photoSizeProgressive_h, 0); ok2 = 1; }
      if (ok2 && (sm == 0 || w2 * h2 < sm)) { sm = w2 * h2; st64le(AP_TMPS + 8, c2); }
      c2 = tnx(c2); j += 1;
    }
  }
  return 0;
}
func size_type_span(c) {
  let id = tid(c);
  if (id == C_photoSize) { return tS(tf(c, F_photoSize_type)); }
  if (id == C_photoSizeProgressive) { return tS(tf(c, F_photoSizeProgressive_type)); }
  return 0;
}
func size_bytes(c) {
  let id = tid(c);
  if (id == C_photoSize) { return gI(c, F_photoSize_size, 0); }
  if (id == C_photoSizeProgressive) { let v = tf(c, F_photoSizeProgressive_sizes); if (v < 0 || tcnt(v) == 0) { return 0; } return tI(v + tcnt(v)); }
  return 0;
}
func nm_photo(ph) {
  if (ph < 0 || tid(ph) != C_photo) { return 0; }
  mw(9, 1);
  let id = gL(ph, F_photo_id, 0); let hash = gL(ph, F_photo_access_hash, 0); let dc = gI(ph, F_photo_dc_id, 0);
  let fr = tS(tf(ph, F_photo_file_reference));
  pick_sizes(tf(ph, F_photo_sizes));
  let f = ld64le(AP_TMPS); let t = ld64le(AP_TMPS + 8);
  if (f >= 0) {
    loc_make(AP_LOC1, 1 | (dc << 8), id, hash);
    let n = loc_set(AP_LOC1, size_type_span(f), fr, 0);
    if (n > 0) { mw(12, AP_LOC1); mw(13, n); }
    if (tid(f) == C_photoSize) { mw(15, gI(f, F_photoSize_w, 0)); mw(16, gI(f, F_photoSize_h, 0)); } else { mw(15, gI(f, F_photoSizeProgressive_w, 0)); mw(16, gI(f, F_photoSizeProgressive_h, 0)); }
    mw(14, size_bytes(f));
  }
  if (t >= 0) {
    loc_make(AP_LOC2, 1 | (dc << 8), id, hash);
    let n2 = loc_set(AP_LOC2, size_type_span(t), fr, 0);
    if (n2 > 0) { mw(22, AP_LOC2); mw(23, n2); }
  }
  return 1;
}
func nm_document(d) {
  if (d < 0 || tid(d) != C_document) { return 0; }
  let id = gL(d, F_document_id, 0); let hash = gL(d, F_document_access_hash, 0); let dc = gI(d, F_document_dc_id, 0);
  let fr = tS(tf(d, F_document_file_reference));
  mw(14, gL(d, F_document_size, 0));
  let sp = tS(tf(d, F_document_mime_type)); mw_str(18, sp);
  // attributes
  let kind = 7; let voice = 0; let round = 0; let video = 0; let audio = 0; let sticker = 0; let anim = 0;
  let av = tf(d, F_document_attributes);
  if (av >= 0) {
    let c = av + 1; let i = 0; let cnt = tcnt(av);
    while (i < cnt) {
      let aid = tid(c);
      if (aid == C_documentAttributeFilename) { mw_str(20, tS(tf(c, F_documentAttributeFilename_file_name))); }
      else if (aid == C_documentAttributeVideo) {
        video = 1; if (hb(c, F_documentAttributeVideo_round_message)) { round = 1; }
        let dc2 = tf(c, F_documentAttributeVideo_duration); if (dc2 >= 0) { mw(17, f64i(tL(dc2))); }
        mw(15, gI(c, F_documentAttributeVideo_w, 0)); mw(16, gI(c, F_documentAttributeVideo_h, 0));
      }
      else if (aid == C_documentAttributeAudio) { audio = 1; if (hb(c, F_documentAttributeAudio_voice)) { voice = 1; } mw(17, gI(c, F_documentAttributeAudio_duration, 0)); }
      else if (aid == C_documentAttributeSticker) { sticker = 1; }
      else if (aid == C_documentAttributeAnimated) { anim = 1; }
      else if (aid == C_documentAttributeImageSize) { if (mwg(15) == 0) { mw(15, gI(c, F_documentAttributeImageSize_w, 0)); mw(16, gI(c, F_documentAttributeImageSize_h, 0)); } }
      c = tnx(c); i += 1;
    }
  }
  if (sticker) { kind = 5; } else if (video && round) { kind = 8; } else if (video && anim) { kind = 6; } else if (video) { kind = 2; }
  else if (audio && voice) { kind = 3; } else if (audio) { kind = 4; } else if (anim) { kind = 6; }
  mw(9, kind);
  loc_make(AP_LOC1, 2 | (dc << 8), id, hash);
  let n = loc_set(AP_LOC1, 0, fr, 0);
  if (n > 0) { mw(12, AP_LOC1); mw(13, n); }
  pick_sizes(tf(d, F_document_thumbs));
  let t = ld64le(AP_TMPS + 8);
  if (t >= 0) {
    loc_make(AP_LOC2, 2 | (dc << 8), id, hash);
    let n2 = loc_set(AP_LOC2, size_type_span(t), fr, 0);
    if (n2 > 0) { mw(22, AP_LOC2); mw(23, n2); }
  }
  return 1;
}
func nm_media(m) {
  if (m < 0) { return 0; }
  let id = tid(m);
  if (id == C_messageMediaPhoto) { if (nm_photo(tf(m, F_messageMediaPhoto_photo)) == 0) { mw(9, 14); } }
  else if (id == C_messageMediaDocument) { if (nm_document(tf(m, F_messageMediaDocument_document)) == 0) { mw(9, 14); } }
  else if (id == C_messageMediaGeo || id == C_messageMediaGeoLive) { mw(9, 9); }
  else if (id == C_messageMediaContact) { mw(9, 10); mw_str(20, tS(tf(m, F_messageMediaContact_first_name))); mw_str(18, tS(tf(m, F_messageMediaContact_phone_number))); }
  else if (id == C_messageMediaWebPage) { mw(9, 11); }
  else if (id == C_messageMediaPoll) { mw(9, 12); }
  else if (id == C_messageMediaVenue) { mw(9, 13); }
  else if (id == C_messageMediaDice) { mw(9, 15); }
  else if (id == C_messageMediaEmpty) { mw(9, 0); }
  else { mw(9, 14); }
  return 0;
}

// ---- messages -> scratch ----
func msg_peer(m) {
  if (tid(m) == C_messageService) { return peer_id(tf(m, F_messageService_peer_id)); }
  return peer_id(tf(m, F_message_peer_id));
}
func nm_reply(rh) {
  if (rh < 0 || tid(rh) != C_messageReplyHeader) { return 0; }
  let rid = gI(rh, F_messageReplyHeader_reply_to_msg_id, 0);
  mw(5, rid); mw(27, gI(rh, F_messageReplyHeader_reply_to_top_id, 0));
  if (rid != 0) { return MF_REPLY; }
  return 0;
}
func nm_fwd(fh) {
  if (fh < 0) { return 0; }
  mw(6, peer_id(tf(fh, F_messageFwdHeader_from_id)));
  let nm = tf(fh, F_messageFwdHeader_from_name); if (nm >= 0) { mw_str(30, tS(nm)); }
  return MF_FWD;
}
// fills the scratch from a Message tape record; 0 when it is messageEmpty / not a message
func nm_message(m) {
  mw_clear();
  let id = tid(m);
  let fl = 0; let did = 0; let from = 0;
  if (id == C_message) {
    did = peer_id(tf(m, F_message_peer_id)); from = peer_id(tf(m, F_message_from_id));
    if (hb(m, F_message_out)) { fl |= MF_OUT; } if (hb(m, F_message_mentioned)) { fl |= MF_MENT; } if (hb(m, F_message_media_unread)) { fl |= MF_UNREAD; }
    if (hb(m, F_message_silent)) { fl |= MF_SILENT; } if (hb(m, F_message_post)) { fl |= MF_POST; } if (hb(m, F_message_pinned)) { fl |= MF_PINNED; }
    if (hb(m, F_message_noforwards)) { fl |= MF_NOFWD; } if (hb(m, F_message_from_scheduled)) { fl |= 2048; }
    mw(1, gI(m, F_message_id, 0)); mw(3, gI(m, F_message_date, 0));
    let tx = tf(m, F_message_message); if (tx >= 0) { mw_str(10, tS(tx)); }
    let ed = gI(m, F_message_edit_date, 0); if (ed != 0) { mw(7, ed); fl |= MF_EDITED; }
    mw(8, gL(m, F_message_grouped_id, 0)); mw(24, gI(m, F_message_views, 0)); mw(25, gI(m, F_message_forwards, 0));
    fl |= nm_reply(tf(m, F_message_reply_to)); fl |= nm_fwd(tf(m, F_message_fwd_from));
    nm_media(tf(m, F_message_media));
    let ev = tf(m, F_message_entities); if (ev >= 0 && tcnt(ev) > 0) { mw(28, ev + 1); }
    let rx = tf(m, F_message_reactions);
    if (rx >= 0) { let rv = tf(rx, F_messageReactions_results); if (rv >= 0 && tcnt(rv) > 0) { mw(32, rv + 1); } }
  } else if (id == C_messageService) {
    did = peer_id(tf(m, F_messageService_peer_id)); from = peer_id(tf(m, F_messageService_from_id));
    fl |= MF_SVC;
    if (hb(m, F_messageService_out)) { fl |= MF_OUT; } if (hb(m, F_messageService_mentioned)) { fl |= MF_MENT; } if (hb(m, F_messageService_media_unread)) { fl |= MF_UNREAD; }
    if (hb(m, F_messageService_silent)) { fl |= MF_SILENT; } if (hb(m, F_messageService_post)) { fl |= MF_POST; }
    mw(1, gI(m, F_messageService_id, 0)); mw(3, gI(m, F_messageService_date, 0));
    fl |= nm_reply(tf(m, F_messageService_reply_to));
    let ac = tf(m, F_messageService_action); if (ac >= 0) { mw(26, tid(ac)); }
  } else { return 0; }
  if (from == 0 && (fl & MF_OUT) != 0) { from = self_id(); }
  if (from == 0 && did > 0 && (fl & MF_OUT) == 0) { from = did; }
  mw(0, did); mw(2, from); mw(4, fl);
  return 1;
}
// every message of a Vector<Message> as a record of `kind`; returns the number emitted
func emit_msgs(vec, kind) {
  if (vec < 0) { return 0; }
  let c = vec + 1; let i = 0; let n = 0; let cnt = tcnt(vec);
  while (i < cnt) { if (nm_message(c)) { n += mw_flush(kind); } c = tnx(c); i += 1; }
  return n;
}

// ---- update state (blob at cl_state(): +0 version +8 pts +16 qts +24 date +32 seq +40 nchan +48.. (channel_id, pts) x <=200) ----
const ST = 0xE800;
const ST_MAXCH = 200;
func st_ok() { return ld64le(ST) == 1; }
func st_set(pts, qts, date, seq) { st64le(ST, 1); st64le(ST + 8, pts); st64le(ST + 16, qts); st64le(ST + 24, date); st64le(ST + 32, seq); st64le(AP_DIRTY, 1); return 0; }
func ch_find(cid) {
  let n = ld64le(ST + 40); let i = 0;
  while (i < n) { let a = ST + 48 + i * 16; if (ld64le(a) == cid) { return a; } i += 1; }
  return 0;
}
func ch_set(cid, pts) {
  let a = ch_find(cid);
  if (a == 0) {
    let n = ld64le(ST + 40);
    if (n >= ST_MAXCH) { cpy(ST + 48, ST + 64, (n - 1) * 16); n -= 1; }
    a = ST + 48 + n * 16; st64le(a, cid); st64le(ST + 40, n + 1);
  }
  st64le(a + 8, pts); st64le(AP_DIRTY, 1);
  return 0;
}
func ch_bump(cid, pts) { let a = ch_find(cid); if (a == 0 || ld64le(a + 8) < pts) { ch_set(cid, pts); } return 0; }
func chq_add(cid) {
  let n = ld64le(AP_CHQ); let i = 0;
  while (i < n) { if (ld64le(AP_CHQ + 8 + i * 8) == cid) { return 0; } i += 1; }
  if (n >= CHQ_N) {
    // no room: remember the channel in the pts table when it has a free slot (unknown ones get pts 1, like a first catch-up; never evict a tracked channel) so the overflow sweep in run_catchup reaches it
    if (ch_find(cid) == 0 && ld64le(ST + 40) < ST_MAXCH) { ch_set(cid, 1); }
    st64le(AP_CHOVF, 1); st64le(AP_NEEDDIFF, 1); return 0;
  }
  st64le(AP_CHQ + 8 + n * 8, cid); st64le(AP_CHQ, n + 1);
  return 0;
}
// 1 = apply, 0 = duplicate or gap (gap schedules a catch-up)
func pts_chk(cid, pts, cnt) {
  if (cid == 0) {
    if (st_ok() == 0) { return 1; }
    let l = ld64le(ST + 8);
    if (l + cnt == pts) { st64le(ST + 8, pts); st64le(AP_DIRTY, 1); return 1; }
    if (l + cnt > pts) { return 0; }
    st64le(AP_NEEDDIFF, 1); return 0;
  }
  let a = ch_find(cid);
  if (a == 0) { ch_set(cid, pts); return 1; }
  let l2 = ld64le(a + 8);
  if (l2 + cnt == pts) { st64le(a + 8, pts); st64le(AP_DIRTY, 1); return 1; }
  if (l2 + cnt > pts) { return 0; }
  chq_add(cid); return 0;
}

// ---- events ----
// kinds: 1 MSG_NEW 2 MSG_EDIT 3 DELETE[dialog,count,0,ids..] 4 READ_INBOX[dialog,max_id,unread] 5 READ_OUTBOX[dialog,max_id] 6 TYPING[dialog,from,action]
//   7 STATUS[user,status,ts] 8 REACTIONS[dialog,msg_id,packed off,len] 9 PINNED[dialog,pinned,count,ids..] 10 MSG_ID[id,random_id] 11 NOTIFY[dialog,mute_until]
//   12 DIALOG_PINNED[dialog,pinned] 13 CHANNEL_UPDATED[dialog] 20 PEER 30 RESYNC[]
func ev3(kind, a, b, c) { let p = rec_open(kind, 4); rec_w(p, 0, a); rec_w(p, 1, b); rec_w(p, 2, c); rec_close(p); return 0; }
func ev_ids(kind, dialog, b, vec) {
  if (vec < 0) { return 0; }
  let n = tcnt(vec); if (n > 256) { n = 256; }
  let p = rec_open(kind, 3 + n);
  rec_w(p, 0, dialog); rec_w(p, 1, b); rec_w(p, 2, n);
  let c = vec + 1; let i = 0;
  while (i < n) { rec_w(p, 3 + i, tI(c)); c = tnx(c); i += 1; }
  rec_close(p);
  return 0;
}
func act_code(a) {
  if (a < 0) { return 0; }
  let id = tid(a);
  if (id == C_sendMessageTypingAction) { return 1; } if (id == C_sendMessageCancelAction) { return 2; } if (id == C_sendMessageRecordVideoAction) { return 3; }
  if (id == C_sendMessageUploadPhotoAction) { return 4; } if (id == C_sendMessageUploadDocumentAction) { return 5; } if (id == C_sendMessageRecordAudioAction) { return 6; }
  if (id == C_sendMessageChooseStickerAction) { return 7; }
  return 8;
}
func notify_dialog(np) {
  if (np < 0) { return 0; }
  if (tid(np) == C_notifyPeer) { return peer_id(tf(np, F_notifyPeer_peer)); }
  return 0;
}
func upd_one(u, chk) {
  let id = tid(u);
  if (id == C_updateNewMessage || id == C_updateEditMessage || id == C_updateNewChannelMessage || id == C_updateEditChannelMessage) {
    // all four: message(0) pts(1) pts_count(2)
    let m = tf(u, 0); if (m < 0) { return 0; }
    let did = msg_peer(m); let cid = 0;
    if (id == C_updateNewChannelMessage || id == C_updateEditChannelMessage) { if (did_is_channel(did)) { cid = did_channel(did); } }
    let pts = gI(u, 1, 0); let cnt = gI(u, 2, 0); let ok = 1;
    if (chk) { ok = pts_chk(cid, pts, cnt); } else if (cid != 0) { ch_bump(cid, pts); }
    if (ok && nm_message(m)) { mw_flush((id == C_updateNewMessage || id == C_updateNewChannelMessage) ? 1 : 2); }
    return 0;
  }
  if (id == C_updateDeleteMessages) {
    let ok = 1; if (chk) { ok = pts_chk(0, gI(u, F_updateDeleteMessages_pts, 0), gI(u, F_updateDeleteMessages_pts_count, 0)); }
    if (ok) { ev_ids(3, 0, 0, tf(u, F_updateDeleteMessages_messages)); }
    return 0;
  }
  if (id == C_updateDeleteChannelMessages) {
    let cid = gL(u, F_updateDeleteChannelMessages_channel_id, 0); let ok = 1;
    if (chk) { ok = pts_chk(cid, gI(u, F_updateDeleteChannelMessages_pts, 0), gI(u, F_updateDeleteChannelMessages_pts_count, 0)); } else { ch_bump(cid, gI(u, F_updateDeleteChannelMessages_pts, 0)); }
    if (ok) { ev_ids(3, 0 - DID_CH - cid, 0, tf(u, F_updateDeleteChannelMessages_messages)); }
    return 0;
  }
  if (id == C_updateReadHistoryInbox) {
    let ok = 1; if (chk) { ok = pts_chk(0, gI(u, F_updateReadHistoryInbox_pts, 0), gI(u, F_updateReadHistoryInbox_pts_count, 0)); }
    if (ok) { ev3(4, peer_id(tf(u, F_updateReadHistoryInbox_peer)), gI(u, F_updateReadHistoryInbox_max_id, 0), gI(u, F_updateReadHistoryInbox_still_unread_count, 0)); }
    return 0;
  }
  if (id == C_updateReadHistoryOutbox) {
    let ok = 1; if (chk) { ok = pts_chk(0, gI(u, F_updateReadHistoryOutbox_pts, 0), gI(u, F_updateReadHistoryOutbox_pts_count, 0)); }
    if (ok) { ev3(5, peer_id(tf(u, F_updateReadHistoryOutbox_peer)), gI(u, F_updateReadHistoryOutbox_max_id, 0), 0); }
    return 0;
  }
  if (id == C_updateReadChannelInbox) { ev3(4, 0 - DID_CH - gL(u, F_updateReadChannelInbox_channel_id, 0), gI(u, F_updateReadChannelInbox_max_id, 0), gI(u, F_updateReadChannelInbox_still_unread_count, 0)); return 0; }
  if (id == C_updateReadChannelOutbox) { ev3(5, 0 - DID_CH - gL(u, F_updateReadChannelOutbox_channel_id, 0), gI(u, F_updateReadChannelOutbox_max_id, 0), 0); return 0; }
  if (id == C_updateReadMessagesContents) { if (chk) { pts_chk(0, gI(u, F_updateReadMessagesContents_pts, 0), gI(u, F_updateReadMessagesContents_pts_count, 0)); } return 0; }
  if (id == C_updateWebPage) { if (chk) { pts_chk(0, gI(u, F_updateWebPage_pts, 0), gI(u, F_updateWebPage_pts_count, 0)); } return 0; }
  if (id == C_updateChannelWebPage) { if (chk) { pts_chk(gL(u, F_updateChannelWebPage_channel_id, 0), gI(u, F_updateChannelWebPage_pts, 0), gI(u, F_updateChannelWebPage_pts_count, 0)); } return 0; }
  if (id == C_updateUserTyping) { let uid = gL(u, F_updateUserTyping_user_id, 0); ev3(6, uid, uid, act_code(tf(u, F_updateUserTyping_action))); return 0; }
  if (id == C_updateChatUserTyping) { ev3(6, 0 - gL(u, F_updateChatUserTyping_chat_id, 0), peer_id(tf(u, F_updateChatUserTyping_from_id)), act_code(tf(u, F_updateChatUserTyping_action))); return 0; }
  if (id == C_updateChannelUserTyping) { ev3(6, 0 - DID_CH - gL(u, F_updateChannelUserTyping_channel_id, 0), peer_id(tf(u, F_updateChannelUserTyping_from_id)), act_code(tf(u, F_updateChannelUserTyping_action))); return 0; }
  if (id == C_updateUserStatus) {
    let s = tf(u, F_updateUserStatus_status); let k = 0; let ts = 0;
    if (s >= 0) {
      let sid = tid(s);
      if (sid == C_userStatusOnline) { k = 1; ts = gI(s, F_userStatusOnline_expires, 0); } else if (sid == C_userStatusOffline) { k = 2; ts = gI(s, F_userStatusOffline_was_online, 0); }
      else if (sid == C_userStatusRecently) { k = 3; } else if (sid == C_userStatusLastWeek) { k = 4; } else if (sid == C_userStatusLastMonth) { k = 5; }
    }
    ev3(7, gL(u, F_updateUserStatus_user_id, 0), k, ts);
    return 0;
  }
  if (id == C_updateMessageReactions) {
    let rx = tf(u, F_updateMessageReactions_reactions); let p = rec_open(8, 4);
    rec_w(p, 0, peer_id(tf(u, F_updateMessageReactions_peer))); rec_w(p, 1, gI(u, F_updateMessageReactions_msg_id, 0));
    if (rx >= 0) { let rv = tf(rx, F_messageReactions_results); if (rv >= 0 && tcnt(rv) > 0) { rec_pack_reacts(p, 2, rv); } }
    rec_close(p);
    return 0;
  }
  if (id == C_updatePinnedMessages) {
    let ok = 1; if (chk) { ok = pts_chk(0, gI(u, F_updatePinnedMessages_pts, 0), gI(u, F_updatePinnedMessages_pts_count, 0)); }
    if (ok) { ev_ids(9, peer_id(tf(u, F_updatePinnedMessages_peer)), hb(u, F_updatePinnedMessages_pinned), tf(u, F_updatePinnedMessages_messages)); }
    return 0;
  }
  if (id == C_updatePinnedChannelMessages) {
    let cid = gL(u, F_updatePinnedChannelMessages_channel_id, 0); let ok = 1;
    if (chk) { ok = pts_chk(cid, gI(u, F_updatePinnedChannelMessages_pts, 0), gI(u, F_updatePinnedChannelMessages_pts_count, 0)); }
    if (ok) { ev_ids(9, 0 - DID_CH - cid, hb(u, F_updatePinnedChannelMessages_pinned), tf(u, F_updatePinnedChannelMessages_messages)); }
    return 0;
  }
  if (id == C_updateMessageID) {
    let rid = gL(u, F_updateMessageID_random_id, 0); let mid = gI(u, F_updateMessageID_id, 0);
    if (rid == ld64le(AP_RANDID)) { st64le(AP_SENTID, mid); }
    ev3(10, mid, rid, 0);
    return 0;
  }
  if (id == C_updateNotifySettings) {
    let ns = tf(u, F_updateNotifySettings_notify_settings);
    ev3(11, notify_dialog(tf(u, F_updateNotifySettings_peer)), ns >= 0 ? gI(ns, F_peerNotifySettings_mute_until, 0) : 0, 0);
    return 0;
  }
  if (id == C_updateDialogPinned) {
    let dp = tf(u, F_updateDialogPinned_peer); let d = 0;
    if (dp >= 0 && tid(dp) == C_dialogPeer) { d = peer_id(tf(dp, F_dialogPeer_peer)); }
    ev3(12, d, hb(u, F_updateDialogPinned_pinned), 0);
    return 0;
  }
  if (id == C_updateChannel) { ev3(13, 0 - DID_CH - gL(u, F_updateChannel_channel_id, 0), 0, 0); return 0; }
  if (id == C_updateChannelTooLong) { chq_add(gL(u, F_updateChannelTooLong_channel_id, 0)); return 0; }
  return 0;
}
func upd_vec(vec, chk) {
  if (vec < 0) { return 0; }
  let c = vec + 1; let i = 0; let cnt = tcnt(vec);
  while (i < cnt) { upd_one(c, chk); c = tnx(c); i += 1; }
  return 0;
}
func short_msg(r, chat) {
  mw_clear();
  let fl = 0; let did = 0; let from = 0; let pts = 0; let cnt = 0;
  if (chat) {
    if (hb(r, F_updateShortChatMessage_out)) { fl |= MF_OUT; } if (hb(r, F_updateShortChatMessage_mentioned)) { fl |= MF_MENT; }
    if (hb(r, F_updateShortChatMessage_media_unread)) { fl |= MF_UNREAD; } if (hb(r, F_updateShortChatMessage_silent)) { fl |= MF_SILENT; }
    pts = gI(r, F_updateShortChatMessage_pts, 0); cnt = gI(r, F_updateShortChatMessage_pts_count, 0);
    if (pts_chk(0, pts, cnt) == 0) { return 0; }
    did = 0 - gL(r, F_updateShortChatMessage_chat_id, 0); from = gL(r, F_updateShortChatMessage_from_id, 0);
    mw(1, gI(r, F_updateShortChatMessage_id, 0)); mw(3, gI(r, F_updateShortChatMessage_date, 0));
    let tx = tf(r, F_updateShortChatMessage_message); if (tx >= 0) { mw_str(10, tS(tx)); }
    fl |= nm_reply(tf(r, F_updateShortChatMessage_reply_to)); fl |= nm_fwd(tf(r, F_updateShortChatMessage_fwd_from));
    let ev = tf(r, F_updateShortChatMessage_entities); if (ev >= 0 && tcnt(ev) > 0) { mw(28, ev + 1); }
  } else {
    if (hb(r, F_updateShortMessage_out)) { fl |= MF_OUT; } if (hb(r, F_updateShortMessage_mentioned)) { fl |= MF_MENT; }
    if (hb(r, F_updateShortMessage_media_unread)) { fl |= MF_UNREAD; } if (hb(r, F_updateShortMessage_silent)) { fl |= MF_SILENT; }
    pts = gI(r, F_updateShortMessage_pts, 0); cnt = gI(r, F_updateShortMessage_pts_count, 0);
    if (pts_chk(0, pts, cnt) == 0) { return 0; }
    did = gL(r, F_updateShortMessage_user_id, 0); from = (fl & MF_OUT) != 0 ? self_id() : did;
    mw(1, gI(r, F_updateShortMessage_id, 0)); mw(3, gI(r, F_updateShortMessage_date, 0));
    let tx = tf(r, F_updateShortMessage_message); if (tx >= 0) { mw_str(10, tS(tx)); }
    fl |= nm_reply(tf(r, F_updateShortMessage_reply_to)); fl |= nm_fwd(tf(r, F_updateShortMessage_fwd_from));
    let ev = tf(r, F_updateShortMessage_entities); if (ev >= 0 && tcnt(ev) > 0) { mw(28, ev + 1); }
  }
  mw(0, did); mw(2, from); mw(4, fl);
  mw_flush(1);
  return 0;
}
// one Updates container (tape root r). Events go to whatever sink is current (the caller wraps ev_begin / ev_end).
func proc_updates(r) {
  let id = tid(r);
  if (id == C_updatesTooLong) { st64le(AP_NEEDDIFF, 1); return 0; }
  if (id == C_updateShortMessage) { short_msg(r, 0); return 0; }
  if (id == C_updateShortChatMessage) { short_msg(r, 1); return 0; }
  if (id == C_updateShortSentMessage) {
    pts_chk(0, gI(r, F_updateShortSentMessage_pts, 0), gI(r, F_updateShortSentMessage_pts_count, 0));
    st64le(AP_SENTID, gI(r, F_updateShortSentMessage_id, 0));
    return 0;
  }
  if (id == C_updateShort) {
    let u = tf(r, F_updateShort_update); if (u >= 0) { upd_one(u, 1); }
    return 0;
  }
  if (id == C_updates || id == C_updatesCombined) {
    let uv = 0; let us = 0; let cs = 0; let date = 0; let seq = 0; let sstart = 0;
    if (id == C_updates) { uv = tf(r, F_updates_updates); us = tf(r, F_updates_users); cs = tf(r, F_updates_chats); date = gI(r, F_updates_date, 0); seq = gI(r, F_updates_seq, 0); sstart = seq; }
    else { uv = tf(r, F_updatesCombined_updates); us = tf(r, F_updatesCombined_users); cs = tf(r, F_updatesCombined_chats); date = gI(r, F_updatesCombined_date, 0); seq = gI(r, F_updatesCombined_seq, 0); sstart = gI(r, F_updatesCombined_seq_start, 0); }
    if (seq != 0 && st_ok()) {
      let l = ld64le(ST + 32);
      if (l != 0 && sstart <= l) { return 0; }                       // already seen
      if (l != 0 && sstart != l + 1) { st64le(AP_NEEDDIFF, 1); return 0; }
    }
    harvest(us, cs, 1);
    upd_vec(uv, 1);
    if (st_ok()) { if (seq != 0) { st64le(ST + 32, seq); } if (date > ld64le(ST + 24)) { st64le(ST + 24, date); } st64le(AP_DIRTY, 1); }
    return 0;
  }
  return 0;
}

// ---- RPC helper ----
// DC switching (media on another DC): API calls other than file download always run on the home DC
const CL_RPCCODE = 0xC260; const CL_RPCARG = 0xC268;
const AP_HOME = 0xD100; const AP_DCAUTH = 0xD108; const AP_RI = 0xD200;
const AP_XB = 0xD400;      // [512 B]
func home_dc() {
  let h = cl_home(0 - 1, 0, 0, 0);
  if (h < 1) { h = ld64le(AP_HOME); if (h < 1) { h = cl_dc(0, 0, 0, 0); st64le(AP_HOME, h); } }
  return h;
}
func rpc_raw(len) {
  if (len < 0) { return len; }
  let r = cl_call(ld64le(CL_REQ), len, 30000, 0);
  if (r < 0) { return r; }
  let d = cl_decode(0, 0, 0, 0);
  if (d < 0) { return d; }
  return d;
}
// (re)connect to `dc`. Landing on the home DC after a stay elsewhere (media DC) opens a fresh session there: the server pushes nothing to it
// until the client asks, so everything missed meanwhile is fetched by the next getDifference (AP_NEEDDIFF).
func switch_dc(dc) {
  cl_close(0, 0, 0, 0);
  let rc = cl_connect(dc, 0, 0, 0); if (rc < 0) { return rc; }
  if (dc == home_dc()) { st64le(AP_NEEDDIFF, 1); }
  return 0;
}
// back on the home DC (the only one that receives updates); 0 = already there / not connected yet, 1 = switched, < 0 error
func go_home() {
  let h = home_dc(); let c = cl_dc(0, 0, 0, 0);
  if (h < 1 || c < 1 || c == h) { return 0; }
  let rc = switch_dc(h); if (rc < 0) { return rc; }
  return 1;
}
func api_rpc(len) {
  if (len < 0) { return len; }
  let h = home_dc(); let c = cl_dc(0, 0, 0, 0);
  if (h >= 1 && c != h) { let rc = switch_dc(h); if (rc < 0) { return rc; } }
  return rpc_raw(len);
}
// process the Updates returned by an RPC (send/edit/forward/...) into the event queue
func proc_result() {
  ev_begin(); proc_updates(0); ev_end();
  return 0;
}

// ---- catch-up: getState / getDifference / getChannelDifference ----
func state_from(sr) {
  st_set(gI(sr, F_updates_state_pts, 0), gI(sr, F_updates_state_qts, 0), gI(sr, F_updates_state_date, 0), gI(sr, F_updates_state_seq, 0));
  return 0;
}
func diff_user_events(vec, chats, users) { harvest(users, chats, 1); return 0; }
// one getDifference request; lim > 0 asks for at most lim updates (pts_total_limit, flags.0). 1 = more, 0 = caught up, < 0 error
func diff_ask(lim) {
  let b = rq_begin();
  if (lim > 0) { w_u32(M_updates_getDifference); w_u32(1); w_u32(ld64le(ST + 8)); w_u32(lim); w_u32(ld64le(ST + 24)); w_u32(ld64le(ST + 16)); }
  else { w_u32(M_updates_getDifference); w_u32(0); w_u32(ld64le(ST + 8)); w_u32(ld64le(ST + 24)); w_u32(ld64le(ST + 16)); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  let id = tid(0);
  ev_begin();
  let more = 0;
  if (id == C_updates_differenceEmpty) {
    st_set(ld64le(ST + 8), ld64le(ST + 16), gI(0, F_updates_differenceEmpty_date, 0), gI(0, F_updates_differenceEmpty_seq, 0));
  } else if (id == C_updates_difference || id == C_updates_differenceSlice) {
    let nm = tf(0, F_updates_difference_new_messages); let ou = tf(0, F_updates_difference_other_updates);
    let ch = tf(0, F_updates_difference_chats); let us = tf(0, F_updates_difference_users); let stt = tf(0, F_updates_difference_state);
    if (id == C_updates_differenceSlice) { nm = tf(0, F_updates_differenceSlice_new_messages); ou = tf(0, F_updates_differenceSlice_other_updates); ch = tf(0, F_updates_differenceSlice_chats); us = tf(0, F_updates_differenceSlice_users); stt = tf(0, F_updates_differenceSlice_intermediate_state); more = 1; }
    harvest(us, ch, 1);
    emit_msgs(nm, 1);
    upd_vec(ou, 0);
    if (stt >= 0) { state_from(stt); }
  } else if (id == C_updates_differenceTooLong) {
    st64le(ST + 8, gI(0, F_updates_differenceTooLong_pts, 0)); st64le(AP_DIRTY, 1);
    let p = rec_open(30, 1); rec_close(p); more = 1;
  } else { ev_end(); return TG_ERR_PROTO; }
  ev_end();
  return more;
}
// A getDifference answer that does not fit the client's inflate buffer (TOO_BIG, B4) is asked again for fewer updates (100, then 10).
// If even that is too big the gap is treated like differenceTooLong: take getState as the new baseline and tell the host to resync (record 30).
func diff_step() {
  let r = diff_ask(0);
  if (r == TG_ERR_TOO_BIG) { r = diff_ask(100); }
  if (r == TG_ERR_TOO_BIG) { r = diff_ask(10); }
  if (r == TG_ERR_TOO_BIG) {
    let r2 = fetch_state(); if (r2 < 0) { return r2; }
    ev_begin(); let p = rec_open(30, 1); rec_close(p); ev_end();
    st64le(AP_DIRTY, 1);
    return 0;
  }
  return r;
}
// What to do with a channel whose getChannelDifference failed with `r`:
// 0 = propagate (transport error, 401 AUTH_*: the whole session is the problem, the host must see it)
// 1 = drop the channel (permanent 4xx: CHANNEL_PRIVATE, CHANNEL_INVALID, CHAT_FORBIDDEN...)
// 2 = transient server error (5xx and the like): keep it queued, try the others first, retry on a later poll
// 3 = FLOOD_WAIT longer than the client's flood limit: nothing is asked for that many seconds
func chan_err_class(r) {
  if (r == TG_ERR_TOO_BIG) { return 1; }                              // answer larger than the inflate buffer even with a small limit: this channel cannot be fetched
  if (r != TG_ERR_RPC) { return 0; }
  let c = ld64le(CL_RPCCODE);
  if (c == 420) { return 3; }
  if (c == 401) { return 0; }
  if (c >= 400 && c < 500) { return 1; }
  return 2;
}
// FLOOD_WAIT longer than the client's own flood limit. Telegram applies it per method to the whole account, so it is ONE global wait:
// no getChannelDifference of any channel is sent before AP_CHW (unix time); the queue and the sweep position are kept as they are.
func chan_flood_set() {
  let secs = ld64le(CL_RPCARG); if (secs < 1) { secs = 1; } if (secs > 86400) { secs = 86400; }
  st64le(AP_CHW, unix_now() + secs);
  return 0;
}
func chan_flood_on() { if (ld64le(AP_CHW) > unix_now()) { return 1; } return 0; }
// move the queue entry at the top (the one being served) to the bottom so the other channels get served first
func chq_rotate_top() {
  let n = ld64le(AP_CHQ); if (n < 2) { return 0; }
  let q = AP_CHQ + 8; let top = ld64le(q + (n - 1) * 8); let i = n - 1;
  while (i > 0) { st64le(q + i * 8, ld64le(q + (i - 1) * 8)); i -= 1; }
  st64le(q, top);
  return 0;
}
// channel catch-up request with at most lim messages; 1 = more, 0 = done
func chdiff_ask(cid, lim) {
  let a = ch_find(cid); let pts = a == 0 ? 1 : ld64le(a + 8);
  let b = rq_begin();
  w_u32(M_updates_getChannelDifference); w_u32(0); w_input_channel(cid); w_u32(C_channelMessagesFilterEmpty); w_u32(pts); w_u32(lim);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  let id = tid(0);
  ev_begin();
  let more = 0;
  if (id == C_updates_channelDifferenceEmpty) { ch_set(cid, gI(0, F_updates_channelDifferenceEmpty_pts, pts)); }
  else if (id == C_updates_channelDifference) {
    harvest(tf(0, F_updates_channelDifference_users), tf(0, F_updates_channelDifference_chats), 1);
    emit_msgs(tf(0, F_updates_channelDifference_new_messages), 1);
    upd_vec(tf(0, F_updates_channelDifference_other_updates), 0);
    ch_set(cid, gI(0, F_updates_channelDifference_pts, pts));
    if (hb(0, F_updates_channelDifference_final) == 0) { more = 1; }
  } else if (id == C_updates_channelDifferenceTooLong) {
    harvest(tf(0, F_updates_channelDifferenceTooLong_users), tf(0, F_updates_channelDifferenceTooLong_chats), 1);
    emit_msgs(tf(0, F_updates_channelDifferenceTooLong_messages), 1);
    let dg = tf(0, F_updates_channelDifferenceTooLong_dialog);
    if (dg >= 0) { ch_set(cid, gI(dg, F_dialog_pts, pts)); }
    let p = rec_open(30, 1); rec_w(p, 0, 0 - DID_CH - cid); rec_close(p);
  } else { ev_end(); return TG_ERR_PROTO; }
  ev_end();
  return more;
}
// an answer too big for the inflate buffer (TOO_BIG, B4) is asked again with a smaller limit (100, 20, 5), then the channel is dropped (class 1)
func chdiff_step(cid) {
  let r = chdiff_ask(cid, 100);
  if (r == TG_ERR_TOO_BIG) { r = chdiff_ask(cid, 20); }
  if (r == TG_ERR_TOO_BIG) { r = chdiff_ask(cid, 5); }
  return r;
}
// no persisted state -> getState (becomes the baseline; nothing older is replayed)
func fetch_state() {
  let b = rq_begin(); w_u32(M_updates_getState);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  if (tid(0) != C_updates_state) { return TG_ERR_PROTO; }
  state_from(0);
  return 0;
}
func run_catchup() {
  let guard = 0;
  if (st_ok() == 0 && ld64le(AP_NEEDDIFF) != 0) { let r0 = fetch_state(); if (r0 < 0) { return r0; } st64le(AP_NEEDDIFF, 0); }
  while (ld64le(AP_NEEDDIFF) != 0 && guard < 200) {
    st64le(AP_NEEDDIFF, 0);
    let r = diff_step(); if (r < 0) { st64le(AP_NEEDDIFF, 1); return r; }
    if (r == 1) { st64le(AP_NEEDDIFF, 1); }
    guard += 1;
  }
  st64le(AP_CHSTALL, 0);
  if (ld64le(AP_CHQ) == 0 && ld64le(AP_CHOVF) == 0) { return 0; }
  if (chan_flood_on()) { st64le(AP_CHSTALL, 1); return 0; }          // inside an account-wide flood wait: no request at all
  let g2 = 0;
  while (ld64le(AP_CHQ) > 0 && g2 < 400) {
    let n = ld64le(AP_CHQ); let cid = ld64le(AP_CHQ + 8 + (n - 1) * 8);
    g2 += 1;
    let r = chdiff_step(cid);
    if (r < 0) {
      let cl = chan_err_class(r);
      if (cl == 0) { return r; }
      if (cl == 1) { st64le(AP_CHQ, n - 1); continue; }              // this channel can never be fetched: drop it, the rest of the queue (and the pump) keeps moving
      st64le(AP_CHSTALL, 1);                                         // ap_poll still pumps, the next poll retries
      if (cl == 3) { chan_flood_set(); return 0; }                    // account-wide flood wait: stop every channel request until it expires
      chq_rotate_top(); return 0;                                    // 5xx: the others first on the next poll, no error to the host
    }
    if (r == 0) { st64le(AP_CHQ, n - 1); }
  }
  if (ld64le(AP_CHQ) == 0 && ld64le(AP_CHOVF) != 0) {
    // the queue overflowed earlier, so some gap channels were never queued: ask every known channel (resumable: AP_SWEEPI)
    let i = ld64le(AP_SWEEPI);
    while (i < ld64le(ST + 40) && i < ST_MAXCH) {
      let cid2 = ld64le(ST + 48 + i * 16); let guard2 = 0; let rr = 1;
      while (rr == 1 && guard2 < 50) {
        rr = chdiff_step(cid2);
        if (rr < 0) {
          let cl2 = chan_err_class(rr);
          if (cl2 == 0) { st64le(AP_SWEEPI, i); return rr; }
          if (cl2 == 1) { rr = 0; }
          else if (cl2 == 3) { st64le(AP_SWEEPI, i); chan_flood_set(); st64le(AP_CHSTALL, 1); return 0; }   // resume at this channel once the wait is over
          else {
            // 5xx: retry this channel on the next polls, but at most SWEEP_TRIES times, then move on (it is caught up by its own next update)
            let tr = ld64le(AP_SWEEPT) + 1;
            if (tr < 3) { st64le(AP_SWEEPT, tr); st64le(AP_SWEEPI, i); st64le(AP_CHSTALL, 1); return 0; }
            st64le(AP_SWEEPT, 0); rr = 0;
          }
        }
        guard2 += 1;
      }
      st64le(AP_SWEEPT, 0);
      i += 1;
    }
    st64le(AP_SWEEPI, 0); st64le(AP_CHOVF, 0);
  }
  return 0;
}
// drain the update queue filled by cl_call / cl_pump
func drain_uq() {
  let n = 0;
  if (cl_uq_lost(0, 0, 0, 0) != 0) { st64le(AP_NEEDDIFF, 1); }
  while (1) {
    let sp = cl_uq_pop(0, 0, 0, 0);
    if (sp == 0) { break; }
    let r = tl_decode(sp_off(sp), sp_len(sp), 0, 0);
    if (r < 0) { st64le(AP_NEEDDIFF, 1); continue; }
    ev_begin(); proc_updates(0); ev_end();
    n += 1;
  }
  return n;
}
func save_if_dirty() {
  if (ld64le(AP_DIRTY) != 0) { st64le(AP_DIRTY, 0); cl_save(0, 0, 0, 0); }
  return 0;
}

// ---- exports ----
export func ap_ws(z, z1, z2, z3) { return ap_ws_total(); }
export func ap_init(ws_off, z, z1, z2) {
  let r = ensure_mem(ws_off + ap_ws_total()); if (r < 0) { return r; }
  zero(0xC900, 0x700);
  zero(AP_CHQ, 512); zero(AP_CHOVF, 0x40); zero(AP_CHW, 128);
  st64le(AP_OBB, ws_off); st64le(AP_EQB, ws_off + OB_SZ); st64le(AP_PRB, ws_off + OB_SZ + EQ_SZ);
  zero(ld64le(AP_PRB), PEERS_N * 32);
  ob_begin();
  st64le(AP_INIT, 1);
  return 0;
}
export func ap_ob(z, z1, z2, z3) { return ld64le(AP_OBB); }
export func ap_peer_put(did, hash, info, z) { return pr_put(did, hash, info); }
export func ap_peer_get(did, out, z, z1) { let a = pr_get(did); if (a == 0) { return 0; } st64le(out, ld64le(a)); st64le(out + 8, ld64le(a + 8)); st64le(out + 16, ld64le(a + 16)); return 1; }
export func ap_peer_count(z, z1, z2, z3) { return ld64le(AP_PRN); }
export func ap_peer_at(i, out, z, z1) {
  if (i < 0 || i >= PEERS_N) { return 0; }
  let a = ld64le(AP_PRB) + i * 32; if (ld64le(a) == 0) { return 0; }
  st64le(out, ld64le(a)); st64le(out + 8, ld64le(a + 8)); st64le(out + 16, ld64le(a + 16)); return 1;
}
// startup: no state -> getState, else getDifference loop. Returns events queued or < 0.
export func ap_catch_up(z, z1, z2, z3) {
  let n0 = ld64le(AP_EQN);
  if (st_ok() == 0) { let r = fetch_state(); if (r < 0) { return r; } st64le(AP_NEEDDIFF, 0); }
  else { st64le(AP_NEEDDIFF, 1); }
  let r2 = run_catchup(); if (r2 < 0) { return r2; }
  save_if_dirty();
  return ld64le(AP_EQN) - n0;
}
export func ap_state(out, z, z1, z2) { st64le(out, ld64le(ST)); st64le(out + 8, ld64le(ST + 8)); st64le(out + 16, ld64le(ST + 16)); st64le(out + 24, ld64le(ST + 24)); st64le(out + 32, ld64le(ST + 32)); st64le(out + 40, ld64le(ST + 40)); return 0; }
export func ap_state_clear(z, z1, z2, z3) { zero(ST, 4096); st64le(AP_DIRTY, 1); return 0; }
// wait up to timeout_ms for server updates, process them (and any catch-up), return the number of queued events (< 0 error)
export func ap_poll(timeout_ms, z, z1, z2) {
  let n0 = ld64le(AP_EQN);
  drain_uq();
  // after a media download the client may still sit on another DC, which never pushes our updates: return home first (this also schedules a getDifference)
  if (timeout_ms > 0) { let rg = go_home(); if (rg < 0) { return rg; } }
  let pend = ld64le(AP_NEEDDIFF) != 0 || ld64le(AP_CHQ) > 0 || ld64le(AP_CHOVF) != 0;
  // a stalled channel catch-up (flood wait / server error) must not starve the pump, otherwise new updates never arrive
  if (ld64le(AP_EQN) == n0 && (pend == 0 || ld64le(AP_CHSTALL) != 0) && timeout_ms > 0) {
    let k = cl_pump(timeout_ms, 0, 0, 0);
    if (k < 0) { return k; }
    drain_uq();
  }
  if (ld64le(AP_NEEDDIFF) != 0 || ld64le(AP_CHQ) > 0 || ld64le(AP_CHOVF) != 0) {
    let r = run_catchup();
    // events already queued are delivered; the pending catch-up state stays set, so the error resurfaces on the next poll
    if (r < 0) { if (ld64le(AP_EQN) > n0) { save_if_dirty(); return ld64le(AP_EQN) - n0; } return r; }
  }
  save_if_dirty();
  return ld64le(AP_EQN) - n0;
}
export func ap_ev_count(z, z1, z2, z3) { return ld64le(AP_EQN); }
// copy the next event record to out; returns its length, 0 when empty, TG_ERR_TOO_BIG when cap is too small
export func ap_ev_pop(out, cap, z, z1) {
  let h = ld64le(AP_EQH); let t = ld64le(AP_EQT); let b = ld64le(AP_EQB);
  if (ld64le(AP_EQLOST) != 0) {
    st64le(AP_EQLOST, 0);
    if (cap < 24) { return TG_ERR_TOO_BIG; }
    st64le(out, 24); st64le(out + 8, 30); st64le(out + 16, 0); return 24;
  }
  if (h >= t) { st64le(AP_EQH, 0); st64le(AP_EQT, 0); st64le(AP_EQN, 0); return 0; }
  let len = ld64le(b + h);
  if (len > cap) { return TG_ERR_TOO_BIG; }
  cpy(out, b + h, len);
  st64le(AP_EQH, h + len); st64le(AP_EQN, ld64le(AP_EQN) - 1);
  return len;
}

// ---- list calls (answer: nrec | err | records at ap_ob()) ----
func list_info(total, more) { let p = rec_open(22, 2); rec_w(p, 0, total); rec_w(p, 1, more); rec_close(p); return 0; }
func in_vec_msg(vec, did, mid) {
  if (vec < 0) { return -1; }
  let c = vec + 1; let i = 0; let cnt = tcnt(vec);
  while (i < cnt) { if (gI(c, tid(c) == C_messageService ? F_messageService_id : F_message_id, 0) == mid && msg_peer(c) == did) { return c; } c = tnx(c); i += 1; }
  return -1;
}
// dialog record kind 21: 0 dialog 1 top_message 2 unread 3 mentions 4 read_inbox_max 5 read_outbox_max 6 flags(1 pinned 2 unread_mark 4 muted) 7 mute_until 8 pts 9 folder
func emit_dialogs(dv, mv) {
  if (dv < 0) { return 0; }
  let c = dv + 1; let i = 0; let cnt = tcnt(dv); let n = 0;
  while (i < cnt) {
    if (tid(c) == C_dialog) {
      let did = peer_id(tf(c, F_dialog_peer)); let top = gI(c, F_dialog_top_message, 0);
      let ns = tf(c, F_dialog_notify_settings); let mu = ns >= 0 ? gI(ns, F_peerNotifySettings_mute_until, 0) : 0;
      let fl = 0; if (hb(c, F_dialog_pinned)) { fl |= 1; } if (hb(c, F_dialog_unread_mark)) { fl |= 2; } if (mu != 0) { fl |= 4; }
      if (did_is_channel(did)) { let pt = gI(c, F_dialog_pts, 0); if (pt != 0) { let a = ch_find(did_channel(did)); if (a == 0) { ch_set(did_channel(did), pt); } } }
      let p = rec_open(21, 10);
      rec_w(p, 0, did); rec_w(p, 1, top); rec_w(p, 2, gI(c, F_dialog_unread_count, 0)); rec_w(p, 3, gI(c, F_dialog_unread_mentions_count, 0));
      rec_w(p, 4, gI(c, F_dialog_read_inbox_max_id, 0)); rec_w(p, 5, gI(c, F_dialog_read_outbox_max_id, 0)); rec_w(p, 6, fl); rec_w(p, 7, mu);
      rec_w(p, 8, gI(c, F_dialog_pts, 0)); rec_w(p, 9, gI(c, F_dialog_folder_id, 0));
      rec_close(p);
      let m = in_vec_msg(mv, did, top);
      if (m >= 0 && nm_message(m)) { mw_flush(1); }
      n += 1;
    }
    c = tnx(c); i += 1;
  }
  return n;
}
export func ap_get_dialogs(limit, offset_date, offset_id, offset_dialog) {
  let b = rq_begin();
  w_u32(M_messages_getDialogs); w_u32(0); w_u32(offset_date); w_u32(offset_id);
  if (offset_dialog == 0) { w_u32(C_inputPeerEmpty); } else { w_input_peer(offset_dialog); }
  w_u32(limit); w_i64(0);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  let id = tid(0);
  if (id == C_messages_dialogsNotModified) { list_info(0, 0); return ob_finish(); }
  let dv = tf(0, F_messages_dialogs_dialogs); let mv = tf(0, F_messages_dialogs_messages); let ch = tf(0, F_messages_dialogs_chats); let us = tf(0, F_messages_dialogs_users);
  let total = 0;
  if (id == C_messages_dialogsSlice) { dv = tf(0, F_messages_dialogsSlice_dialogs); mv = tf(0, F_messages_dialogsSlice_messages); ch = tf(0, F_messages_dialogsSlice_chats); us = tf(0, F_messages_dialogsSlice_users); total = gI(0, F_messages_dialogsSlice_count, 0); }
  harvest(us, ch, 0);
  let n = emit_dialogs(dv, mv);
  list_info(total == 0 ? n : total, id == C_messages_dialogsSlice ? 1 : 0);
  return ob_finish();
}
func emit_messages_result(kind) {
  let id = tid(0);
  let mv = -1; let ch = -1; let us = -1; let total = 0;
  if (id == C_messages_messages) { mv = tf(0, F_messages_messages_messages); ch = tf(0, F_messages_messages_chats); us = tf(0, F_messages_messages_users); }
  else if (id == C_messages_messagesSlice) { mv = tf(0, F_messages_messagesSlice_messages); ch = tf(0, F_messages_messagesSlice_chats); us = tf(0, F_messages_messagesSlice_users); total = gI(0, F_messages_messagesSlice_count, 0); }
  else if (id == C_messages_channelMessages) { mv = tf(0, F_messages_channelMessages_messages); ch = tf(0, F_messages_channelMessages_chats); us = tf(0, F_messages_channelMessages_users); total = gI(0, F_messages_channelMessages_count, 0); }
  else if (id == C_messages_messagesNotModified) { list_info(0, 0); return 0; }
  else { return TG_ERR_PROTO; }
  harvest(us, ch, 0);
  let n = emit_msgs(mv, kind);
  list_info(total == 0 ? n : total, 0);
  return 0;
}
export func ap_get_history(dialog, offset_id, limit, min_id) {
  let b = rq_begin();
  w_u32(M_messages_getHistory); w_input_peer(dialog); w_u32(offset_id); w_u32(0); w_u32(0); w_u32(limit); w_u32(0); w_u32(min_id); w_i64(0);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  let e = emit_messages_result(1); if (e < 0) { return e; }
  return ob_finish();
}
// messages by id (ids = u32 LE array at ids_off); channel = dialog of a channel or 0 for the shared box
export func ap_get_messages(dialog, ids_off, count, z) {
  let b = rq_begin();
  if (did_is_channel(dialog)) { w_u32(M_channels_getMessages); w_input_channel(did_channel(dialog)); } else { w_u32(M_messages_getMessages); }
  w_u32(0x1cb5c415); w_u32(count); let i = 0; while (i < count) { w_u32(C_inputMessageID); w_u32(ld32le(ids_off + i * 4)); i += 1; }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  let e = emit_messages_result(1); if (e < 0) { return e; }
  return ob_finish();
}
export func ap_search(dialog, q_span, offset_id, limit) {
  let b = rq_begin();
  w_u32(M_messages_search); w_u32(0);
  if (dialog == 0) { w_u32(C_inputPeerEmpty); } else { w_input_peer(dialog); }
  w_bytes(sp_off(q_span), sp_len(q_span));
  w_u32(C_inputMessagesFilterEmpty); w_u32(0); w_u32(0); w_u32(offset_id); w_u32(0); w_u32(limit); w_u32(0); w_u32(0); w_i64(0);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  let e = emit_messages_result(1); if (e < 0) { return e; }
  return ob_finish();
}

// ---- actions ----
func new_random() {
  let rid = 0;
  rand(AP_NAME + 300, 8, 0, 0);
  rid = ld64le(AP_NAME + 300) & 0x7FFFFFFFFFFFFFFF; if (rid == 0) { rid = 1; }
  st64le(AP_RANDID, rid); st64le(AP_SENTID, 0);
  return rid;
}
// returns the new message id (>= 0) or an error
func finish_send(r) {
  if (r < 0) { return r; }
  proc_result();
  return ld64le(AP_SENTID);
}
export func ap_send_text(dialog, text_span, reply_to, flags) {
  let rid = new_random();
  let fl = 0; if ((flags & 1) != 0) { fl |= 32; } if ((flags & 2) != 0) { fl |= 2; } if (reply_to != 0) { fl |= 1; }
  let b = rq_begin();
  w_u32(M_messages_sendMessage); w_u32(fl); w_input_peer(dialog);
  if (reply_to != 0) { w_u32(C_inputReplyToMessage); w_u32(0); w_u32(reply_to); }
  w_bytes(sp_off(text_span), sp_len(text_span)); w_i64(rid);
  return finish_send(api_rpc(w_done(b)));
}
export func ap_edit(dialog, msg_id, text_span, flags) {
  let fl = 2048; if ((flags & 2) != 0) { fl |= 2; }
  let b = rq_begin();
  w_u32(M_messages_editMessage); w_u32(fl); w_input_peer(dialog); w_u32(msg_id); w_bytes(sp_off(text_span), sp_len(text_span));
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result();
  return 0;
}
// affectedMessages / affectedHistory -> advance pts
func affected(cid) {
  let id = tid(0);
  if (id == C_messages_affectedMessages) { pts_chk(cid, gI(0, F_messages_affectedMessages_pts, 0), gI(0, F_messages_affectedMessages_pts_count, 0)); }
  else if (id == C_messages_affectedHistory) { pts_chk(cid, gI(0, F_messages_affectedHistory_pts, 0), gI(0, F_messages_affectedHistory_pts_count, 0)); }
  return 0;
}
export func ap_delete(dialog, ids_off, count, revoke) {
  let b = rq_begin(); let cid = 0;
  if (did_is_channel(dialog)) { cid = did_channel(dialog); w_u32(M_channels_deleteMessages); w_input_channel(cid); }
  else { w_u32(M_messages_deleteMessages); w_u32(revoke != 0 ? 1 : 0); }
  w_vec_i32(ids_off, count);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  affected(cid);
  return count;
}
export func ap_forward(from_dialog, to_dialog, ids_off, count) {
  if (count < 1 || count > 100) { return TG_ERR_ARG; }
  let b = rq_begin();
  w_u32(M_messages_forwardMessages); w_u32(0); w_input_peer(from_dialog);
  w_vec_i32(ids_off, count);
  w_u32(0x1cb5c415); w_u32(count); let i = 0;
  while (i < count) { rand(AP_NAME + 300, 8, 0, 0); w_i64(ld64le(AP_NAME + 300) & 0x7FFFFFFFFFFFFFFF); i += 1; }
  w_input_peer(to_dialog);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result();
  return 0;
}
export func ap_react(dialog, msg_id, emoji_span, flags) {
  let b = rq_begin(); let l = sp_len(emoji_span);
  w_u32(M_messages_sendReaction); w_u32(l > 0 ? 1 : 0); w_input_peer(dialog); w_u32(msg_id);
  if (l > 0) { w_u32(0x1cb5c415); w_u32(1); w_u32(C_reactionEmoji); w_bytes(sp_off(emoji_span), l); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result();
  return 0;
}
export func ap_mark_read(dialog, max_id, z, z1) {
  let b = rq_begin(); let cid = 0;
  if (did_is_channel(dialog)) { cid = did_channel(dialog); w_u32(M_channels_readHistory); w_input_channel(cid); w_u32(max_id); }
  else { w_u32(M_messages_readHistory); w_input_peer(dialog); w_u32(max_id); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  if (cid == 0) { affected(0); }
  return 0;
}
// action: 1 typing 2 cancel 3 record video 4 upload photo 5 upload document 6 record audio 7 choose sticker 8 upload video 9 upload audio 10 record round
export func ap_typing(dialog, action, z, z1) {
  let b = rq_begin();
  w_u32(M_messages_setTyping); w_u32(0); w_input_peer(dialog);
  if (action == 2) { w_u32(C_sendMessageCancelAction); }
  else if (action == 3) { w_u32(C_sendMessageRecordVideoAction); }
  else if (action == 4) { w_u32(C_sendMessageUploadPhotoAction); w_u32(0); }
  else if (action == 5) { w_u32(C_sendMessageUploadDocumentAction); w_u32(0); }
  else if (action == 6) { w_u32(C_sendMessageRecordAudioAction); }
  else if (action == 7) { w_u32(C_sendMessageChooseStickerAction); }
  else if (action == 8) { w_u32(C_sendMessageUploadVideoAction); w_u32(0); }
  else if (action == 9) { w_u32(C_sendMessageUploadAudioAction); w_u32(0); }
  else if (action == 10) { w_u32(C_sendMessageRecordRoundAction); }
  else { w_u32(C_sendMessageTypingAction); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  return 0;
}
export func ap_pin(dialog, msg_id, unpin, silent) {
  let fl = 0; if (silent != 0) { fl |= 1; } if (unpin != 0) { fl |= 2; }
  let b = rq_begin();
  w_u32(M_messages_updatePinnedMessage); w_u32(fl); w_input_peer(dialog); w_u32(msg_id);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result();
  return 0;
}
// mute_until: 0 unmute, 2147483647 forever, else unix time
export func ap_mute(dialog, mute_until, z, z1) {
  let b = rq_begin();
  w_u32(M_account_updateNotifySettings); w_u32(C_inputNotifyPeer); w_input_peer(dialog);
  w_u32(C_inputPeerNotifySettings); w_u32(4); w_u32(mute_until);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  return 0;
}

// ======================= media download / upload =======================
// Return to the home DC explicitly (e.g. after finishing or aborting a cross-DC file download).
export func ap_go_home(z, z1, z2, z3) { return go_home(); }
// switch the connection to `dc` (authorizing it with auth.exportAuthorization/importAuthorization from the home DC when needed).
// force != 0 clears the cached AP_DCAUTH bit and re-exports/re-imports authorization even if already connected to `dc`.
func ensure_dc_ex(dc, force) {
  if (dc < 1 || dc > 5) { return TG_ERR_ARG; }
  let home = home_dc();
  if (force == 0 && cl_dc(0, 0, 0, 0) == dc) { return 0; }
  let r = 0;
  if (dc == home) { return cl_dc(0, 0, 0, 0) == home ? 0 : switch_dc(home); }
  if (force == 0 && ((ld64le(AP_DCAUTH) >> dc) & 1) != 0) { return switch_dc(dc); }
  if (force != 0) { st64le(AP_DCAUTH, ld64le(AP_DCAUTH) & ~(1 << dc)); }
  if (cl_dc(0, 0, 0, 0) != home) { r = switch_dc(home); if (r < 0) { return r; } }
  let b = rq_begin();
  w_u32(M_auth_exportAuthorization); w_u32(dc);
  r = rpc_raw(w_done(b)); if (r < 0) { return r; }
  if (tid(0) != C_auth_exportedAuthorization) { return TG_ERR_PROTO; }
  let xid = gL(0, F_auth_exportedAuthorization_id, 0);
  let sp = tS(tf(0, F_auth_exportedAuthorization_bytes));
  let n = sp_len(sp); if (n < 1 || n > 480) { return TG_ERR_PROTO; }
  cpy(AP_XB, sp_off(sp), n);
  r = switch_dc(dc); if (r < 0) { zero(AP_XB, 512); return r; }
  b = rq_begin();
  w_u32(M_auth_importAuthorization); w_i64(xid); w_bytes(AP_XB, n);
  r = rpc_raw(w_done(b));
  zero(AP_XB, 512);
  if (r < 0) { return r; }
  st64le(AP_DCAUTH, ld64le(AP_DCAUTH) | (1 << dc));
  return 0;
}
func ensure_dc(dc) { return ensure_dc_ex(dc, 0); }
// download one chunk of a photo/document. loc = locator blob (see loc_make). Output at ap_ob(): [n][0] + n data bytes (n == 0: end of file).
// FILE_MIGRATE_X is followed automatically; 401 AUTH_KEY_UNREGISTERED (or stale-key -404) on a foreign DC clears AP_DCAUTH and retries once;
// FILE_REFERENCE_EXPIRED comes back as an RPC error (re-fetch the message to refresh the locator).
export func ap_file_chunk(loc_off, loc_len, offset, limit) {
  if (loc_len < 24 || loc_len > 280) { return TG_ERR_ARG; }
  if (limit < 1 || limit > 524288 || offset < 0) { return TG_ERR_ARG; }
  let kind = mem[loc_off]; let dc = mem[loc_off + 1];
  if (kind != 1 && kind != 2) { return TG_ERR_ARG; }
  if (mem[loc_off + 7] > 250 || mem[loc_off + 2] > 4 || 24 + mem[loc_off + 7] > loc_len) { return TG_ERR_ARG; }
  let tries = 0; let auth_retry = 0; let force_auth = 0; let r = 0;
  while (tries < 4) {
    r = ensure_dc_ex(dc, force_auth); force_auth = 0;
    if (r == TG_ERR_SERVER && dc != home_dc() && auth_retry == 0) {
      cl_key_drop(dc, 0, 0, 0);
      st64le(AP_DCAUTH, ld64le(AP_DCAUTH) & ~(1 << dc));
      auth_retry = 1; force_auth = 1; tries += 1; continue;
    }
    if (r < 0) { return r; }
    let b = rq_begin();
    w_u32(M_upload_getFile); w_u32(1);
    w_u32(kind == 1 ? C_inputPhotoFileLocation : C_inputDocumentFileLocation);
    w_i64(ld64le(loc_off + 8)); w_i64(ld64le(loc_off + 16)); w_bytes(loc_off + 24, mem[loc_off + 7]); w_bytes(loc_off + 3, mem[loc_off + 2]);
    w_i64(offset); w_u32(limit);
    r = rpc_raw(w_done(b));
    if (r == TG_ERR_RPC && ld64le(CL_RPCCODE) == 303) {
      let nd = ld64le(CL_RPCARG); if (nd < 1 || nd > 5) { return r; }
      dc = nd; tries += 1; continue;
    }
    if (r == TG_ERR_RPC && ld64le(CL_RPCCODE) == 401 && dc != home_dc() && auth_retry == 0) {
      st64le(AP_DCAUTH, ld64le(AP_DCAUTH) & ~(1 << dc));
      auth_retry = 1; force_auth = 1; tries += 1; continue;
    }
    if (r == TG_ERR_SERVER && dc != home_dc() && auth_retry == 0) {
      cl_key_drop(dc, 0, 0, 0);
      st64le(AP_DCAUTH, ld64le(AP_DCAUTH) & ~(1 << dc));
      auth_retry = 1; force_auth = 1; tries += 1; continue;
    }
    if (r < 0) { return r; }
    if (tid(0) != C_upload_file) { return TG_ERR_UNSUPPORTED; }
    let sp = tS(tf(0, F_upload_file_bytes)); let n = sp_len(sp);
    let ob = ld64le(AP_OBB);
    if (n > limit || n + 16 > OB_SZ) { return TG_ERR_TOO_BIG; }
    st64le(ob, n); st64le(ob + 8, 0); cpy(ob + 16, sp_off(sp), n);
    return 16 + n;
  }
  return TG_ERR_RPC;
}
// upload one part of a file on the home DC. total_big = (total_parts << 1) | big (big files: > 10 MiB, use saveBigFilePart)
export func ap_up_part(file_id, part_no, total_big, data_span) {
  let n = sp_len(data_span); let big = total_big & 1;
  if (n < 1 || n > 524288 || part_no < 0 || part_no > 3999) { return TG_ERR_ARG; }
  let b = rq_begin();
  if (big != 0) { w_u32(M_upload_saveBigFilePart); w_i64(file_id); w_u32(part_no); w_u32(total_big >> 1); }
  else { w_u32(M_upload_saveFilePart); w_i64(file_id); w_u32(part_no); }
  w_bytes(sp_off(data_span), n);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  if (tid(0) != 0x997275b5) { return TG_ERR_PROTO; }
  return 0;
}
// non-negative integer -> IEEE-754 double bits
func i2f64(n) {
  if (n <= 0) { return 0; }
  let p = 0; let t = n; while (t > 1) { t = t >> 1; p += 1; }
  let m = p <= 52 ? ((n << (52 - p)) & 0xFFFFFFFFFFFFF) : ((n >> (p - 52)) & 0xFFFFFFFFFFFFF);
  return ((p + 1023) << 52) | m;
}
// descriptor words (i64 LE at d): 0 file_id 1 parts 2 big 3 kind 4 w 5 h 6 duration_s 7 flags 8/9 name(abs off,len) 10/11 mime 12/13 caption
// kind: 1 photo 2 file 3 voice 4 audio 5 video 6 animation(gif) 7 sticker 8 round video
func w_input_file(d) {
  let nl = ld64le(d + 72);
  if (ld64le(d + 16) != 0) { w_u32(C_inputFileBig); w_i64(ld64le(d)); w_u32(ld64le(d + 8)); }
  else { w_u32(C_inputFile); w_i64(ld64le(d)); w_u32(ld64le(d + 8)); }
  if (nl > 0) { w_bytes(ld64le(d + 64), nl); } else { w_bytes(AP_XB, 0); }
  if (ld64le(d + 16) == 0) { w_bytes(AP_XB, 0); }
  return 0;
}
func w_doc_attrs(d) {
  let kind = ld64le(d + 24); let nl = ld64le(d + 72); let n = 0;
  let isv = kind == 5 || kind == 6 || kind == 8;
  if (isv) { n += 1; } if (kind == 6) { n += 1; } if (kind == 3 || kind == 4) { n += 1; } if (kind == 7) { n += 1; }
  let has_name = nl > 0 && kind != 3; if (has_name) { n += 1; }
  w_u32(0x1cb5c415); w_u32(n);
  if (isv) {
    w_u32(C_documentAttributeVideo); w_u32((kind == 8 ? 1 : 0) | (kind != 6 ? 2 : 0));
    w_i64(i2f64(ld64le(d + 48))); w_u32(ld64le(d + 32)); w_u32(ld64le(d + 40));
  }
  if (kind == 6) { w_u32(C_documentAttributeAnimated); }
  if (kind == 3 || kind == 4) { w_u32(C_documentAttributeAudio); w_u32(kind == 3 ? 1024 : 0); w_u32(ld64le(d + 48)); }
  if (kind == 7) { w_u32(C_documentAttributeSticker); w_u32(0); w_bytes(AP_XB, 0); w_u32(C_inputStickerSetEmpty); }
  if (has_name) { w_u32(C_documentAttributeFilename); w_bytes(ld64le(d + 64), nl); }
  return 0;
}
export func ap_send_media(dialog, desc_off, reply_to, flags) {
  let d = desc_off; let kind = ld64le(d + 24);
  if (kind < 1 || kind > 8 || ld64le(d + 8) < 1) { return TG_ERR_ARG; }
  zero(AP_XB, 8);
  let rid = new_random();
  let fl = 0; if ((ld64le(d + 56) & 1) != 0 || (flags & 1) != 0) { fl |= 32; } if (reply_to != 0) { fl |= 1; }
  let b = rq_begin();
  w_u32(M_messages_sendMedia); w_u32(fl); w_input_peer(dialog);
  if (reply_to != 0) { w_u32(C_inputReplyToMessage); w_u32(0); w_u32(reply_to); }
  let spoiler = (ld64le(d + 56) & 2) != 0;
  if (kind == 1) {
    w_u32(C_inputMediaUploadedPhoto); w_u32(spoiler ? 4 : 0); w_input_file(d);
  } else {
    let df = 0; if (kind == 2) { df |= 16; } if (spoiler) { df |= 32; }
    w_u32(C_inputMediaUploadedDocument); w_u32(df); w_input_file(d);
    let ml = ld64le(d + 88);
    if (ml > 0) { w_bytes(ld64le(d + 80), ml); } else { w_bytes(AP_XB, 0); }
    w_doc_attrs(d);
  }
  let cl = ld64le(d + 104);
  if (cl > 0) { w_bytes(ld64le(d + 96), cl); } else { w_bytes(AP_XB, 0); }
  w_i64(rid);
  return finish_send(api_rpc(w_done(b)));
}

// ======================= contacts / groups / channels =======================
func gsp(r, f) { let c = tf(r, f); if (c < 0) { return 0; } return tS(c); }
func w_input_chan_or_chat_user(uid) { w_input_user(uid); return 0; }
// contacts: PEER records for every contact
export func ap_contacts(z, z1, z2, z3) {
  let b = rq_begin();
  w_u32(M_contacts_getContacts); w_i64(0);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  if (tid(0) == C_contacts_contacts) { harvest(tf(0, F_contacts_contacts_users), 0 - 1, 0); }
  return ob_finish();
}
// resolve @username -> PEER record(s)
export func ap_resolve(name_span, z, z1, z2) {
  let n = sp_len(name_span); if (n < 1 || n > 64) { return TG_ERR_ARG; }
  let b = rq_begin();
  w_u32(M_contacts_resolveUsername); w_u32(0); w_bytes(sp_off(name_span), n);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  if (tid(0) == C_contacts_resolvedPeer) { harvest(tf(0, F_contacts_resolvedPeer_users), tf(0, F_contacts_resolvedPeer_chats), 0); }
  return ob_finish();
}
export func ap_search_contacts(q_span, limit, z, z1) {
  let n = sp_len(q_span); if (n < 1 || n > 128 || limit < 1 || limit > 100) { return TG_ERR_ARG; }
  let b = rq_begin();
  w_u32(M_contacts_search); w_bytes(sp_off(q_span), n); w_u32(limit);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  if (tid(0) == C_contacts_found) { harvest(tf(0, F_contacts_found_users), tf(0, F_contacts_found_chats), 0); }
  return ob_finish();
}
// kind 23 PEER_FULL: 0 dialog 1/2 about 3 participants 4 admins 5 pinned_msg_id 6 linked_chat 7 slowmode_s 8 common_chats 9 ttl_period 10 kicked 11 flags(1 can_view_participants) 12 online
func peer_full_rec(dialog, fc) {
  let p = rec_open(23, 13); if (p < 0) { return 0; }
  rec_w(p, 0, dialog);
  let id = tid(fc);
  if (id == C_channelFull) {
    rec_strw(p, 1, sp_off(gsp(fc, F_channelFull_about)), sp_len(gsp(fc, F_channelFull_about)));
    rec_w(p, 3, gI(fc, F_channelFull_participants_count, 0)); rec_w(p, 4, gI(fc, F_channelFull_admins_count, 0));
    rec_w(p, 5, gI(fc, F_channelFull_pinned_msg_id, 0)); rec_w(p, 6, gL(fc, F_channelFull_linked_chat_id, 0));
    rec_w(p, 7, gI(fc, F_channelFull_slowmode_seconds, 0)); rec_w(p, 10, gI(fc, F_channelFull_kicked_count, 0));
    rec_w(p, 11, hb(fc, F_channelFull_can_view_participants)); rec_w(p, 12, gI(fc, F_channelFull_online_count, 0));
  } else if (id == C_chatFull) {
    rec_strw(p, 1, sp_off(gsp(fc, F_chatFull_about)), sp_len(gsp(fc, F_chatFull_about)));
    rec_w(p, 5, gI(fc, F_chatFull_pinned_msg_id, 0));
    let pv = tf(fc, F_chatFull_participants);
    if (pv >= 0 && tid(pv) == C_chatParticipants) { let v = tf(pv, F_chatParticipants_participants); if (v >= 0) { rec_w(p, 3, tcnt(v)); } }
  } else if (id == C_userFull) {
    rec_strw(p, 1, sp_off(gsp(fc, F_userFull_about)), sp_len(gsp(fc, F_userFull_about)));
    rec_w(p, 5, gI(fc, F_userFull_pinned_msg_id, 0)); rec_w(p, 8, gI(fc, F_userFull_common_chats_count, 0)); rec_w(p, 9, gI(fc, F_userFull_ttl_period, 0));
  }
  rec_close(p);
  return 1;
}
export func ap_peer_info(dialog, z, z1, z2) {
  let b = rq_begin(); let fc = 0 - 1; let us = 0 - 1; let ch = 0 - 1;
  if (did_is_user(dialog)) { w_u32(M_users_getFullUser); w_input_user(dialog); }
  else if (did_is_channel(dialog)) { w_u32(M_channels_getFullChannel); w_input_channel(did_channel(dialog)); }
  else { w_u32(M_messages_getFullChat); w_i64(did_chat(dialog)); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  if (tid(0) == C_users_userFull) { fc = tf(0, F_users_userFull_full_user); us = tf(0, F_users_userFull_users); ch = tf(0, F_users_userFull_chats); }
  else if (tid(0) == C_messages_chatFull) { fc = tf(0, F_messages_chatFull_full_chat); us = tf(0, F_messages_chatFull_users); ch = tf(0, F_messages_chatFull_chats); }
  else { return TG_ERR_PROTO; }
  harvest(us, ch, 0);
  if (fc >= 0) { peer_full_rec(dialog, fc); }
  return ob_finish();
}
// kind 24 MEMBER: 0 dialog 1 user_id 2 role(1 member 2 creator 3 admin 4 banned 5 left 6 self) 3 inviter 4 date
func member_rec(dialog, uid, rd, inviter) {
  let p = rec_open(24, 5); if (p < 0) { return 0; }
  rec_w(p, 0, dialog); rec_w(p, 1, uid); rec_w(p, 2, rd & 255); rec_w(p, 3, inviter); rec_w(p, 4, rd >> 8);
  rec_close(p); return 1;
}
func peer_uid(pr) { if (pr >= 0 && tid(pr) == C_peerUser) { return gL(pr, F_peerUser_user_id, 0); } return 0; }
func channel_members(dialog, vec) {
  if (vec < 0) { return 0; }
  let c = vec + 1; let i = 0; let cnt = tcnt(vec);
  while (i < cnt) {
    let id = tid(c);
    if (id == C_channelParticipant) { member_rec(dialog, gL(c, F_channelParticipant_user_id, 0), (1) | ((gI(c, F_channelParticipant_date, 0)) << 8), 0); }
    else if (id == C_channelParticipantSelf) { member_rec(dialog, gL(c, F_channelParticipantSelf_user_id, 0), (6) | ((gI(c, F_channelParticipantSelf_date, 0)) << 8), gL(c, F_channelParticipantSelf_inviter_id, 0)); }
    else if (id == C_channelParticipantCreator) { member_rec(dialog, gL(c, F_channelParticipantCreator_user_id, 0), (2) | ((0) << 8), 0); }
    else if (id == C_channelParticipantAdmin) { member_rec(dialog, gL(c, F_channelParticipantAdmin_user_id, 0), (3) | ((gI(c, F_channelParticipantAdmin_date, 0)) << 8), gL(c, F_channelParticipantAdmin_inviter_id, 0)); }
    else if (id == C_channelParticipantBanned) { member_rec(dialog, peer_uid(tf(c, F_channelParticipantBanned_peer)), (hb(c, F_channelParticipantBanned_left) ? 5 : 4) | ((gI(c, F_channelParticipantBanned_date, 0)) << 8), gL(c, F_channelParticipantBanned_kicked_by, 0)); }
    else if (id == C_channelParticipantLeft) { member_rec(dialog, peer_uid(tf(c, F_channelParticipantLeft_peer)), (5) | ((0) << 8), 0); }
    c = tnx(c); i += 1;
  }
  return 0;
}
func chat_members(dialog, vec) {
  if (vec < 0) { return 0; }
  let c = vec + 1; let i = 0; let cnt = tcnt(vec);
  while (i < cnt) {
    let id = tid(c);
    if (id == C_chatParticipant) { member_rec(dialog, gL(c, F_chatParticipant_user_id, 0), (1) | ((gI(c, F_chatParticipant_date, 0)) << 8), gL(c, F_chatParticipant_inviter_id, 0)); }
    else if (id == C_chatParticipantCreator) { member_rec(dialog, gL(c, F_chatParticipantCreator_user_id, 0), (2) | ((0) << 8), 0); }
    else if (id == C_chatParticipantAdmin) { member_rec(dialog, gL(c, F_chatParticipantAdmin_user_id, 0), (3) | ((gI(c, F_chatParticipantAdmin_date, 0)) << 8), gL(c, F_chatParticipantAdmin_inviter_id, 0)); }
    c = tnx(c); i += 1;
  }
  return 0;
}
export func ap_members(dialog, offset, limit, z) {
  if (did_is_user(dialog)) { return TG_ERR_ARG; }
  if (limit < 1 || limit > 200) { limit = 200; }
  let b = rq_begin();
  if (did_is_channel(dialog)) {
    w_u32(M_channels_getParticipants); w_input_channel(did_channel(dialog)); w_u32(C_channelParticipantsRecent); w_u32(offset); w_u32(limit); w_i64(0);
  } else { w_u32(M_messages_getFullChat); w_i64(did_chat(dialog)); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  ob_begin();
  if (tid(0) == C_channels_channelParticipants) {
    harvest(tf(0, F_channels_channelParticipants_users), tf(0, F_channels_channelParticipants_chats), 0);
    channel_members(dialog, tf(0, F_channels_channelParticipants_participants));
  } else if (tid(0) == C_messages_chatFull) {
    harvest(tf(0, F_messages_chatFull_users), tf(0, F_messages_chatFull_chats), 0);
    let fc = tf(0, F_messages_chatFull_full_chat);
    let pv = fc >= 0 ? tf(fc, F_chatFull_participants) : 0 - 1;
    if (pv >= 0 && tid(pv) == C_chatParticipants) { chat_members(dialog, tf(pv, F_chatParticipants_participants)); }
  } else { return TG_ERR_PROTO; }
  return ob_finish();
}
export func ap_join(dialog, z, z1, z2) {
  if (did_is_channel(dialog) == 0) { return TG_ERR_ARG; }
  let b = rq_begin(); w_u32(M_channels_joinChannel); w_input_channel(did_channel(dialog));
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result(); return 0;
}
export func ap_leave(dialog, z, z1, z2) {
  let b = rq_begin();
  if (did_is_channel(dialog)) { w_u32(M_channels_leaveChannel); w_input_channel(did_channel(dialog)); }
  else if (did_is_user(dialog)) { return TG_ERR_ARG; }
  else { w_u32(M_messages_deleteChatUser); w_u32(0); w_i64(did_chat(dialog)); w_u32(C_inputUserSelf); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result(); return 0;
}
export func ap_chat_title(dialog, title_span, z, z1) {
  let n = sp_len(title_span); if (n < 1 || n > 128 || did_is_user(dialog)) { return TG_ERR_ARG; }
  let b = rq_begin();
  if (did_is_channel(dialog)) { w_u32(M_channels_editTitle); w_input_channel(did_channel(dialog)); }
  else { w_u32(M_messages_editChatTitle); w_i64(did_chat(dialog)); }
  w_bytes(sp_off(title_span), n);
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result(); return 0;
}
export func ap_add_member(dialog, user_id, z, z1) {
  let b = rq_begin();
  if (did_is_channel(dialog)) { w_u32(M_channels_inviteToChannel); w_input_channel(did_channel(dialog)); w_u32(0x1cb5c415); w_u32(1); w_input_user(user_id); }
  else if (did_is_user(dialog)) { return TG_ERR_ARG; }
  else { w_u32(M_messages_addChatUser); w_i64(did_chat(dialog)); w_input_user(user_id); w_u32(100); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  return 0;
}
export func ap_remove_member(dialog, user_id, z, z1) {
  let b = rq_begin();
  if (did_is_channel(dialog)) {
    w_u32(M_channels_editBanned); w_input_channel(did_channel(dialog));
    w_u32(C_inputPeerUser); w_i64(user_id); let a = pr_get(user_id); w_i64(a == 0 ? 0 : ld64le(a + 8));
    w_u32(C_chatBannedRights); w_u32(1); w_u32(0);
  } else if (did_is_user(dialog)) { return TG_ERR_ARG; }
  else { w_u32(M_messages_deleteChatUser); w_u32(0); w_i64(did_chat(dialog)); w_input_user(user_id); }
  let r = api_rpc(w_done(b)); if (r < 0) { return r; }
  proc_result(); return 0;
}
// clear / delete a (non-channel) chat history. flags: 1 just_clear, 2 revoke for everybody. Loops until the server reports no more.
export func ap_delete_history(dialog, flags, max_id, z) {
  if (did_is_channel(dialog)) { return TG_ERR_UNSUPPORTED; }
  let i = 0;
  while (i < 20) {
    let fl = 0; if ((flags & 1) != 0) { fl |= 1; } if ((flags & 2) != 0) { fl |= 2; }
    let b = rq_begin();
    w_u32(M_messages_deleteHistory); w_u32(fl); w_input_peer(dialog); w_u32(max_id);
    let r = api_rpc(w_done(b)); if (r < 0) { return r; }
    affected(0);
    if (tid(0) != C_messages_affectedHistory || gI(0, F_messages_affectedHistory_offset, 0) <= 0) { return 0; }
    i += 1;
  }
  return 0;
}
