module tg_mtproto;
cap NET|CLOCK|FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_crypto::sha1(4);
import tg_crypto::sha256(4);
import tg_crypto::rand(4);
import tg_crypto::ige(4);
import tg_net::net_close(0);
import tg_net::tp_send(4);
import tg_net::tp_recv(4);
import tg_net::msg_id_next(0);
import tg_net::set_time_offset(1);
import tg_net::unix_now(0);
include "prelude.wl";

// MTProto 2.0 encrypted session layer: msg_key (SHA-256), AES-256-IGE, containers, acks, salt/session handling.
// Buffers are caller-owned (mt_cfg): tx_off/rx_off point at >= 128 spare bytes + payload capacity.

const AK_SRC = 0x5100;    // tg_auth: auth_key(256) | key_id(8) | salt(8)
const M_KEY = 0xB000;     // 256 auth_key
const M_KID = 0xB100;     // 8
const M_SALT = 0xB108;    // 8 current server salt
const M_SESS = 0xB110;    // 8 session_id
const M_SEQ = 0xB118;     // number of content-related messages sent
const M_RXOFF = 0xB120;
const M_RXCAP = 0xB128;
const M_TXOFF = 0xB130;
const M_TXCAP = 0xB138;
const M_LASTID = 0xB140;  // msg_id of the last sent message
const M_HAVE = 0xB148;    // 1 when a key is installed
const M_CPOS = 0xB150;    // container cursor (absolute offset of next sub-message), 0 = none
const M_CEND = 0xB158;
const M_CLEFT = 0xB160;   // sub-messages left in the container
const M_RMID = 0xB168;    // current message: msg_id
const M_RSEQ = 0xB170;    // seq_no
const M_ROFF = 0xB178;    // body offset
const M_RLEN = 0xB180;    // body length
const M_FIRST = 0xB188;   // first_msg_id from new_session_created (for resend decisions)
const M_NACK = 0xB190;    // number of pending acks
const M_ACKS = 0xB200;    // up to 64 pending msg_ids (8 bytes each) -> 0xB200..0xB400
const M_H1 = 0xB400;      // sha256_a (32)
const M_H2 = 0xB420;      // sha256_b (32)
const M_MK = 0xB440;      // msg_key (16)
const M_AESK = 0xB450;    // 32
const M_AESIV = 0xB470;   // 32
const M_SCR = 0xB500;     // 80 concat scratch
const M_ERR = 0xB5C0;     // last bad_msg error code
const M_RPCERR = 0xB5C8;  // last rpc_error code
const M_BADID = 0xB5D0;   // bad_msg_id of the last bad_server_salt / bad_msg_notification
const M_UPID = 0xB5D8;    // req_msg_id (rpc_result) / pong msg_id
const MAX_ACKS = 64;
const M_RXN = 0xA000;     // number of server msg_ids accepted since the session started (ring write counter); private page, see docs/MODULE_ABI.md
const M_RING = 0xA040;    // RX_RING most recent accepted server msg_ids (8 bytes each) -> 0xA040..0xA83F
const RX_RING = 256;
const RX_PAST = 300;      // seconds a msg_id may lag behind our (server-synced) clock
const RX_FUTURE = 30;     // seconds a msg_id may be ahead of it

export func mt_cfg(rx_off, rx_cap, tx_off, tx_cap) {
  if (range_ok(rx_off, rx_cap) == 0 || range_ok(tx_off, tx_cap) == 0) { return TG_ERR_BOUNDS; }
  if (rx_cap < 4096 || tx_cap < 4096) { return TG_ERR_ARG; }
  st64le(M_RXOFF, rx_off); st64le(M_RXCAP, rx_cap); st64le(M_TXOFF, tx_off); st64le(M_TXCAP, tx_cap);
  return 0;
}
// install a key: key(256 bytes at key_off), salt(8 bytes at salt_off) ; new random session
export func mt_install(key_off, salt_off, z, z2) {
  if (range_ok(key_off, 256) == 0 || range_ok(salt_off, 8) == 0) { return TG_ERR_BOUNDS; }
  cpy(M_KEY, key_off, 256); cpy(M_SALT, salt_off, 8);
  let r = sha1(M_KEY, 256, M_H1, 0); if (r < 0) { return r; }
  cpy(M_KID, M_H1 + 12, 8);
  return mt_new_session();
}
export func mt_new_session() {
  let r = rand(M_SESS, 8, 0, 0); if (r < 0) { return r; }
  st64le(M_SEQ, 0); st64le(M_LASTID, 0); st64le(M_CPOS, 0); st64le(M_NACK, 0); st64le(M_RXN, 0); st64le(M_HAVE, 1);
  return 0;
}
// adopt the key just negotiated by tg_auth (shared fixed layout, see docs/MODULE_ABI.md)
export func mt_adopt(z, z1, z2, z3) {
  cpy(M_KEY, AK_SRC, 256); cpy(M_KID, AK_SRC + 256, 8); cpy(M_SALT, AK_SRC + 264, 8);
  return mt_new_session();
}
export func mt_set_salt(off, z, z2, z3) { cpy(M_SALT, off, 8); return 0; }
export func mt_get_salt(out, z, z2, z3) { cpy(out, M_SALT, 8); return 8; }
export func mt_get_session(out, z, z2, z3) { cpy(out, M_SESS, 8); return 8; }
export func mt_set_session(off, seq, z, z2) { cpy(M_SESS, off, 8); st64le(M_SEQ, seq); st64le(M_HAVE, 1); return 0; }
export func mt_get_seq(z, z1, z2, z3) { return ld64le(M_SEQ); }
export func mt_last(z, z1, z2, z3) { return ld64le(M_LASTID); }
export func mt_nack(z, z1, z2, z3) { return ld64le(M_NACK); }
func now_ms() { return sys_clock(1) / 1000000; }
export func mt_cur(out, z, z2, z3) { st64le(out, ld64le(M_RMID)); st64le(out + 8, ld64le(M_RSEQ)); st64le(out + 16, ld64le(M_ROFF)); st64le(out + 24, ld64le(M_RLEN)); st64le(out + 32, ld64le(M_UPID)); st64le(out + 40, ld64le(M_BADID)); st64le(out + 48, ld64le(M_ERR)); st64le(out + 56, ld64le(M_RPCERR)); return 64; }

// derive aes key/iv for msg_key at M_MK ; x = 0 (client->server) or 8 (server->client)
func derive(x) {
  cpy(M_SCR, M_MK, 16); cpy(M_SCR + 16, M_KEY + x, 36);
  let r = sha256(M_SCR, 52, M_H1, 0); if (r < 0) { return r; }
  cpy(M_SCR, M_KEY + 40 + x, 36); cpy(M_SCR + 36, M_MK, 16);
  r = sha256(M_SCR, 52, M_H2, 0); if (r < 0) { return r; }
  cpy(M_AESK, M_H1, 8); cpy(M_AESK + 8, M_H2 + 8, 16); cpy(M_AESK + 24, M_H1 + 24, 8);
  cpy(M_AESIV, M_H2, 8); cpy(M_AESIV + 8, M_H1 + 8, 16); cpy(M_AESIV + 24, M_H2 + 24, 8);
  return 0;
}

// seq_no for the next outgoing message
func next_seq(content) {
  let n = ld64le(M_SEQ);
  if (content) { st64le(M_SEQ, n + 1); return n * 2 + 1; }
  return n * 2;
}

// Encrypt and send one message whose body is mem[body_off, +body_len) (body_len multiple of 4).
// content != 0 -> content-related (needs an ack). Returns the msg_id (> 0) or an error (< 0).
export func mt_send(body_off, body_len, content, z) {
  if (ld64le(M_HAVE) != 1) { return TG_ERR_STATE; }
  if (body_len <= 0 || (body_len & 3) != 0) { return TG_ERR_ARG; }
  if (range_ok(body_off, body_len) == 0) { return TG_ERR_BOUNDS; }
  let tx = ld64le(M_TXOFF);
  let cap = ld64le(M_TXCAP);
  let pad = 12 + ((0 - (32 + body_len + 12)) & 15);
  let plen = 32 + body_len + pad;
  if (plen + 128 > cap) { return TG_ERR_TOO_BIG; }
  let p = tx + 64;                      // plaintext
  let mid = msg_id_next();
  st64le(M_LASTID, mid);
  cpy(p, M_SALT, 8); cpy(p + 8, M_SESS, 8); st64le(p + 16, mid);
  st32le(p + 24, next_seq(content)); st32le(p + 28, body_len);
  cpy(p + 32, body_off, body_len);
  let r = rand(p + 32 + body_len, pad, 0, 0); if (r < 0) { return r; }
  // msg_key = sha256(auth_key[88..120] + plaintext)[8..24]
  cpy(tx + 32, M_KEY + 88, 32);
  r = sha256(tx + 32, 32 + plen, M_H1, 0); if (r < 0) { return r; }
  cpy(M_MK, M_H1 + 8, 16);
  zero(tx + 32, 32);                    // auth_key[88..120] slice must not outlive the hash
  r = derive(0); if (r < 0) { return r; }
  r = ige(1, (M_AESK << 32) | M_AESIV, sp_mk(p, plen), p); if (r < 0) { return r; }
  cpy(tx + 40, M_KID, 8); cpy(tx + 48, M_MK, 16);
  r = tp_send(tx + 40, 24 + plen, 20000, 0); if (r < 0) { return r; }
  return mid;
}

// Validate the msg_id of an incoming (authenticated) server message; returns 1 to accept it (and remember it), 0 to drop it silently.
// core.telegram.org/mtproto/security_guidelines#checking-msg-id and /description#message-identifier-msg-id:
//  - server msg_ids are odd (1 or 3 mod 4);
//  - the embedded unix time must be within [now - 300 s, now + 30 s] of the server-synced clock; bad_msg_notification is exempt
//    from this window because it is how a skewed clock is repaired (codes 16/17), but never from parity/replay checks;
//  - a msg_id already seen is a replay -> dropped, and not acked;
//  - once the ring of the last RX_RING ids is full, an id below the smallest one cannot be told apart from a replay -> dropped.
func check_rx_mid(mid, off, len) {
  if ((mid & 1) == 0) { return 0; }
  let badmsg = 0;
  if (len >= 4 && ld32le(off) == 0xa7eff811) { badmsg = 1; }
  if (badmsg == 0) {
    let t = (mid >> 32) & 0xFFFFFFFF;
    let now = unix_now();
    if (t < now - RX_PAST || t > now + RX_FUTURE) { return 0; }
  }
  let n = ld64le(M_RXN);
  let cnt = n;
  if (cnt > RX_RING) { cnt = RX_RING; }
  let i = 0; let mn = 0x7FFFFFFFFFFFFFFF;
  while (i < cnt) {
    let v = ld64le(M_RING + i * 8);
    if (v == mid) { return 0; }
    if (v < mn) { mn = v; }
    i += 1;
  }
  if (cnt == RX_RING && mid < mn) { return 0; }
  st64le(M_RING + (n & (RX_RING - 1)) * 8, mid);
  st64le(M_RXN, n + 1);
  return 1;
}

// Receive and decrypt one transport packet. Returns 0 and leaves the plaintext message fields in M_R*, 1 when the packet was authentic but its msg_id was rejected (dropped), or an error.
func recv_packet(timeout_ms) {
  let rx = ld64le(M_RXOFF); let cap = ld64le(M_RXCAP);
  let n = tp_recv(rx + 64, cap - 64, timeout_ms, 0);
  if (n < 0) { return n; }
  if (n < 24 + 32 + 12 || ((n - 24) & 15) != 0) { return TG_ERR_PROTO; }
  if (ceq(rx + 64, M_KID, 8) == 0) { return TG_ERR_AUTH; }
  cpy(M_MK, rx + 72, 16);
  let cl = n - 24;
  let p = rx + 88;
  let r = derive(8); if (r < 0) { return r; }
  r = ige(0, (M_AESK << 32) | M_AESIV, sp_mk(p, cl), p); if (r < 0) { return r; }
  cpy(rx + 56, M_KEY + 96, 32);
  r = sha256(rx + 56, 32 + cl, M_H1, 0);
  zero(rx + 56, 32);                    // auth_key[96..128] slice must not outlive the hash
  if (r < 0) { return r; }
  if (ceq(M_H1 + 8, M_MK, 16) == 0) { return TG_ERR_HASH; }
  if (ceq(p + 8, M_SESS, 8) == 0) { return TG_ERR_PROTO; }
  let blen = ld32le(p + 28);
  if (blen < 4 || (blen & 3) != 0 || 32 + blen > cl || cl - 32 - blen < 12 || cl - 32 - blen > 1024) { return TG_ERR_PROTO; }
  let rmid = ld64le(p + 16);
  if (check_rx_mid(rmid, p + 32, blen) == 0) { return 1; }
  st64le(M_RMID, rmid); st64le(M_RSEQ, ld32le(p + 24));
  st64le(M_ROFF, p + 32); st64le(M_RLEN, blen);
  return 0;
}

// queue an ack for a content-related message
func queue_ack(mid) {
  let n = ld64le(M_NACK);
  if (n >= MAX_ACKS) { return 0; }
  st64le(M_ACKS + n * 8, mid); st64le(M_NACK, n + 1);
  return 0;
}
// send msgs_ack for everything queued (not content-related)
export func mt_flush_acks(z, z1, z2, z3) {
  let n = ld64le(M_NACK);
  if (n == 0) { return 0; }
  let b = M_SCR + 0x100;   // 0xB600 body scratch (4 + 4 + 4 + 8n bytes)
  st32le(b, 0x62d6b459); st32le(b + 4, 0x1cb5c415); st32le(b + 8, n);
  cpy(b + 12, M_ACKS, n * 8);
  st64le(M_NACK, 0);
  let r = mt_send(b, 12 + n * 8, 0, 0);
  if (r < 0) { return r; }
  return n;
}

// advance to the next message inside the current packet/container; returns 1 when a message is current, 0 when exhausted
func container_next() {
  while (1) {
    let left = ld64le(M_CLEFT);
    if (left <= 0) { st64le(M_CPOS, 0); return 0; }
    let pos = ld64le(M_CPOS); let end = ld64le(M_CEND);
    if (pos + 16 > end) { return TG_ERR_TL; }
    let l = ld32le(pos + 12);
    if (l < 4 || (l & 3) != 0 || pos + 16 + l > end) { return TG_ERR_TL; }
    st64le(M_CPOS, pos + 16 + l); st64le(M_CLEFT, left - 1);
    let cmid = ld64le(pos);
    if (check_rx_mid(cmid, pos + 16, l) == 0) { continue; }   // dropped inner message: not surfaced, not acked
    st64le(M_RMID, cmid); st64le(M_RSEQ, ld32le(pos + 8));
    st64le(M_ROFF, pos + 16); st64le(M_RLEN, l);
    return 1;
  }
  return 0;
}

// Event kinds returned by mt_poll
const EV_NONE = 0;      // timeout, nothing arrived
const EV_RESULT = 1;    // rpc_result: M_UPID = req_msg_id, body = result object (maybe gzip_packed / rpc_error handled)
const EV_UPDATE = 2;    // any other object (updates*, etc.): body at M_ROFF/M_RLEN
const EV_PONG = 3;      // pong: M_UPID = msg_id of the ping, ping_id at body+12
const EV_BADSALT = 4;   // salt replaced; M_BADID = message to resend
const EV_BADMSG = 5;    // bad_msg_notification: M_ERR = code, M_BADID
const EV_RPCERR = 6;    // rpc_result carrying rpc_error: M_UPID = req_msg_id, M_RPCERR = code, body = rpc_error object
const EV_SESSION = 7;   // new_session_created

// Wait for the next meaningful event. Service messages are consumed here. Returns an EV_* kind or an error.
export func mt_poll(timeout_ms, z, z2, z3) {
  let deadline = timeout_ms > 0 ? (now_ms() + timeout_ms) : 0;
  let first = 1; let drops = 0; let svc = 0;
  while (1) {
    let have = 0;
    if (ld64le(M_CPOS) != 0) { have = container_next(); if (have < 0) { return have; } }
    if (have == 0) {
      let wait_ms = 0;
      if (timeout_ms > 0) {
        if (first) { wait_ms = timeout_ms; }
        else {
          wait_ms = deadline - now_ms();
          if (wait_ms <= 0) { return EV_NONE; }
        }
      }
      let r = recv_packet(wait_ms);
      first = 0;
      if (r == 1) { drops += 1; if (drops >= 16) { return EV_NONE; } continue; }   // replayed / stale / malformed msg_id: ignore, keep waiting
      if (r == TG_ERR_TIMEOUT) { return EV_NONE; }
      if (r < 0) { return r; }
      let off = ld64le(M_ROFF); let l = ld64le(M_RLEN);
      if (ld32le(off) == 0x73f1f8dc) {
        if (l < 8) { return TG_ERR_TL; }
        st64le(M_CPOS, off + 8); st64le(M_CEND, off + l); st64le(M_CLEFT, ld32le(off + 4));
        continue;
      }
    }
    let mid = ld64le(M_RMID); let seq = ld64le(M_RSEQ);
    let off = ld64le(M_ROFF); let l = ld64le(M_RLEN);
    if ((seq & 1) != 0) { queue_ack(mid); }
    let ctor = ld32le(off);
    if (ctor == 0x62d6b459) {                                   // msgs_ack
      svc += 1;
      if (svc >= 64) { return EV_NONE; }
      continue;
    }
    if (ctor == 0x9ec20908) {                                   // new_session_created
      if (l >= 28) { cpy(M_SALT, off + 20, 8); st64le(M_FIRST, ld64le(off + 4)); }
      return EV_SESSION;
    }
    if (ctor == 0xedab447b) {                                   // bad_server_salt
      if (l < 28) { return TG_ERR_TL; }
      cpy(M_SALT, off + 20, 8); st64le(M_BADID, ld64le(off + 4));
      return EV_BADSALT;
    }
    if (ctor == 0xa7eff811) {                                   // bad_msg_notification
      if (l < 20) { return TG_ERR_TL; }
      let code = ld32le(off + 16);
      st64le(M_BADID, ld64le(off + 4)); st64le(M_ERR, code);
      if (code == 16 || code == 17) { set_time_offset(mid >> 32); }   // client clock off: take the server time from its msg_id
      return EV_BADMSG;
    }
    if (ctor == 0x347773c5) { if (l < 20) { return TG_ERR_TL; } st64le(M_UPID, ld64le(off + 4)); return EV_PONG; }
    if (ctor == 0xf35c6d01) {                                   // rpc_result
      if (l < 16) { return TG_ERR_TL; }
      st64le(M_UPID, ld64le(off + 4));
      st64le(M_ROFF, off + 12); st64le(M_RLEN, l - 12);
      if (ld32le(off + 12) == 0x2144ca19) { st64le(M_RPCERR, ld32le(off + 16)); return EV_RPCERR; }
      return EV_RESULT;
    }
    if (ctor == 0x3072cfa1 || ctor == 0xa1f9a7c6) { /* unhandled gzip-wrapped update: surfaced to the caller */ }
    return EV_UPDATE;
  }
  return EV_NONE;
}
