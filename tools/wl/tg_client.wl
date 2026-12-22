module tg_client;
cap NET|CLOCK|FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_net::net_close(0);
import tg_net::tp_connect(4);
import tg_crypto::rand(4);
import tg_net::unix_now(0);
import tg_net::time_offset(0);
import tg_net::time_offset_set(1);
import tg_auth::auth_exchange(4);
import tg_auth::auth_out(4);
import tg_mtproto::mt_cfg(4);
import tg_mtproto::mt_install(4);
import tg_mtproto::mt_adopt(4);
import tg_mtproto::mt_send(4);
import tg_mtproto::mt_poll(4);
import tg_mtproto::mt_cur(4);
import tg_mtproto::mt_flush_acks(4);
import tg_mtproto::mt_nack(4);
import tg_mtproto::mt_new_session(0);
import tg_tl::tl_cfg(4);
import tg_tl::tl_decode(4);
import tg_mtproto::mt_get_salt(4);
import tg_session::ss_open(4);
import tg_session::ss_save(4);
import tg_session::ss_close(4);
ffi f_uncompress "libz.so.1" "uncompress" (mut, mut, ro, i) -> i32;
ffi f_crc32 "libz.so.1" "crc32" (i, ro, i) -> i64;
ffi f_usleep "libc.so.6" "usleep" (i) -> i32;
ffi f_cleanse "libcrypto.so.3" "OPENSSL_cleanse" (mut, i) -> void;
include "prelude.wl";
include "tl_ids.wl";

// Client layer: DC connections + per-DC auth keys, request builders, RPC call loop (salt/ack/flood/migrate handling),
// invokeWithLayer(initConnection(...)) wrapping with a configurable device_model/app_version, gzip_packed results.
// api_id / api_hash / device strings are *configuration* (cl_set); nothing is hardcoded here.

const ERR_DUP = -24;        // AUTH_KEY_DUPLICATED: the worker must stop (the session file is never deleted)
const ERR_FATAL = -25;      // call refused because a previous fatal error was recorded
const GZIP_ID = 0x3072cfa1;

const W_CUR = 0xC100; const W_END = 0xC108; const W_ERR = 0xC110;
// client state 0xC200..
const CL_REQ = 0xC200; const CL_REQCAP = 0xC208; const CL_WRAP = 0xC210; const CL_WRAPCAP = 0xC218;
const CL_GZ = 0xC220; const CL_GZCAP = 0xC228; const CL_INITED = 0xC230; const CL_DC = 0xC238;
const CL_RESOFF = 0xC240; const CL_RESLEN = 0xC248; const CL_FLOODMAX = 0xC250; const CL_FATAL = 0xC258;
const CL_RPCCODE = 0xC260; const CL_RPCARG = 0xC268; const CL_RPCLEN = 0xC270; const CL_APIID = 0xC278;
const CL_NUPD = 0xC280; const CL_NSALT = 0xC288; const CL_NRESEND = 0xC290; const CL_BADCODE = 0xC298;
const CL_LTPEND = 0xC2E8; const CL_HOVR = 0xC2D8; const CL_HPORT = 0xC2E0; const HOVB = 0xD840;
const CL_LGW = 0xC2D0; const CL_SSW = 0xC2C0; const CL_SAVE = 0xC2C8; const CL_ZRC = 0xC2A0; const CL_ULAST = 0xC2A8; const CL_ULAST_LEN = 0xC2B0; const CL_NSESSION = 0xC2B8;
const CL_UQ = 0xC2F0; const CL_UQH = 0xC2F8; const CL_UQT = 0xC300; const CL_UQLOST = 0xC308; const UQ_SZ = 262144;   // M3: queue of raw server updates
const CL_CUR = 0xDA40;       // 64 scratch for mt_cur
const AKTMP = 0xD900;        // 288 scratch for auth_out
const CFGB = 0xC400;         // 8 string slots x 128 bytes: [len(8) | data(120)]
const RPCMSG = 0xC840;       // 128 bytes of the last rpc_error message (tg_client page, after CFGB 0xC400..0xC83F)
const KEYS = 0xDF18;         // DC slot n (1..5) at KEYS + n*KSZ = the key slots of the session plaintext (tg_session SSP 0xE000 + 64 + (n-1)*296)
const KSZ = 296;             // valid(8) | key(256) | key_id(8) | salt(8) | spare(16)
const SSP = 0xE000;
const HOSTB = 0xD800;        // 64 scratch for host strings
const REQ_SZ = 1048576; const WRAP_SZ = 1048576; const GZ_SZ = 2097152; const RX_SZ = 2097152; const TX_SZ = 1048576; const TAPE_RECS = 65536;
const LG_SZ = 0xA0000;               // login scratch (SRP numbers, QR workspace, PNG)
const WS_TOTAL = 8388608 + 65536 + LG_SZ + UQ_SZ;   // + 64 KiB scratch for the session file + login scratch + the update queue

// well-known production DCs (IPv4:443); the live list comes from help.getConfig
data DCIPS str "149.154.175.53  149.154.167.50  149.154.175.100 149.154.167.91  91.108.56.130   ";
data S_DUP str "AUTH_KEY_DUPLICATED";
data S_FLOOD str "FLOOD_WAIT_";
func cd2mem(dst, o, n) { let i = 0; while (i < n) { mem[dst + i] = cd[o + i]; i += 1; } return 0; }
func now_ms() { return sys_clock(1) / 1000000; }
func st64le_aux(o, v) { let i = 0; while (i < 8) { aux[o + i] = (v >> (i * 8)) & 255; i += 1; } return 0; }
func ld64le_aux(o) { let v = 0; let i = 7; while (i >= 0) { v = (v << 8) | aux[o + i]; i -= 1; } return v; }

// ---- TL writer (cursor in mem) ----
func w_at(o, cap) { st64le(W_CUR, o); st64le(W_END, o + cap); st64le(W_ERR, 0); return o; }
func w_room(n) { if (ld64le(W_CUR) + n > ld64le(W_END)) { st64le(W_ERR, TG_ERR_TOO_BIG); return 0; } return 1; }
func w_u32(v) { if (w_room(4)) { let c = ld64le(W_CUR); st32le(c, v); st64le(W_CUR, c + 4); } return 0; }
func w_i64(v) { if (w_room(8)) { let c = ld64le(W_CUR); st64le(c, v); st64le(W_CUR, c + 8); } return 0; }
func w_bytes(src, len) { if (w_room(len + 8)) { let c = ld64le(W_CUR); let n = tlw_bytes(c, src, len); st64le(W_CUR, c + n); } return 0; }
func w_raw(src, len) { if (w_room(len)) { let c = ld64le(W_CUR); cpy(c, src, len); st64le(W_CUR, c + len); } return 0; }
func w_cfg(k) { let b = CFGB + k * 128; w_bytes(b + 8, ld64le(b)); return 0; }
func w_done(base) { if (ld64le(W_ERR) < 0) { return ld64le(W_ERR); } return ld64le(W_CUR) - base; }

// ---- configuration ----
// kind 0: api_id (v) ; 1 api_hash 2 device_model 3 system_version 4 app_version 5 system_lang_code 6 lang_pack 7 lang_code (mem span off/len)
export func cl_set(kind, off, len, v) {
  if (kind == 0) { st64le(CL_APIID, v); return 0; }
  if (kind < 1 || kind > 7) { return TG_ERR_ARG; }
  if (len < 0 || len > 119) { return TG_ERR_ARG; }
  if (range_ok(off, len) == 0) { return TG_ERR_BOUNDS; }
  let b = CFGB + kind * 128;
  st64le(b, len); cpy(b + 8, off, len);
  return 0;
}
func set_default(kind, s0, s1) { // up to 16 ASCII chars packed in two i64 (LE) -> slot
  let b = CFGB + kind * 128; let n = 0;
  while (n < 8 && ((s0 >> (n * 8)) & 255) != 0) { mem[b + 8 + n] = (s0 >> (n * 8)) & 255; n += 1; }
  let m = 0;
  while (m < 8 && ((s1 >> (m * 8)) & 255) != 0 && n < 16) { mem[b + 8 + n] = (s1 >> (m * 8)) & 255; n += 1; m += 1; }
  st64le(b, n);
  return 0;
}
export func cl_opt(kind, v, z, z2) { if (kind == 0) { st64le(CL_FLOODMAX, v); return 0; } return TG_ERR_ARG; }

// Carve the client workspace (WS_TOTAL bytes at ws_off) and configure the lower layers.
export func cl_init(ws_off, z, z2, z3) {
  if (ws_off < 0x10000) { return TG_ERR_ARG; }
  let r = ensure_mem(ws_off + WS_TOTAL); if (r < 0) { return r; }
  let rx = ws_off; let tx = rx + RX_SZ;
  st64le(CL_REQ, tx + TX_SZ); st64le(CL_REQCAP, REQ_SZ);
  st64le(CL_WRAP, tx + TX_SZ + REQ_SZ); st64le(CL_WRAPCAP, WRAP_SZ);
  st64le(CL_GZ, tx + TX_SZ + REQ_SZ + WRAP_SZ); st64le(CL_GZCAP, GZ_SZ);
  let tape = tx + TX_SZ + REQ_SZ + WRAP_SZ + GZ_SZ;
  r = mt_cfg(rx, RX_SZ, tx, TX_SZ); if (r < 0) { return r; }
  r = tl_cfg(tape, TAPE_RECS, 0, 0); if (r < 0) { return r; }
  zero(CFGB, 1024); zero(KEYS, 0xE800 - KEYS);
  st64le(CL_SSW, ws_off + 8388608); st64le(CL_SAVE, 0); st64le(CL_LGW, ws_off + 8388608 + 65536);
  st64le(CL_UQ, ws_off + 8388608 + 65536 + LG_SZ); st64le(CL_UQH, 0); st64le(CL_UQT, 0); st64le(CL_UQLOST, 0);
  set_default(2, 0x6c722d6774, 0);         // device_model "tg-rl"
  set_default(3, 0x78756e694c, 0);         // system_version "Linux"
  set_default(4, 0x302e31, 0);             // app_version "1.0"
  mem[CFGB + 4 * 128 + 8 + 2] = 48;        // "1.0" -> keep bytes 31 2e 30
  set_default(5, 0x6e65, 0);               // system_lang_code "en"
  set_default(7, 0x6e65, 0);               // lang_code "en"
  st64le(CL_FLOODMAX, 10); st64le(CL_FATAL, 0); st64le(CL_INITED, 0); st64le(CL_NUPD, 0); st64le(CL_LTPEND, 0); st64le(CL_HOVR, 0);
  return 0;
}
export func cl_req(z, z1, z2, z3) { return ld64le(CL_REQ); }
export func cl_res_off(z, z1, z2, z3) { return ld64le(CL_RESOFF); }
export func cl_fatal(z, z1, z2, z3) { return ld64le(CL_FATAL); }
export func cl_stats(out, z, z2, z3) { st64le(out, ld64le(CL_NUPD)); st64le(out + 8, ld64le(CL_NSALT)); st64le(out + 16, ld64le(CL_NRESEND)); st64le(out + 24, ld64le(CL_NSESSION)); st64le(out + 32, ld64le(CL_BADCODE)); st64le(out + 40, ld64le(CL_ZRC)); return 48; }
export func cl_rpc_info(out, z, z2, z3) {
  st64le(out, ld64le(CL_RPCCODE)); st64le(out + 8, ld64le(CL_RPCARG)); let n = ld64le(CL_RPCLEN); st64le(out + 16, n); cpy(out + 24, RPCMSG, n);
  return 24 + n;
}

// ---- per-DC auth keys ----
export func cl_key_get(dc, out, z, z2) {
  if (dc < 1 || dc > 5) { return TG_ERR_ARG; }
  let b = KEYS + dc * KSZ;
  if (ld64le(b) != 1) { return 0; }
  cpy(out, b + 8, 272); return 272;      // key(256) | key_id(8) | salt(8)
}
export func cl_key_set(dc, in_off, z, z2) {
  if (dc < 1 || dc > 5) { return TG_ERR_ARG; }
  if (range_ok(in_off, 272) == 0) { return TG_ERR_BOUNDS; }
  let b = KEYS + dc * KSZ;
  cpy(b + 8, in_off, 272); st64le(b, 1);
  return 0;
}
export func cl_key_drop(dc, z, z2, z3) { if (dc < 1 || dc > 5) { return TG_ERR_ARG; } zero(KEYS + dc * KSZ, KSZ); return 0; }
export func cl_dc(z, z1, z2, z3) { return ld64le(CL_DC); }

// Connect to DC `dc` (1..5). host_span != 0 overrides the address (tests / dc_options from help.getConfig).
// Uses the stored auth key when there is one, else runs the key exchange and stores the result.
// test/proxy hook: every cl_connect without an explicit host goes to host:port (host <= 64 bytes; empty clears the override)
export func cl_host_override(host_span, port, z, z1) {
  let n = sp_len(host_span);
  if (n > 64) { return TG_ERR_ARG; }
  if (n == 0) { st64le(CL_HOVR, 0); return 0; }
  cpy(HOVB, sp_off(host_span), n); st64le(CL_HOVR, n); st64le(CL_HPORT, port);
  return 0;
}
export func cl_connect(dc, host_span, port, z) {
  if (dc < 1 || dc > 5) { return TG_ERR_ARG; }
  if (ld64le(CL_FATAL) != 0) { return ERR_FATAL; }
  let hs = host_span;
  if (hs == 0 && ld64le(CL_HOVR) > 0) { hs = sp_mk(HOVB, ld64le(CL_HOVR)); port = ld64le(CL_HPORT); }
  if (hs == 0) {
    cd2mem(HOSTB, DCIPS.off + (dc - 1) * 16, 16);
    let n = 0; while (n < 16 && mem[HOSTB + n] != 32) { n += 1; }
    hs = sp_mk(HOSTB, n); port = 443;
  }
  let b = KEYS + dc * KSZ;
  let r = 0;
  if (ld64le(b) == 1) {
    r = tp_connect(hs, port, 10000, 0); if (r < 0) { return r; }
    r = mt_install(b + 8, b + 8 + 264, 0, 0); if (r < 0) { return r; }
    st64le(CL_DC, dc); st64le(CL_INITED, 0);
  } else {
    r = auth_exchange(hs, port, 0, 0); if (r < 0) { return r; }
    r = auth_out(AKTMP, 0, 0, 0); if (r < 0) { return r; }
    cpy(b + 8, AKTMP, 272); st64le(b, 1);
    f_cleanse(@mem(AKTMP, 288), 288);
    r = mt_adopt(0, 0, 0, 0); if (r < 0) { return r; }
    st64le(CL_DC, dc); st64le(CL_INITED, 0);
    if (ld64le(CL_SAVE) == 1) { r = cl_save(0, 0, 0, 0); if (r < 0) { return r; } }
  }
  return 0;
}
// ---- session file ----
// path_span: session file (one per app + account); key_span: 64 hex chars (env TG_SESSION_KEY) or empty (-> <path>.key). 0 = loaded, 1 = new.
export func cl_session_open(path_span, key_span, z, z2) {
  let r = ss_open(path_span, key_span, ld64le(CL_SSW), 0);
  if (r >= 0) { st64le(CL_SAVE, 1); time_offset_set(ld64le(SSP + 32)); }   // clock offset learned from the server survives restarts (msg_id window check)
  return r;
}
// persist keys + the current server salt of the connected DC (+ whatever the caller wrote into the home/state area)
export func cl_save(z, z1, z2, z3) {
  if (ld64le(CL_SAVE) != 1) { return TG_ERR_STATE; }
  st64le(SSP + 32, time_offset());
  let dc = ld64le(CL_DC);
  if (dc >= 1 && dc <= 5 && ld64le(KEYS + dc * KSZ) == 1) { mt_get_salt(KEYS + dc * KSZ + 8 + 264, 0, 0, 0); }
  return ss_save(0, 0, 0, 0);
}
export func cl_session_close(z, z1, z2, z3) { st64le(CL_SAVE, 0); return ss_close(0, 0, 0, 0); }
export func cl_home(dc, z, z2, z3) { if (dc >= 0) { st64le(SSP + 8, dc); } return ld64le(SSP + 8); }
export func cl_ws_total(z, z1, z2, z3) { return WS_TOTAL; }
export func cl_state(z, z1, z2, z3) { return SSP + 2048; }   // opaque 4096-byte blob persisted with the session (M3: update state)
// Keepalive: ping and wait for the matching pong. 0 = pong, TG_ERR_TIMEOUT / other negative = connection is bad (-> cl_reconnect).
export func cl_ping(timeout_ms, z, z1, z2) {
  if (ld64le(CL_FATAL) != 0) { return ERR_FATAL; }
  let b = ld64le(CL_REQ);
  st32le(b, 0x7abe77ec);
  let r = rand(b + 4, 8, 0, 0); if (r < 0) { return r; }
  let mid = mt_send(b, 12, 1, 0); if (mid < 0) { return mid; }
  let tries = 0;
  while (tries < 24) {
    let k = mt_poll(timeout_ms, 0, 0, 0);
    if (k < 0) { return k; }
    if (k == 0) { return TG_ERR_TIMEOUT; }
    mt_cur(CL_CUR, 0, 0, 0);
    if (k == 3 && ld64le(CL_CUR + 32) == mid) { mt_flush_acks(0, 0, 0, 0); return 0; }
    if (k == 2) { st64le(CL_NUPD, ld64le(CL_NUPD) + 1); st64le(CL_ULAST, ld64le(CL_CUR + 16)); st64le(CL_ULAST_LEN, ld64le(CL_CUR + 24)); if (is_login_upd(ld64le(CL_CUR + 16), ld64le(CL_CUR + 24)) == 1) { st64le(CL_LTPEND, 1); } }
    tries += 1;
  }
  return TG_ERR_TIMEOUT;
}
// Reconnect to the current DC with the stored auth_key (a dropped TCP connection does not invalidate it), exponential backoff
// base_ms, 2*base_ms, ... capped at 30 s with a little jitter. Returns the attempt index that worked (>= 0) or a negative error.
// Never retries a fatal state (AUTH_KEY_DUPLICATED): the worker must stop and the session file is left alone.
export func cl_reconnect(max_tries, base_ms, z, z1) {
  let dc = ld64le(CL_DC);
  if (dc < 1 || dc > 5) { dc = ld64le(SSP + 8); }
  if (dc < 1 || dc > 5) { dc = 2; }
  if (base_ms < 1) { base_ms = 1; }
  let i = 0; let last = TG_ERR_NET;
  while (i < max_tries) {
    if (ld64le(CL_FATAL) != 0) { return ERR_FATAL; }
    if (i > 0) {
      let d = base_ms; let k = 1;
      while (k < i && d < 30000) { d = d * 2; k += 1; }
      if (d > 30000) { d = 30000; }
      d = d + (unix_now() & 7) * d / 32;
      cl_sleep(d, 0, 0, 0);
    }
    net_close();
    let r = cl_connect(dc, 0, 0, 0);
    if (r >= 0) { return i; }
    last = r;
    if (r == TG_ERR_ARG || r == TG_ERR_STATE) { return r; }
    i += 1;
  }
  return last;
}
export func cl_sleep(ms, z, z2, z3) { while (ms > 0) { let c = ms; if (c > 250) { c = 250; } f_usleep(c * 1000); ms -= c; } return 0; }
export func cl_close(z, z1, z2, z3) { net_close(); return 0; }

// ---- request builders: body is written at the request buffer, the length is returned ----
func rq_begin() { return w_at(ld64le(CL_REQ), ld64le(CL_REQCAP)); }
export func rq_getconfig(z, z1, z2, z3) { let b = rq_begin(); w_u32(M_help_getConfig); return w_done(b); }
export func rq_export_login_token(z, z1, z2, z3) {
  let b = rq_begin(); w_u32(M_auth_exportLoginToken); w_u32(ld64le(CL_APIID)); w_cfg(1); w_u32(0x1cb5c415); w_u32(0);
  return w_done(b);
}
export func rq_import_login_token(tok_off, tok_len, z, z2) { let b = rq_begin(); w_u32(M_auth_importLoginToken); w_bytes(tok_off, tok_len); return w_done(b); }
export func rq_send_code(phone_off, phone_len, z, z2) {
  let b = rq_begin(); w_u32(M_auth_sendCode); w_bytes(phone_off, phone_len); w_u32(ld64le(CL_APIID)); w_cfg(1);
  w_u32(C_codeSettings); w_u32(0);
  return w_done(b);
}
export func rq_sign_in(phone_span, hash_span, code_span, z) {
  let b = rq_begin(); w_u32(M_auth_signIn); w_u32(1); w_bytes(sp_off(phone_span), sp_len(phone_span)); w_bytes(sp_off(hash_span), sp_len(hash_span));
  w_bytes(sp_off(code_span), sp_len(code_span));
  return w_done(b);
}
export func rq_get_password(z, z1, z2, z3) { let b = rq_begin(); w_u32(M_account_getPassword); return w_done(b); }
export func rq_check_password(srp_id_off, a_span, m1_span, z) {
  let b = rq_begin(); w_u32(M_auth_checkPassword); w_u32(C_inputCheckPasswordSRP); w_i64(ld64le(srp_id_off));
  w_bytes(sp_off(a_span), sp_len(a_span)); w_bytes(sp_off(m1_span), sp_len(m1_span));
  return w_done(b);
}
export func rq_get_self(z, z1, z2, z3) { let b = rq_begin(); w_u32(M_users_getUsers); w_u32(0x1cb5c415); w_u32(1); w_u32(C_inputUserSelf); return w_done(b); }
export func rq_logout(z, z1, z2, z3) { let b = rq_begin(); w_u32(M_auth_logOut); return w_done(b); }

// ---- gzip_packed: body at off is `gzip_packed#3072cfa1 packed_data:string` (RFC 1952 gzip). Returns the inflated length (result at the GZ area).
// libz `uncompress` wants a zlib wrapper: the two gzip-header bytes before the deflate stream become 78 01 and the first 4 trailer bytes a
// dummy adler32 (the real integrity check is the gzip CRC32 + ISIZE). The rx copy is consumed in place.
func gunzip(off, len) {
  let sp = tl_bytes_span(off + 4, off + len); if (sp < 0) { return TG_ERR_TL; }
  let g = sp_off(sp); let gl = sp_len(sp);
  if (gl < 18 || mem[g] != 31 || mem[g + 1] != 139 || mem[g + 2] != 8) { return TG_ERR_ZLIB; }
  let fl = mem[g + 3];
  let p = g + 10;
  if ((fl & 4) != 0) { p += 2 + (mem[p] | (mem[p + 1] << 8)); }
  if ((fl & 8) != 0) { while (p < g + gl && mem[p] != 0) { p += 1; } p += 1; }
  if ((fl & 16) != 0) { while (p < g + gl && mem[p] != 0) { p += 1; } p += 1; }
  if ((fl & 2) != 0) { p += 2; }
  let end = g + gl - 8;
  if (p + 2 >= end) { return TG_ERR_ZLIB; }
  let crc = ld32le(end); let isz = ld32le(end + 4);
  let gz = ld64le(CL_GZ); let cap = ld64le(CL_GZCAP);
  if (isz > cap - 16 || isz > 33554000) { return TG_ERR_TOO_BIG; }
  mem[p - 2] = 0x78; mem[p - 1] = 0x01;
  mem[end] = 0; mem[end + 1] = 0; mem[end + 2] = 0; mem[end + 3] = 0;
  let inl = end + 4 - (p - 2);
  if (ensure_io(isz + 64) < 0) { return TG_ERR_NOMEM; }
  st64le_aux(0, isz + 1);
  let rc = f_uncompress(@io(0, isz + 1), @aux(0, 8), @mem(p - 2, inl), inl);
  let n = ld64le_aux(0);
  zaux(0, 16);
  // Z_DATA_ERROR (-3) is expected: the placeholder adler32 never matches; any other failure, or a size/CRC mismatch, is corruption
  if ((rc != 0 && rc != -3) || n != isz) { f_cleanse(@io(0, isz + 1), isz + 1); return TG_ERR_ZLIB; }
  io2mem(gz, 0, n);
  f_cleanse(@io(0, isz + 1), isz + 1);
  let c = f_crc32(0, @mem(gz, n), n) & 0xFFFFFFFF;
  if (c != crc) { return TG_ERR_ZLIB; }
  return n;
}

// ---- RPC ----
func parse_rpc_error(off, len) {
  // rpc_error#2144ca19 error_code:int error_message:string
  let code = ld32le(off + 4);
  st64le(CL_RPCCODE, code);
  let sp = tl_bytes_span(off + 8, off + len);
  let n = 0;
  if (sp >= 0) { n = sp_len(sp); if (n > 120) { n = 120; } cpy(RPCMSG, sp_off(sp), n); }
  st64le(CL_RPCLEN, n);
  // trailing decimal number, e.g. FLOOD_WAIT_5 / PHONE_MIGRATE_4
  let v = 0; let mul = 1; let i = n - 1; let seen = 0;
  while (i >= 0 && mem[RPCMSG + i] >= 48 && mem[RPCMSG + i] <= 57) { v += (mem[RPCMSG + i] - 48) * mul; mul *= 10; i -= 1; seen = 1; if (mul > 1000000000) { break; } }
  st64le(CL_RPCARG, seen ? v : 0);
  return 0;
}
func has_dup() {
  if (ld64le(CL_RPCLEN) < 19) { return 0; }
  let i = 0;
  while (i < 19) { if (mem[RPCMSG + i] != cd[S_DUP.off + i]) { return 0; } i += 1; }
  return 1;
}
func has_flood() {
  if (ld64le(CL_RPCLEN) < 11) { return 0; }
  let i = 0;
  while (i < 11) { if (mem[RPCMSG + i] != cd[S_FLOOD.off + i]) { return 0; } i += 1; }
  return 1;
}
func sleep_s(secs) {
  let ms = secs * 1000;
  while (ms > 0) { let c = ms; if (c > 250) { c = 250; } f_usleep(c * 1000); ms -= c; }
  return 0;
}

// invokeWithLayer(layer, initConnection(flags=0, api_id, device_model, system_version, app_version, system_lang_code, lang_pack, lang_code, query))
func build_wrap(body_off, body_len) {
  let wb = w_at(ld64le(CL_WRAP), ld64le(CL_WRAPCAP));
  w_u32(M_invokeWithLayer); w_u32(TL_LAYER);
  w_u32(M_initConnection); w_u32(0); w_u32(ld64le(CL_APIID)); w_cfg(2); w_cfg(3); w_cfg(4); w_cfg(5); w_cfg(6); w_cfg(7);
  w_raw(body_off, body_len);
  return w_done(wb);
}
export func cl_wrap(body_off, body_len, z, z2) { return build_wrap(body_off, body_len); }
export func cl_wrap_off(z, z1, z2, z3) { return ld64le(CL_WRAP); }
export func cl_gunzip(off, len, z, z2) { let n = gunzip(off, len); return n; }
export func cl_gz_off(z, z1, z2, z3) { return ld64le(CL_GZ); }

// ---- update queue: raw server updates are copied out of the rx buffer (valid only until the next poll) into a linear queue.
// Entry: u32 len | payload, 8-byte aligned. A full queue sets the LOST flag (the update layer then recovers with getDifference).
func uq_push(off, len) {
  let cap = UQ_SZ;
  if (len <= 0 || len > cap / 2) { st64le(CL_UQLOST, 1); return 0; }
  let need = (len + 4 + 7) & ~7;
  let h = ld64le(CL_UQH); let t = ld64le(CL_UQT); let b = ld64le(CL_UQ);
  if (t + need > cap) {
    if (h > 0) { let i = 0; let n = t - h; while (i < n) { mem[b + i] = mem[b + h + i]; i += 1; } t -= h; h = 0; st64le(CL_UQH, 0); }
    if (t + need > cap) { st64le(CL_UQLOST, 1); st64le(CL_UQT, t); return 0; }
  }
  st32le(b + t, len); cpy(b + t + 4, off, len);
  st64le(CL_UQT, t + need);
  return 1;
}
// Next queued update as a span (off<<32|len) valid until the next queue push, or 0 when empty.
export func cl_uq_pop(z, z1, z2, z3) {
  let h = ld64le(CL_UQH); let t = ld64le(CL_UQT); let b = ld64le(CL_UQ);
  if (h >= t) { st64le(CL_UQH, 0); st64le(CL_UQT, 0); return 0; }
  let len = ld32le(b + h);
  st64le(CL_UQH, h + ((len + 4 + 7) & ~7));
  return sp_mk(b + h + 4, len);
}
export func cl_uq_count(z, z1, z2, z3) { return ld64le(CL_UQT) - ld64le(CL_UQH); }
// 1 when updates were dropped (queue full / oversize) since the last call; the flag is cleared.
export func cl_uq_lost(z, z1, z2, z3) { let v = ld64le(CL_UQLOST); st64le(CL_UQLOST, 0); return v; }

// Send body mem[body_off, +len) as one RPC and wait for its result. Returns the result length (>= 0; offset via cl_res_off) or a negative
// error. TG_ERR_RPC (-20): see cl_rpc_info (code/arg/message). ERR_DUP: AUTH_KEY_DUPLICATED (the caller must stop; nothing is deleted).
export func cl_call(body_off, body_len, timeout_ms, z) {
  if (ld64le(CL_FATAL) != 0) { return ERR_FATAL; }
  if (range_ok(body_off, body_len) == 0 || body_len <= 0) { return TG_ERR_BOUNDS; }
  let send_off = body_off; let send_len = body_len;
  if (ld64le(CL_INITED) == 0) {
    let wl = build_wrap(body_off, body_len); if (wl < 0) { return wl; }
    send_off = ld64le(CL_WRAP); send_len = wl;
  }
  let mid = mt_send(send_off, send_len, 1, 0); if (mid < 0) { return mid; }
  let eff_tmo = timeout_ms > 0 ? timeout_ms : 15000;
  let deadline = now_ms() + eff_tmo;
  let tries = 0;
  let ev_guard = 0;
  while (tries < 24 && ev_guard < 512) {
    let rem = deadline - now_ms();
    if (rem <= 0) { return TG_ERR_TIMEOUT; }
    let k = mt_poll(rem, 0, 0, 0);
    if (k < 0) { return k; }
    if (k == 0) { return TG_ERR_TIMEOUT; }
    ev_guard += 1;
    if (mt_nack(0, 0, 0, 0) >= 16) { mt_flush_acks(0, 0, 0, 0); }
    mt_cur(CL_CUR, 0, 0, 0);
    let roff = ld64le(CL_CUR + 16); let rlen = ld64le(CL_CUR + 24);
    if (k == 1 || k == 6) {
      if (ld64le(CL_CUR + 32) != mid) { continue; }      // a late result of an older request
      if (k == 6) {
        parse_rpc_error(roff, rlen);
        let code = ld64le(CL_RPCCODE);
        if (code == 406 && has_dup()) { st64le(CL_FATAL, ERR_DUP); return ERR_DUP; }
        if (code == 420 && has_flood()) {
          let secs = ld64le(CL_RPCARG);
          if (secs <= ld64le(CL_FLOODMAX)) { sleep_s(secs + 1); st64le(CL_NRESEND, ld64le(CL_NRESEND) + 1); mid = mt_send(send_off, send_len, 1, 0); if (mid < 0) { return mid; } deadline = now_ms() + eff_tmo; tries += 1; continue; }
        }
        return TG_ERR_RPC;
      }
      st64le(CL_INITED, 1);
      if (rlen >= 4 && ld32le(roff) == GZIP_ID) {
        let n = gunzip(roff, rlen); if (n < 0) { return n; }
        st64le(CL_RESOFF, ld64le(CL_GZ)); st64le(CL_RESLEN, n);
        return n;
      }
      st64le(CL_RESOFF, roff); st64le(CL_RESLEN, rlen);
      return rlen;
    }
    if (k == 4) { st64le(CL_NSALT, ld64le(CL_NSALT) + 1); st64le(CL_NRESEND, ld64le(CL_NRESEND) + 1); mid = mt_send(send_off, send_len, 1, 0); if (mid < 0) { return mid; } deadline = now_ms() + eff_tmo; tries += 1; continue; }
    if (k == 5) {
      let code = ld64le(CL_CUR + 48);
      st64le(CL_BADCODE, code);
      if (ld64le(CL_CUR + 40) != mid) { continue; }
      if (code == 16 || code == 17 || code == 48) { st64le(CL_NRESEND, ld64le(CL_NRESEND) + 1); mid = mt_send(send_off, send_len, 1, 0); if (mid < 0) { return mid; } deadline = now_ms() + eff_tmo; tries += 1; continue; }
      if (code == 32 || code == 33 || code == 34 || code == 35) { mt_new_session(); st64le(CL_NRESEND, ld64le(CL_NRESEND) + 1); mid = mt_send(send_off, send_len, 1, 0); if (mid < 0) { return mid; } deadline = now_ms() + eff_tmo; tries += 1; continue; }
      return TG_ERR_PROTO;
    }
    if (k == 2) { st64le(CL_NUPD, ld64le(CL_NUPD) + 1); st64le(CL_ULAST, roff); st64le(CL_ULAST_LEN, rlen); if (is_login_upd(roff, rlen) == 1) { st64le(CL_LTPEND, 1); } else { uq_push(roff, rlen); } continue; }
    if (k == 7) { st64le(CL_NSESSION, ld64le(CL_NSESSION) + 1); continue; }
    tries += 1;
  }
  return TG_ERR_TIMEOUT;
}
// Scratch area for the login flows (tg_login): LG_SZ bytes.
export func cl_scratch(z, z1, z2, z3) { return ld64le(CL_LGW); }
// Wait up to timeout_ms for server-initiated traffic on the connected DC (no request in flight). Returns 0 = nothing, 1 = updateLoginToken
// (updateShort or bare), 2 = another update, 3 = session/salt notice handled, or a negative error. Updates are counted; CL_ULAST holds the last one.
func is_login_upd(roff, rlen) {
  if (rlen >= 4 && ld32le(roff) == 0x564fe691) { return 1; }
  if (rlen >= 8 && ld32le(roff) == 0x78d4dec1 && ld32le(roff + 4) == 0x564fe691) { return 1; }
  return 0;
}
export func cl_pump(timeout_ms, z, z1, z2) {
  if (ld64le(CL_FATAL) != 0) { return ERR_FATAL; }
  if (ld64le(CL_LTPEND) == 1) { st64le(CL_LTPEND, 0); return 1; }   // updateLoginToken seen while a call was in flight
  let tries = 0;
  while (tries < 8) {
    let k = mt_poll(timeout_ms, 0, 0, 0);
    if (k < 0) { return k; }
    if (k == 0) { return 0; }
    mt_cur(CL_CUR, 0, 0, 0);
    let roff = ld64le(CL_CUR + 16); let rlen = ld64le(CL_CUR + 24);
    if (k == 2) {
      st64le(CL_NUPD, ld64le(CL_NUPD) + 1); st64le(CL_ULAST, roff); st64le(CL_ULAST_LEN, rlen);
      if (is_login_upd(roff, rlen) == 1) { return 1; }
      uq_push(roff, rlen);
      return 2;
    }
    if (k == 7) { st64le(CL_NSESSION, ld64le(CL_NSESSION) + 1); return 3; }
    tries += 1;      // stale results / pongs / salt notices of finished calls are skipped
  }
  return 0;
}
// Decode the last result into the tape (hint as tl_decode). Returns bytes consumed.
export func cl_decode(hint, z, z2, z3) { return tl_decode(ld64le(CL_RESOFF), ld64le(CL_RESLEN), hint, 0); }
