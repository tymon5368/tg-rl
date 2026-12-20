module tg_login;
cap NET|CLOCK|FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_crypto::sha256(4);
import tg_crypto::rand(4);
import tg_crypto::pbkdf2_sha512(4);
import tg_crypto::modexp(4);
import tg_crypto::modmul(4);
import tg_crypto::modsub(4);
import tg_crypto::bn_mul(4);
import tg_crypto::be_cmp(4);
import tg_net::unix_now(0);
import tg_tl::tp_id(4);
import tg_tl::tp_find(4);
import tg_tl::tp_i32(4);
import tg_tl::tp_i64(4);
import tg_tl::tp_span(4);
import tg_client::cl_call(4);
import tg_client::cl_decode(4);
import tg_client::cl_connect(4);
import tg_client::cl_rpc_info(4);
import tg_client::cl_scratch(4);
import tg_client::cl_pump(4);
import tg_client::cl_dc(4);
import tg_client::cl_home(4);
import tg_client::cl_save(4);
import tg_client::cl_req(4);
import tg_client::rq_export_login_token(4);
import tg_client::rq_import_login_token(4);
import tg_client::rq_send_code(4);
import tg_client::rq_sign_in(4);
import tg_client::rq_get_password(4);
import tg_client::rq_check_password(4);
import tg_qr::qr_encode(4);
import tg_qr::qr_term(4);
import tg_qr::qr_png(4);
ffi c_open "libc.so.6" "open" (ro, i, i) -> i32;
ffi c_close "libc.so.6" "close" (i) -> i32;
ffi c_write "libc.so.6" "write" (i, ro, i) -> i64;
ffi c_fchmod "libc.so.6" "fchmod" (i, i) -> i32;
ffi c_rename "libc.so.6" "rename" (ro, ro) -> i32;
include "prelude.wl";
include "tl_ids.wl";

// Login flows on top of tg_client: QR (auth.exportLoginToken, DC migration + importLoginToken, updateLoginToken wake-up, QR rendered to the
// terminal and/or a 0600 PNG file), phone -> code -> signIn, and 2FA (SRP, Telegram's password KDF). Results: 1 = QR token ready, 3 = authorized,
// 4 = a cloud password is needed (call lg_password), 0 = code sent; negative = TG_ERR_*. On success the home DC and user id are stored in the
// session header and the session file is saved (when one is open).

const SSP = 0xE000;
const LG_EXP = 0xDC40; const LG_TOKLEN = 0xDC48; const LG_UID = 0xDC58; const LG_HLEN = 0xDC60; const LG_PLEN = 0xDC68; const LG_SEED = 0xDC70;
const LG_SHOWN = 0xDC78;     // 1 when the current token was already rendered
const LG_TOK = 0xDC80;       // 256 bytes: current QR login token
const LG_HASH = 0xDD80;      // 128 bytes: phone_code_hash
const LG_PHONE = 0xDE00;     // 64 bytes: phone number
const LG_LAST = 0xDE40;      // 256 bytes: previously rendered token (to skip identical re-renders) -> 0xDF40 would hit KEYS; keep 192
const LG_LAST_MAX = 192;
data GOODP hex "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b";
data S_PWD str "SESSION_PASSWORD_NEEDED";
data S_B64 str "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
data S_URL str "tg://login?token=";

// scratch layout (cl_scratch + off)
const O_P = 0x000; const O_G = 0x100; const O_B = 0x200; const O_S1 = 0x300; const O_S2 = 0x380; const O_T = 0x400;
const O_H1 = 0x800; const O_H2 = 0x820; const O_H3 = 0x840; const O_X = 0x880; const O_GX = 0x900; const O_K = 0xA00; const O_KGX = 0xB00;
const O_A = 0xC00; const O_AS = 0xD00; const O_U = 0xE00; const O_GB = 0xF00; const O_UX = 0x1000; const O_EXP = 0x1040; const O_SS = 0x1200;
const O_KK = 0x1300; const O_M1 = 0x1320; const O_PH = 0x1340; const O_GH = 0x1360; const O_S1H = 0x1380; const O_S2H = 0x13A0; const O_CAT = 0x1400;
const O_SRPID = 0x1800; const O_SEEDB = 0x1900; const O_TMP = 0x1A00; const O_RPC = 0x1C00;
const O_PATH = 0x7000; const O_URL = 0x6000; const O_QRWS = 0x8000; const O_MAT = 0xC000; const O_TERM = 0x10000; const O_PNG = 0x20000;

func sc() { return cl_scratch(0, 0, 0, 0); }
func cd2mem(dst, o, n) { let i = 0; while (i < n) { mem[dst + i] = cd[o + i]; i += 1; } return 0; }

// ---- helpers ----
// RPC error classification after cl_call returned TG_ERR_RPC: 4 = SESSION_PASSWORD_NEEDED, else TG_ERR_RPC
func rpc_class() {
  let b = sc() + O_RPC;
  cl_rpc_info(b, 0, 0, 0);
  let n = ld64le(b + 16);
  if (n >= 23) {
    let i = 0; let ok = 1;
    while (i < 23) { if (mem[b + 24 + i] != cd[S_PWD.off + i]) { ok = 0; } i += 1; }
    if (ok == 1) { return 4; }
  }
  return TG_ERR_RPC;
}
func rpc_code() { let b = sc() + O_RPC; cl_rpc_info(b, 0, 0, 0); return ld64le(b); }
func rpc_arg() { let b = sc() + O_RPC; cl_rpc_info(b, 0, 0, 0); return ld64le(b + 8); }

// call the request at CL_REQ (n bytes) and decode the result into the tape; returns >= 0 or an error (rpc errors: 4 / TG_ERR_RPC)
func call_decode(n, timeout_ms) {
  if (n < 0) { return n; }
  let r = cl_call(cl_req(0, 0, 0, 0), n, timeout_ms, 0);
  if (r == TG_ERR_RPC) { return rpc_class(); }
  if (r < 0) { return r; }
  let d = cl_decode(0, 0, 0, 0);
  if (d < 0) { return d; }
  return 0;
}

// auth.authorization (record a): store user id + home DC, save the session. Returns 3.
func take_authz(a) {
  let id = tp_id(a, 0, 0, 0);
  if (id == C_auth_authorizationSignUpRequired) { return TG_ERR_UNSUPPORTED; }
  if (id != C_auth_authorization) { return TG_ERR_PROTO; }
  let u = tp_find(a, F_auth_authorization_user, 0, 0); if (u < 0) { return TG_ERR_TL; }
  let ir = tp_find(u, F_user_id, 0, 0);
  if (tp_id(u, 0, 0, 0) == C_userEmpty) { return TG_ERR_PROTO; }
  if (ir < 0) { return TG_ERR_TL; }
  let uid = tp_i64(ir, 0, 0, 0);
  st64le(LG_UID, uid); st64le(SSP + 16, uid);
  let dc = cl_dc(0, 0, 0, 0);
  if (dc >= 1 && dc <= 5) { cl_home(dc, 0, 0, 0); }
  cl_save(0, 0, 0, 0);       // TG_ERR_STATE when no session file is open: fine
  return 3;
}
func take_auth() {
  let id = tp_id(0, 0, 0, 0);
  if (id == C_auth_loginTokenSuccess) {
    let a = tp_find(0, F_auth_loginTokenSuccess_authorization, 0, 0); if (a < 0) { return TG_ERR_TL; }
    return take_authz(a);
  }
  return take_authz(0);
}
func copy_token(rec) {
  let t = tp_find(0, rec, 0, 0); if (t < 0) { return TG_ERR_TL; }
  let sp = tp_span(t, 0, 0, 0);
  if (sp_len(sp) > 250) { return TG_ERR_TOO_BIG; }
  cpy(LG_TOK, sp_off(sp), sp_len(sp)); st64le(LG_TOKLEN, sp_len(sp));
  return 0;
}

// ---- QR login ----
// One exportLoginToken round (+ DC migration). 1 = token ready (lg_qr_url), 3 = authorized, 4 = password needed, < 0 error.
export func lg_qr_step(timeout_ms, z, z1, z2) {
  let hops = 0;
  let r = call_decode(rq_export_login_token(0, 0, 0, 0), timeout_ms);
  while (hops < 4) {
    if (r < 0) { return r; }
    if (r == 4) { return 4; }
    let id = tp_id(0, 0, 0, 0);
    if (id == C_auth_loginToken) {
      let c = copy_token(F_auth_loginToken_token); if (c < 0) { return c; }
      let e = tp_find(0, F_auth_loginToken_expires, 0, 0); if (e < 0) { return TG_ERR_TL; }
      st64le(LG_EXP, tp_i32(e, 0, 0, 0));
      return 1;
    }
    if (id == C_auth_loginTokenSuccess) { return take_auth(); }
    if (id == C_auth_loginTokenMigrateTo) {
      let d = tp_find(0, F_auth_loginTokenMigrateTo_dc_id, 0, 0); if (d < 0) { return TG_ERR_TL; }
      let dc = tp_i32(d, 0, 0, 0);
      let c = copy_token(F_auth_loginTokenMigrateTo_token); if (c < 0) { return c; }
      let k = cl_connect(dc, 0, 0, 0); if (k < 0) { return k; }
      cl_home(dc, 0, 0, 0);               // the account lives on this DC: a later 2FA step / reopen must use its key, not the first DC's
      r = call_decode(rq_import_login_token(LG_TOK, ld64le(LG_TOKLEN), 0, 0), 30000);
      hops += 1;
      continue;
    }
    return TG_ERR_PROTO;
  }
  return TG_ERR_PROTO;
}
// "tg://login?token=<base64url token>" at out_off; returns its length.
export func lg_qr_url(out_off, z, z1, z2) {
  let n = ld64le(LG_TOKLEN);
  if (n <= 0 || range_ok(out_off, 17 + n * 2) == 0) { return TG_ERR_STATE; }
  cd2mem(out_off, S_URL.off, 17);
  let w = out_off + 17; let i = 0;
  while (i + 2 < n) {
    let v = (mem[LG_TOK + i] << 16) | (mem[LG_TOK + i + 1] << 8) | mem[LG_TOK + i + 2];
    mem[w] = cd[S_B64.off + ((v >> 18) & 63)]; mem[w + 1] = cd[S_B64.off + ((v >> 12) & 63)]; mem[w + 2] = cd[S_B64.off + ((v >> 6) & 63)]; mem[w + 3] = cd[S_B64.off + (v & 63)];
    w += 4; i += 3;
  }
  if (n - i == 1) {
    let v = mem[LG_TOK + i] << 16;
    mem[w] = cd[S_B64.off + ((v >> 18) & 63)]; mem[w + 1] = cd[S_B64.off + ((v >> 12) & 63)]; w += 2;
  } else if (n - i == 2) {
    let v = (mem[LG_TOK + i] << 16) | (mem[LG_TOK + i + 1] << 8);
    mem[w] = cd[S_B64.off + ((v >> 18) & 63)]; mem[w + 1] = cd[S_B64.off + ((v >> 12) & 63)]; mem[w + 2] = cd[S_B64.off + ((v >> 6) & 63)]; w += 3;
  }
  return w - out_off;
}
export func lg_token(out_off, z, z1, z2) { let n = ld64le(LG_TOKLEN); if (range_ok(out_off, n) == 0) { return TG_ERR_BOUNDS; } cpy(out_off, LG_TOK, n); return n; }
export func lg_expires(z, z1, z2, z3) { return ld64le(LG_EXP); }
export func lg_uid(z, z1, z2, z3) { return ld64le(LG_UID); }

// write mem[src, +n) to path (0600, atomic tmp + rename). path is NUL-terminated at pathz (n bytes incl. NUL).
func write_file(pathz, plen, src, n) {
  let tmp = sc() + O_PATH + 0x100;
  cpy(tmp, pathz, plen); mem[tmp + plen] = 46; mem[tmp + plen + 1] = 116; mem[tmp + plen + 2] = 109; mem[tmp + plen + 3] = 112; mem[tmp + plen + 4] = 0;
  let fd = c_open(@mem(tmp, plen + 5), 577 | 0x80000 | 0x20000, 384);     // O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW
  if (fd < 0) { return TG_ERR_NET; }
  c_fchmod(fd, 384);
  let put = 0;
  while (put < n) { let w = c_write(fd, @mem(src + put, n - put), n - put); if (w <= 0) { c_close(fd); return TG_ERR_NET; } put += w; }
  c_close(fd);
  if (c_rename(@mem(tmp, plen + 5), @mem(pathz, plen + 1)) != 0) { return TG_ERR_NET; }
  return 0;
}
// Render the current token as a QR: flags bit0 = terminal (stderr), bit1 = PNG file at path_span. Returns the QR side length.
export func lg_qr_render(path_span, flags, z, z1) {
  let s = sc();
  let ul = lg_qr_url(s + O_URL, 0, 0, 0); if (ul < 0) { return ul; }
  let n = qr_encode(s + O_URL, ul, s + O_QRWS, s + O_MAT); if (n < 0) { return n; }
  if ((flags & 1) != 0) {
    let w = qr_term(s + O_MAT, n, 2, s + O_TERM); if (w < 0) { return w; }
    c_write(2, @mem(s + O_TERM, w), w);
  }
  if ((flags & 2) != 0) {
    let pl = sp_len(path_span);
    if (pl <= 0 || pl > 200) { return TG_ERR_ARG; }
    cpy(s + O_PATH, sp_off(path_span), pl); mem[s + O_PATH + pl] = 0;
    let pn = qr_png(s + O_MAT, n, 6 | (4 << 8), s + O_PNG); if (pn < 0) { return pn; }
    let wr = write_file(s + O_PATH, pl, s + O_PNG, pn); if (wr < 0) { return wr; }
  }
  return n;
}
// Full QR login: export, render each new token, wait for updateLoginToken / expiry, repeat until authorized (3), password needed (4),
// error (<0) or total_ms (TG_ERR_TIMEOUT). The caller can read the PNG at path_span while this runs.
export func lg_qr_login(path_span, total_ms, flags, z) {
  let start = unix_now();
  st64le(LG_SHOWN, 0);
  while (1) {
    let r = lg_qr_step(15000, 0, 0, 0);
    if (r != 1) { return r; }
    let tl = ld64le(LG_TOKLEN);
    let same = tl <= LG_LAST_MAX ? 1 : 0;
    if (same == 1 && ld64le(LG_SHOWN) == 1) { let i = 0; while (i < tl) { if (mem[LG_LAST + i] != mem[LG_TOK + i]) { same = 0; } i += 1; } }
    if (same == 0 || ld64le(LG_SHOWN) == 0) {
      let m = lg_qr_render(path_span, flags, 0, 0); if (m < 0) { return m; }
      if (tl <= LG_LAST_MAX) { cpy(LG_LAST, LG_TOK, tl); st64le(LG_SHOWN, 1); }
    }
    let now = unix_now();
    if ((now - start) * 1000 >= total_ms) { return TG_ERR_TIMEOUT; }
    let wait_s = ld64le(LG_EXP) - now - 1;
    if (wait_s < 1) { wait_s = 1; }
    if (wait_s > 25) { wait_s = 25; }
    let left = total_ms - (now - start) * 1000;
    let wms = wait_s * 1000; if (wms > left) { wms = left; }
    let p = cl_pump(wms, 0, 0, 0); if (p < 0) { return p; }
  }
  return TG_ERR_STATE;
}

// ---- phone login ----
// auth.sendCode; follows PHONE_MIGRATE_n. 0 = code sent (hash stored), 3 = authorized already, < 0 error.
export func lg_send_code(phone_span, z, z1, z2) {
  let pl = sp_len(phone_span);
  if (pl < 5 || pl > 24) { return TG_ERR_ARG; }
  cpy(LG_PHONE, sp_off(phone_span), pl); st64le(LG_PLEN, pl);
  let tries = 0;
  while (tries < 3) {
    let n = rq_send_code(LG_PHONE, pl, 0, 0);
    let r = call_decode(n, 30000);
    if (r == TG_ERR_RPC) {
      let code = rpc_code();
      if (code == 303) { let dc = rpc_arg(); if (dc >= 1 && dc <= 5) { let k = cl_connect(dc, 0, 0, 0); if (k < 0) { return k; } tries += 1; continue; } }
      return TG_ERR_RPC;
    }
    if (r < 0) { return r; }
    let id = tp_id(0, 0, 0, 0);
    if (id == C_auth_sentCodeSuccess) {
      let a = tp_find(0, F_auth_sentCodeSuccess_authorization, 0, 0); if (a < 0) { return TG_ERR_TL; }
      return take_authz(a);
    }
    if (id != C_auth_sentCode) { return TG_ERR_PROTO; }
    let h = tp_find(0, F_auth_sentCode_phone_code_hash, 0, 0); if (h < 0) { return TG_ERR_TL; }
    let sp = tp_span(h, 0, 0, 0);
    if (sp_len(sp) > 120) { return TG_ERR_TOO_BIG; }
    cpy(LG_HASH, sp_off(sp), sp_len(sp)); st64le(LG_HLEN, sp_len(sp));
    return 0;
  }
  return TG_ERR_PROTO;
}
// auth.signIn with the code. 3 = authorized, 4 = password needed, TG_ERR_RPC (see cl_rpc_info: PHONE_CODE_INVALID ...) otherwise.
export func lg_sign_in(code_span, z, z1, z2) {
  if (ld64le(LG_HLEN) <= 0) { return TG_ERR_STATE; }
  let n = rq_sign_in(sp_mk(LG_PHONE, ld64le(LG_PLEN)), sp_mk(LG_HASH, ld64le(LG_HLEN)), code_span, 0);
  let r = call_decode(n, 30000);
  if (r < 0) { return r; }
  if (r == 4) { return 4; }
  return take_auth();
}

// ---- 2FA (SRP) ----
// test hook: use the 256 bytes at seed_off as the SRP secret a (deterministic cross-checks); 0 = random
export func lg_srp_seed(seed_off, z, z1, z2) {
  if (seed_off == 0) { st64le(LG_SEED, 0); return 0; }
  if (range_ok(seed_off, 256) == 0) { return TG_ERR_BOUNDS; }
  cpy(sc() + O_SEEDB, seed_off, 256); st64le(LG_SEED, 1); return 0;
}
func pad_left(dst, width, src, len) {
  while (len > 0 && mem[src] == 0 && len > width) { src += 1; len -= 1; }
  if (len > width) { return TG_ERR_TOO_BIG; }
  zero(dst, width); cpy(dst + width - len, src, len); return 0;
}
func top_nonzero(o) { let i = 0; while (i < 8) { if (mem[o + i] != 0) { return 1; } i += 1; } return 0; }
func sha(src, len, dst) { return sha256(src, len, dst, 0); }
// salted hash: sha256(salt | data | salt) over the scratch
func salted(salt_o, data_o, data_len, dst) {
  let t = sc() + O_T; let sl = ld64le(salt_o);
  cpy(t, salt_o + 8, sl); cpy(t + sl, data_o, data_len); cpy(t + sl + data_len, salt_o + 8, sl);
  return sha(t, sl + data_len + sl, dst);
}
// Telegram SRP check: pw -> (A, M1) -> auth.checkPassword. getPassword's result must be in the tape. Returns 3 or an error.
func srp_check(pw_off, pw_len) {
  let s = sc();
  if (pw_len < 0 || pw_len > 256) { return TG_ERR_ARG; }
  let hp = tp_find(0, F_account_password_has_password, 0, 0); if (hp < 0) { return TG_ERR_STATE; }
  let ar = tp_find(0, F_account_password_current_algo, 0, 0); if (ar < 0) { return TG_ERR_STATE; }
  if (tp_id(ar, 0, 0, 0) != C_passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow) { return TG_ERR_UNSUPPORTED; }
  let f1 = tp_find(ar, F_passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow_salt1, 0, 0);
  let f2 = tp_find(ar, F_passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow_salt2, 0, 0);
  let fg = tp_find(ar, F_passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow_g, 0, 0);
  let fp = tp_find(ar, F_passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow_p, 0, 0);
  let fb = tp_find(0, F_account_password_srp_B, 0, 0); let fi = tp_find(0, F_account_password_srp_id, 0, 0);
  if (f1 < 0 || f2 < 0 || fg < 0 || fp < 0 || fb < 0 || fi < 0) { return TG_ERR_TL; }
  let s1 = tp_span(f1, 0, 0, 0); let s2 = tp_span(f2, 0, 0, 0); let ps = tp_span(fp, 0, 0, 0); let bs = tp_span(fb, 0, 0, 0);
  let g = tp_i32(fg, 0, 0, 0);
  if (sp_len(s1) > 120 || sp_len(s2) > 120 || sp_len(ps) != 256 || sp_len(bs) > 256 || sp_len(bs) < 1) { return TG_ERR_PROTO; }
  if (g != 3 && g != 4 && g != 5 && g != 7) { return TG_ERR_PROTO; }
  // p must be the well-known safe prime (a server-chosen p would allow a downgrade attack)
  let i = 0; while (i < 256) { if (mem[sp_off(ps) + i] != cd[GOODP.off + i]) { return TG_ERR_PROTO; } i += 1; }
  st64le(s + O_S1, sp_len(s1)); cpy(s + O_S1 + 8, sp_off(s1), sp_len(s1));
  st64le(s + O_S2, sp_len(s2)); cpy(s + O_S2 + 8, sp_off(s2), sp_len(s2));
  cpy(s + O_P, sp_off(ps), 256);
  zero(s + O_G, 256); st32be(s + O_G + 252, g);
  let pr = pad_left(s + O_B, 256, sp_off(bs), sp_len(bs)); if (pr < 0) { return pr; }
  st64le(s + O_SRPID, tp_i64(fi, 0, 0, 0));
  // 0 < B < p
  if (be_cmp(sp_mk(s + O_B, 256), sp_mk(s + O_P, 256), 0, 0) >= 0) { return TG_ERR_PROTO; }
  let nz = 0; let j = 0; while (j < 256) { if (mem[s + O_B + j] != 0) { nz = 1; } j += 1; }
  if (nz == 0) { return TG_ERR_PROTO; }
  // x = H(salt2 | PBKDF2(H(salt2 | H(salt1 | pw | salt1) | salt2), salt1, 100000) | salt2)
  cpy(s + O_TMP + 0x40, pw_off, pw_len);
  salted(s + O_S1, s + O_TMP + 0x40, pw_len, s + O_H1);
  salted(s + O_S2, s + O_H1, 32, s + O_H2);
  let kd = pbkdf2_sha512(sp_mk(s + O_H2, 32), sp_mk(s + O_S1 + 8, ld64le(s + O_S1)), 100000, s + O_H3); if (kd < 0) { return kd; }
  salted(s + O_S2, s + O_H3, 64, s + O_X);
  // v-side: gx = g^x, k = H(p | g), kgx = k*gx mod p
  let r = modexp(sp_mk(s + O_G, 256), sp_mk(s + O_X, 32), sp_mk(s + O_P, 256), s + O_GX); if (r < 0) { return r; }
  cpy(s + O_CAT, s + O_P, 256); cpy(s + O_CAT + 256, s + O_G, 256); sha(s + O_CAT, 512, s + O_K);
  r = modmul(sp_mk(s + O_K, 32), sp_mk(s + O_GX, 256), sp_mk(s + O_P, 256), s + O_KGX); if (r < 0) { return r; }
  // a, A = g^a (A must be large)
  let tries = 0;
  while (1) {
    if (ld64le(LG_SEED) == 1) { cpy(s + O_AS, s + O_SEEDB, 256); } else { let q = rand(s + O_AS, 256, 0, 0); if (q < 0) { return q; } }
    r = modexp(sp_mk(s + O_G, 256), sp_mk(s + O_AS, 256), sp_mk(s + O_P, 256), s + O_A); if (r < 0) { return r; }
    if (top_nonzero(s + O_A) == 1) { break; }
    tries += 1; if (tries > 8 || ld64le(LG_SEED) == 1) { return TG_ERR_CRYPTO; }
  }
  cpy(s + O_CAT, s + O_A, 256); cpy(s + O_CAT + 256, s + O_B, 256); sha(s + O_CAT, 512, s + O_U);
  // gB = (B - k*gx) mod p, must be large and far from p
  r = modsub(sp_mk(s + O_B, 256), sp_mk(s + O_KGX, 256), sp_mk(s + O_P, 256), s + O_GB); if (r < 0) { return r; }
  if (top_nonzero(s + O_GB) == 0) { return TG_ERR_PROTO; }
  r = modsub(sp_mk(s + O_P, 256), sp_mk(s + O_GB, 256), sp_mk(s + O_P, 256), s + O_TMP); if (r < 0) { return r; }
  if (top_nonzero(s + O_TMP) == 0) { return TG_ERR_PROTO; }
  // S = gB^(a + u*x) mod p
  r = bn_mul(sp_mk(s + O_U, 32), sp_mk(s + O_X, 32), s + O_UX, 64); if (r < 0) { return r; }
  let carry = 0; i = 0;
  while (i < 256) {
    let v = mem[s + O_AS + 255 - i] + carry + (i < 64 ? mem[s + O_UX + 63 - i] : 0);
    mem[s + O_EXP + 256 - i] = v & 255; carry = v >> 8; i += 1;
  }
  mem[s + O_EXP] = carry;
  r = modexp(sp_mk(s + O_GB, 256), sp_mk(s + O_EXP, 257), sp_mk(s + O_P, 256), s + O_SS); if (r < 0) { return r; }
  sha(s + O_SS, 256, s + O_KK);
  // M1 = H( H(p) xor H(g) | H(salt1) | H(salt2) | A | B | K )
  sha(s + O_P, 256, s + O_PH); sha(s + O_G, 256, s + O_GH);
  i = 0; while (i < 32) { mem[s + O_PH + i] = mem[s + O_PH + i] ^ mem[s + O_GH + i]; i += 1; }
  sha(s + O_S1 + 8, ld64le(s + O_S1), s + O_S1H); sha(s + O_S2 + 8, ld64le(s + O_S2), s + O_S2H);
  cpy(s + O_CAT, s + O_PH, 32); cpy(s + O_CAT + 32, s + O_S1H, 32); cpy(s + O_CAT + 64, s + O_S2H, 32);
  cpy(s + O_CAT + 96, s + O_A, 256); cpy(s + O_CAT + 352, s + O_B, 256); cpy(s + O_CAT + 608, s + O_KK, 32);
  sha(s + O_CAT, 640, s + O_M1);
  let n = rq_check_password(s + O_SRPID, sp_mk(s + O_A, 256), sp_mk(s + O_M1, 32), 0);
  return n;
}

// account.getPassword only (read-only diagnostics; 0 = ok, 4 = needs nothing, < 0 error with cl_rpc_info)
export func lg_probe(z, z1, z2, z3) { return call_decode(rq_get_password(0, 0, 0, 0), 30000); }

// auth.checkPassword via SRP. 3 = authorized; TG_ERR_RPC with PASSWORD_HASH_INVALID in cl_rpc_info for a wrong password.
export func lg_password(pw_span, z, z1, z2) {
  let r = call_decode(rq_get_password(0, 0, 0, 0), 30000);
  if (r < 0) { return r; }
  let n = srp_check(sp_off(pw_span), sp_len(pw_span));
  if (n < 0) { zero(sc(), 0x2000); return n; }
  r = call_decode(n, 30000);
  zero(sc(), 0x2000);
  if (r < 0) { return r; }
  return take_auth();
}
