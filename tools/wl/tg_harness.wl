module tg_harness;
cap STDIO|NET|FS_READ|CLOCK|FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_crypto::init(0);
import tg_crypto::ensure(1);
import tg_crypto::zero_keys(0);
import tg_crypto::sha1(4);
import tg_crypto::sha256(4);
import tg_crypto::sha512(4);
import tg_crypto::rand(4);
import tg_crypto::hmac_sha512(4);
import tg_crypto::pbkdf2_sha512(4);
import tg_crypto::ige(4);
import tg_crypto::modexp(4);
import tg_crypto::modmul(4);
import tg_crypto::modsub(4);
import tg_crypto::modadd(4);
import tg_crypto::bn_mul(4);
import tg_crypto::bn_sub(4);
import tg_crypto::be_cmp(4);
import tg_crypto::pq_factor(4);
import tg_net::net_init(0);
import tg_net::net_close(0);
import tg_net::net_connect(4);
import tg_net::tp_connect(4);
import tg_net::unix_now(0);
import tg_net::msg_id_next(0);
import tg_auth::auth_exchange(4);
import tg_auth::auth_out(4);
import tg_auth::auth_kdf_test(4);
import tg_auth::dh_g_ok(4);
import tg_mtproto::mt_cfg(4);
import tg_mtproto::mt_install(4);
import tg_mtproto::mt_adopt(4);
import tg_mtproto::mt_send(4);
import tg_mtproto::mt_poll(4);
import tg_mtproto::mt_cur(4);
import tg_mtproto::mt_flush_acks(4);
import tg_tl::tl_cfg(4);
import tg_tl::tl_decode(4);
import tg_tl::tl_count(4);
import tg_tl::tl_errid(4);
import tg_client::cl_session_open(4);
import tg_client::cl_save(4);
import tg_client::cl_session_close(4);
import tg_client::cl_home(4);
import tg_client::cl_state(4);
import tg_client::cl_sleep(4);
import tg_client::cl_init(4);
import tg_client::cl_set(4);
import tg_client::cl_opt(4);
import tg_client::cl_req(4);
import tg_client::cl_res_off(4);
import tg_client::cl_fatal(4);
import tg_client::cl_stats(4);
import tg_client::cl_rpc_info(4);
import tg_client::cl_key_get(4);
import tg_client::cl_key_set(4);
import tg_client::cl_key_drop(4);
import tg_client::cl_dc(4);
import tg_client::cl_connect(4);
import tg_client::cl_close(4);
import tg_client::cl_call(4);
import tg_client::cl_decode(4);
import tg_client::cl_wrap(4);
import tg_client::cl_wrap_off(4);
import tg_client::cl_gunzip(4);
import tg_client::cl_gz_off(4);
import tg_client::rq_getconfig(4);
import tg_client::rq_export_login_token(4);
import tg_client::rq_import_login_token(4);
import tg_client::rq_send_code(4);
import tg_client::rq_sign_in(4);
import tg_client::rq_get_password(4);
import tg_client::rq_check_password(4);
import tg_client::rq_get_self(4);
import tg_client::rq_logout(4);
import tg_login::lg_qr_step(4);
import tg_login::lg_qr_url(4);
import tg_login::lg_token(4);
import tg_login::lg_expires(4);
import tg_login::lg_uid(4);
import tg_login::lg_qr_render(4);
import tg_login::lg_qr_login(4);
import tg_login::lg_send_code(4);
import tg_login::lg_sign_in(4);
import tg_login::lg_srp_seed(4);
import tg_login::lg_password(4);
import tg_login::lg_probe(4);
import tg_client::cl_scratch(4);
import tg_client::cl_host_override(4);
import tg_client::cl_pump(4);
import tg_client::cl_ping(4);
import tg_net::time_offset(0);
import tg_net::time_offset_set(1);
import tg_client::cl_reconnect(4);
import tg_qr::qr_encode(4);
import tg_qr::qr_mask(4);
import tg_qr::qr_term(4);
import tg_qr::qr_png(4);
import tg_client::cl_ws_total(4);
import tg_api::ap_init(4);
import tg_api::ap_ob(4);
import tg_api::ap_peer_put(4);
import tg_api::ap_peer_get(4);
import tg_api::ap_peer_count(4);
import tg_api::ap_peer_at(4);
import tg_api::ap_catch_up(4);
import tg_api::ap_state(4);
import tg_api::ap_state_clear(4);
import tg_api::ap_poll(4);
import tg_api::ap_ev_count(4);
import tg_api::ap_ev_pop(4);
import tg_api::ap_get_dialogs(4);
import tg_api::ap_get_history(4);
import tg_api::ap_get_messages(4);
import tg_api::ap_search(4);
import tg_api::ap_send_text(4);
import tg_api::ap_edit(4);
import tg_api::ap_delete(4);
import tg_api::ap_forward(4);
import tg_api::ap_react(4);
import tg_api::ap_mark_read(4);
import tg_api::ap_typing(4);
import tg_api::ap_pin(4);
import tg_api::ap_mute(4);
import tg_api::ap_file_chunk(4);
import tg_api::ap_up_part(4);
import tg_api::ap_send_media(4);
import tg_api::ap_contacts(4);
import tg_api::ap_resolve(4);
import tg_api::ap_search_contacts(4);
import tg_api::ap_peer_info(4);
import tg_api::ap_members(4);
import tg_api::ap_join(4);
import tg_api::ap_leave(4);
import tg_api::ap_chat_title(4);
import tg_api::ap_add_member(4);
import tg_api::ap_remove_member(4);
import tg_api::ap_delete_history(4);
include "prelude.wl";

const ARGT = 0x4100;
const STAT = 0x4F00;
const IN_BASE = 0x10000;

func ao(i) { return ld32be(ARGT + i * 8); }
func al(i) { return ld32be(ARGT + i * 8 + 4); }
func u32arg(i) { return ld32be(ao(i)); }

func parse_args(base, n) {
  let p = 0; let k = 0;
  while (p < n) {
    if (p + 4 > n) { return TG_ERR_PROTO; }
    let l = ld32be(base + p);
    p += 4;
    if (p + l > n) { return TG_ERR_PROTO; }
    if (k >= 400) { return TG_ERR_PROTO; }
    st32be(ARGT + k * 8, base + p);
    st32be(ARGT + k * 8 + 4, l);
    p += l; k += 1;
  }
  return k;
}
func read_all() {
  let tot = 0;
  while (1) {
    if (tot + IN_BASE + 65536 > region_len(mem)) { ensure_mem(tot + IN_BASE + 131072); }
    let n = sys_read(0, mem, IN_BASE + tot, 65536);
    if (n <= 0) { break; }
    tot += n;
    if (tot > 33554432) { break; }
  }
  return tot;
}
func emit(status, ooff, olen) {
  st64le(STAT, status);
  sys_write(1, mem, STAT, 8);
  if (olen > 0) { sys_write(1, mem, ooff, olen); }
  return 0;
}
func parse_cmd() {
  if (sys_argc() < 1) { return -1; }
  let n = sys_argv(0, mem, 0x4000, 32);
  let i = 0; let v = 0;
  while (i < n) { v = v * 10 + (mem[0x4000 + i] - 48); i += 1; }
  return v;
}

func cmd_crypto(cmd, out) {
  let r = 0;
  if (cmd == 1) { r = sha1(ao(0), al(0), out, 0); return emit(r, out, r < 0 ? 0 : 20); }
  if (cmd == 2) { r = sha256(ao(0), al(0), out, 0); return emit(r, out, r < 0 ? 0 : 32); }
  if (cmd == 3) { r = sha512(ao(0), al(0), out, 0); return emit(r, out, r < 0 ? 0 : 64); }
  if (cmd == 4) { r = ige(1, sp_mk(ao(0), ao(1)), sp_mk(ao(2), al(2)), out); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 5) { r = ige(0, sp_mk(ao(0), ao(1)), sp_mk(ao(2), al(2)), out); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 6) { r = modexp(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), sp_mk(ao(2), al(2)), out); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 7) { r = pq_factor(ao(0), al(0), out, 0); return emit(r, out, r < 0 ? 0 : 16); }
  if (cmd == 8) { r = be_cmp(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), 0, 0); return emit(r, out, 0); }
  if (cmd == 9) { r = bn_sub(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), out, u32arg(2)); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 10) { r = pbkdf2_sha512(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), u32arg(2), out); return emit(r, out, r < 0 ? 0 : 64); }
  if (cmd == 11) { r = hmac_sha512(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), out, 0); return emit(r, out, r < 0 ? 0 : 64); }
  if (cmd == 12) { r = rand(out, u32arg(0), 0, 0); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 13) { r = modmul(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), sp_mk(ao(2), al(2)), out); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 14) { r = bn_mul(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), out, u32arg(2)); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 15) { r = modsub(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), sp_mk(ao(2), al(2)), out); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 16) { r = modadd(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), sp_mk(ao(2), al(2)), out); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 17) { r = dh_g_ok(u32arg(0), 0, 0, 0); return emit(r, out, 0); }
  return emit(-999, 0, 0);
}

// ping -> pong over the encrypted session; resends after bad_server_salt. out: events log (count, kinds...)
func ping_loop(out) {
  let body = out + 0x100; let ev = out + 0x200; let cur = out + 0x800;
  let r = rand(out + 0x80, 8, 0, 0); if (r < 0) { return r; }
  st32le(body, 0x7abe77ec); cpy(body + 4, out + 0x80, 8);
  let mid = mt_send(body, 12, 1, 0); if (mid < 0) { return mid; }
  let n = 0; let tries = 0;
  while (tries < 1200) {
    let k = mt_poll(15000, 0, 0, 0);
    if (k < 0) { return k; }
    if (k == 0) { return TG_ERR_TIMEOUT; }
    mem[ev + 8 + n] = k; if (n < 1000) { n += 1; }
    mt_cur(cur, 0, 0, 0);
    if (k == 3) {
      if (ld64le(cur + 32) == mid && ceq(ld64le(cur + 16) + 12, out + 0x80, 8)) { st64le(ev, n); mt_flush_acks(0, 0, 0, 0); return 0; }
      return TG_ERR_PROTO;
    }
    if (k == 4) { mid = mt_send(body, 12, 1, 0); if (mid < 0) { return mid; } }
    tries += 1;
  }
  return TG_ERR_TIMEOUT;
}

func cmd_net(cmd, out) {
  let r = 0;
  if (cmd == 30) { // auth key exchange against a real DC: host(ipv4 str) port(u32) -> auth_key|id|salt|toff
    r = auth_exchange(sp_mk(ao(0), al(0)), u32arg(1), 0, 0);
    if (r < 0) { return emit(r, out, 0); }
    r = auth_out(out, 0, 0, 0);
    return emit(0, out, r);
  }
  if (cmd == 34 || cmd == 35) {   // 34: real DC (host port) ; 35: preset key (host port key256 salt8)
    mt_cfg(out + 0x1000, 0x20000, out + 0x30000, 0x20000);
    if (cmd == 34) {
      r = auth_exchange(sp_mk(ao(0), al(0)), u32arg(1), 0, 0);
      if (r < 0) { return emit(r, out, 0); }
      mt_adopt(0, 0, 0, 0);
    } else {
      r = tp_connect(sp_mk(ao(0), al(0)), u32arg(1), 8000, 0);
      if (r < 0) { return emit(r, out, 0); }
      r = mt_install(ao(2), ao(3), 0, 0);
      if (r < 0) { return emit(r, out, 0); }
    }
    r = ping_loop(out);
    net_close();
    if (r < 0) { return emit(r, out, 0); }
    return emit(0, out + 0x200, 8 + ld64le(out + 0x200));
  }
  if (cmd == 36) { // exchange, then dump the tg_auth scratch (0x5000..0xA000) so tests can prove secrets are wiped: out = status(8) | dump
    r = auth_exchange(sp_mk(ao(0), al(0)), u32arg(1), 0, 0);
    st64le(out, r);
    cpy(out + 8, 0x5000, 0x5000);
    net_close();
    return emit(0, out, 8 + 0x5000);
  }
  if (cmd == 31) { r = auth_kdf_test(ao(0), ao(1), out, 0); return emit(r, out, r < 0 ? 0 : r); }
  if (cmd == 32) { // connect only: host port -> 0 / error
    r = tp_connect(sp_mk(ao(0), al(0)), u32arg(1), 8000, 0); net_close(); return emit(r, out, 0);
  }
  if (cmd == 33) { // 100 consecutive msg_ids: strictly increasing, divisible by 4 -> returns count of violations; out = first/last id
    let i = 0; let bad = 0; let prev = 0;
    while (i < 100) { let id = msg_id_next(); if (id <= prev || (id & 3) != 0) { bad += 1; } prev = id; i += 1; }
    st64le(out, prev); st64le(out + 8, unix_now());
    return emit(bad, out, 16);
  }
  return emit(-999, 0, 0);
}

func cmd_tl(cmd, out) {
  let r = 0;
  if (cmd == 40) { // decode: bytes hint -> base(8) consumed(8) count(8) errid(8) | tape
    tl_cfg(out + 32, 60000, 0, 0);
    r = tl_decode(ao(0), al(0), u32arg(1), 0);
    st64le(out, ao(0)); st64le(out + 8, r < 0 ? 0 : r); st64le(out + 16, tl_count(0, 0, 0, 0)); st64le(out + 24, tl_errid(0, 0, 0, 0));
    return emit(r, out, 32 + tl_count(0, 0, 0, 0) * 16);
  }
  if (cmd == 41) { // batch: every arg is one object (hint 0) -> repeated [base consumed count errid | tape]
    let w = out; let i = 0; let n = ld64le(0x4E00);
    while (i < n) {
      if (w + 0x2000 > out + 0x700000) { return emit(TG_ERR_TOO_BIG, 0, 0); }
      tl_cfg(w + 32, 4000, 0, 0);
      r = tl_decode(ao(i), al(i), 0, 0);
      let cnt = tl_count(0, 0, 0, 0);
      st64le(w, ao(i)); st64le(w + 8, r < 0 ? r : r); st64le(w + 16, cnt); st64le(w + 24, tl_errid(0, 0, 0, 0));
      w += 32 + cnt * 16;
      i += 1;
    }
    return emit(0, out, w - out);
  }
  return emit(-999, 0, 0);
}

func cl_cfg_args(base) {   // args base..base+7 : api_id(u32) api_hash device system_ver app_ver sys_lang lang_pack lang_code
  cl_set(0, 0, 0, u32arg(base));
  let k = 1;
  while (k <= 7) { let e = cl_set(k, ao(base + k), al(base + k), 0); if (e < 0) { return e; } k += 1; }
  return 0;
}
func cmd_client(cmd, out) {
  let r = cl_init(out + 0x900000, 0, 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  if (cmd == 50) { // request builder: kind api_id api_hash a3 a4 a5 -> request bytes
    cl_set(0, 0, 0, u32arg(1)); cl_set(1, ao(2), al(2), 0);
    let k = u32arg(0);
    if (k == 1) { r = rq_getconfig(0, 0, 0, 0); }
    else if (k == 2) { r = rq_export_login_token(0, 0, 0, 0); }
    else if (k == 3) { r = rq_import_login_token(ao(3), al(3), 0, 0); }
    else if (k == 4) { r = rq_send_code(ao(3), al(3), 0, 0); }
    else if (k == 5) { r = rq_sign_in(sp_mk(ao(3), al(3)), sp_mk(ao(4), al(4)), sp_mk(ao(5), al(5)), 0); }
    else if (k == 6) { r = rq_get_password(0, 0, 0, 0); }
    else if (k == 7) { r = rq_check_password(ao(3), sp_mk(ao(4), al(4)), sp_mk(ao(5), al(5)), 0); }
    else if (k == 8) { r = rq_get_self(0, 0, 0, 0); }
    else if (k == 9) { r = rq_logout(0, 0, 0, 0); }
    else { return emit(TG_ERR_ARG, out, 0); }
    if (r < 0) { return emit(r, out, 0); }
    cpy(out, cl_req(0, 0, 0, 0), r);
    return emit(r, out, r);
  }
  if (cmd == 51) { // wrapper: 8 config args + body -> invokeWithLayer(initConnection(...))
    r = cl_cfg_args(0); if (r < 0) { return emit(r, out, 0); }
    r = cl_wrap(ao(8), al(8), 0, 0);
    if (r < 0) { return emit(r, out, 0); }
    cpy(out, cl_wrap_off(0, 0, 0, 0), r);
    return emit(r, out, r);
  }
  if (cmd == 52) { // gunzip_packed body -> inflated bytes
    r = cl_gunzip(ao(0), al(0), 0, 0);
    if (r < 0) { return emit(r, out, 0); }
    cpy(out, cl_gz_off(0, 0, 0, 0), r);
    return emit(r, out, r);
  }
  if (cmd == 53) { // calls: host port dc key272(empty = run the key exchange) | 8 config args (4..11) | timeout_ms | flood_max_s | body...
    r = cl_cfg_args(4); if (r < 0) { return emit(r, out, 0); }
    cl_opt(0, u32arg(13), 0, 0);
    if (al(3) == 272) { r = cl_key_set(u32arg(2), ao(3), 0, 0); if (r < 0) { return emit(r, out, 0); } }
    r = cl_connect(u32arg(2), sp_mk(ao(0), al(0)), u32arg(1), 0);
    if (r < 0) { return emit(r, out, 0); }
    let i = 14; let n = ld64le(0x4E00); let calls = 0;
    while (i < n) {
      r = cl_call(ao(i), al(i), u32arg(12), 0);
      calls += 1;
      if (r < 0 && i + 1 < n) { break; }
      i += 1;
    }
    cl_stats(out, 0, 0, 0);
    st64le(out + 48, cl_fatal(0, 0, 0, 0));
    cl_rpc_info(out + 80, 0, 0, 0);
    let m = 0;
    if (r >= 0) {
      cpy(out + 240, cl_res_off(0, 0, 0, 0), r);
      m = r;
      let c = cl_decode(0, 0, 0, 0);
      st64le(out + 56, c); st64le(out + 64, tl_count(0, 0, 0, 0)); st64le(out + 72, tl_errid(0, 0, 0, 0));
    }
    net_close();
    return emit(r, out, 240 + m);
  }
  return emit(-999, 0, 0);
}

func cmd_session(cmd, out) {
  let r = cl_init(out + 0x900000, 0, 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  r = cl_session_open(sp_mk(ao(0), al(0)), sp_mk(ao(1), al(1)), 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  let mode = u32arg(2);
  if (mode == 0) { // write: home dc=2, DC3 key blob (arg3, 272 B), state pattern (arg4)
    cl_home(2, 0, 0, 0);
    cl_key_set(3, ao(3), 0, 0);
    cpy(cl_state(0, 0, 0, 0), ao(4), al(4));
    let w = cl_save(0, 0, 0, 0);
    cl_session_close(0, 0, 0, 0);
    return emit(w < 0 ? w : r, out, 0);
  }
  if (mode == 1) { // read: home(8) | DC3 slot (272, or 0 bytes if empty) | state(4096)
    st64le(out, cl_home(-1, 0, 0, 0));
    let k = cl_key_get(3, out + 8, 0, 0);
    st64le(out + 8 + 272, k);
    cpy(out + 8 + 280, cl_state(0, 0, 0, 0), 4096);
    cl_session_close(0, 0, 0, 0);
    return emit(r, out, 8 + 280 + 4096);
  }
  if (mode == 2) { cl_sleep(u32arg(3), 0, 0, 0); cl_session_close(0, 0, 0, 0); return emit(r, out, 0); }
  cl_session_close(0, 0, 0, 0);
  return emit(-999, 0, 0);
}

func cmd_login(cmd, out) {
  // args: host port dc key272(empty = run the key exchange) | 8 config args (4..11) | timeout_ms | flood_max_s | mode | session path | session key hex | mode args...
  let r = cl_init(out + 0x900000, 0, 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  r = cl_cfg_args(4); if (r < 0) { return emit(r, out, 0); }
  cl_opt(0, u32arg(13), 0, 0);
  if (al(15) > 0) { r = cl_session_open(sp_mk(ao(15), al(15)), sp_mk(ao(16), al(16)), 0, 0); if (r < 0) { return emit(r, out, 0); } }
  if (u32arg(14) == 6) {                 // diagnostics only: which DC slots hold an auth key (bit d), no network
    let q = 1; let bits = 0; while (q <= 5) { if (cl_key_get(q, out + 0x800, 0, 0) == 272) { bits = bits | (1 << q); } q += 1; }
    zero(out + 0x800, 272);
    zero(out, 512); st64le(out + 40, cl_home(-1, 0, 0, 0)); st64le(out + 96, bits);
    cl_session_close(0, 0, 0, 0);
    return emit(0, out, 1024);
  }
  if (al(3) == 272) { r = cl_key_set(u32arg(2), ao(3), 0, 0); if (r < 0) { return emit(r, out, 0); } }
  if (al(3) == 272 && al(0) > 0) {        // mock DC: the same key for every DC and every migration goes to the same host:port
    let q = 1; while (q <= 5) { if (q != u32arg(2)) { cl_key_set(q, ao(3), 0, 0); } q += 1; }
    cl_host_override(sp_mk(ao(0), al(0)), u32arg(1), 0, 0);
  }
  let dc = u32arg(2); if (dc == 0) { dc = cl_home(-1, 0, 0, 0); }
  r = cl_connect(dc, al(0) > 0 ? sp_mk(ao(0), al(0)) : 0, u32arg(1), 0);
  if (r < 0) { return emit(r, out, 0); }
  let mode = u32arg(14);
  let r1 = 0; let r2 = 0; let r3 = 0;
  zero(out, 512);
  if (mode == 1) {                       // one exportLoginToken round (+ migration): token + url
    r1 = lg_qr_step(u32arg(12), 0, 0, 0);
    st64le(out + 256, lg_expires(0, 0, 0, 0));
    let tl = lg_token(out + 272, 0, 0, 0);
    st64le(out + 264, tl);
    let ul = lg_qr_url(out + 560, 0, 0, 0);
    st64le(out + 552, ul);
  }
  if (mode == 2) { r1 = lg_qr_login(sp_mk(ao(17), al(17)), u32arg(18), u32arg(19), 0); }   // path total_ms flags
  if (mode == 3) {                       // phone code [password] [seed256]
    if (al(20) == 256) { lg_srp_seed(ao(20), 0, 0, 0); }
    r1 = lg_send_code(sp_mk(ao(17), al(17)), 0, 0, 0);
    if (r1 == 0) { r2 = lg_sign_in(sp_mk(ao(18), al(18)), 0, 0, 0); }
    if (r2 == 4 && al(19) > 0) { r3 = lg_password(sp_mk(ao(19), al(19)), 0, 0, 0); }
  }
  if (mode == 4) {                       // password only (the server already asked for it after QR/code)
    if (al(20) == 256) { lg_srp_seed(ao(20), 0, 0, 0); }
    r3 = lg_password(sp_mk(ao(17), al(17)), 0, 0, 0);
  }
  if (mode == 5) { r3 = lg_probe(0, 0, 0, 0); }     // getPassword only (read-only: never counts as a password attempt)
  st64le(out, r1); st64le(out + 8, r2); st64le(out + 16, r3);
  st64le(out + 24, lg_uid(0, 0, 0, 0)); st64le(out + 32, cl_dc(0, 0, 0, 0)); st64le(out + 40, cl_home(-1, 0, 0, 0)); st64le(out + 48, cl_fatal(0, 0, 0, 0));
  cl_rpc_info(out + 56, 0, 0, 0);
  cl_stats(out + 200, 0, 0, 0);
  if (al(15) > 0) { cl_session_close(0, 0, 0, 0); }
  net_close();
  return emit(0, out, 1024);
}

func cmd_keepalive(cmd, out) {
  // args: host port dc key272 | 8 config (4..11) | timeout_ms | flood | mode | max_tries | base_ms | (mode 3: session path, session key)
  // mode 0: ping ; 1: ping, drop the TCP connection, cl_reconnect, ping ; 2: no connection at all, cl_reconnect only (backoff towards a dead port)
  // mode 3: connect with a session file, set a clock offset, save, reopen -> restored offset
  let r = cl_init(out + 0x900000, 0, 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  r = cl_cfg_args(4); if (r < 0) { return emit(r, out, 0); }
  cl_opt(0, u32arg(13), 0, 0);
  let mode = u32arg(14);
  zero(out, 64);
  if (al(3) == 272) {
    let q = 1; while (q <= 5) { cl_key_set(q, ao(3), 0, 0); q += 1; }
    cl_host_override(sp_mk(ao(0), al(0)), u32arg(1), 0, 0);
  }
  if (mode == 3) {   // session clock offset: open, report the restored offset (+24), optionally store a new one (arg 19 - 86400)
    r = cl_session_open(sp_mk(ao(17), al(17)), sp_mk(ao(18), al(18)), 0, 0); if (r < 0) { return emit(r, out, 0); }
    st64le(out + 24, time_offset());
    if (u32arg(19) != 0) { time_offset_set(u32arg(19) - 86400); st64le(out + 32, cl_save(0, 0, 0, 0)); }
    cl_session_close(0, 0, 0, 0);
    return emit(0, out, 64);
  }
  if (mode != 2) { r = cl_connect(u32arg(2), sp_mk(ao(0), al(0)), u32arg(1), 0); if (r < 0) { return emit(r, out, 0); } }
  if (mode == 0 || mode == 1) { st64le(out, cl_ping(u32arg(12), 0, 0, 0)); }
  if (mode == 1) { net_close(); }
  if (mode == 1 || mode == 2) {
    st64le(out + 8, cl_reconnect(u32arg(15), u32arg(16), 0, 0));
    if (mode == 1) { st64le(out + 16, cl_ping(u32arg(12), 0, 0, 0)); }
  }
  net_close();
  return emit(0, out, 64);
}

func cmd_qr(cmd, out) {
  if (cmd == 70) { // text -> n(8) mask(8) | n*n module bytes
    let n = qr_encode(ao(0), al(0), out + 0x200000, out + 16);
    if (n < 0) { return emit(n, 0, 0); }
    st64le(out, n); st64le(out + 8, qr_mask(0, 0, 0, 0));
    return emit(0, out, 16 + n * n);
  }
  if (cmd == 71) { // text quiet -> terminal rendering
    let n = qr_encode(ao(0), al(0), out + 0x200000, out + 0x100000);
    if (n < 0) { return emit(n, 0, 0); }
    let w = qr_term(out + 0x100000, n, u32arg(1), out);
    return emit(w < 0 ? w : 0, out, w < 0 ? 0 : w);
  }
  if (cmd == 72) { // text scale quiet -> PNG
    let n = qr_encode(ao(0), al(0), out + 0x200000, out + 0x100000);
    if (n < 0) { return emit(n, 0, 0); }
    let w = qr_png(out + 0x100000, n, u32arg(1) | (u32arg(2) << 8), out + 0x300000);
    return emit(w < 0 ? w : 0, out + 0x300000, w < 0 ? 0 : w);
  }
  return emit(-999, 0, 0);
}


// ---- M3: API scenario. args: 0 host 1 port 2 dc 3 key272|"" 4..11 cfg 12 flood_max 13 session path|"" 14 session key 15 nops | ops: 5 args each (op u32, a b c d: i64 BE (8 bytes) or raw bytes)
// out: per op: status(i64) | len(i64) | payload (list ops: the records, poll: popped events, rpc error: code,arg,len,msg, state: 6 words)
func i64a(i) { return ld64be(ao(i)); }
func cmd_api(cmd, out) {
  let ws = out + 0x900000;
  let r = cl_init(ws, 0, 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  r = ap_init((ws + cl_ws_total(0, 0, 0, 0) + 15) & -16, 0, 0, 0);
  if (r < 0) { return emit(r, out, 0); }
  r = cl_cfg_args(4); if (r < 0) { return emit(r, out, 0); }
  cl_opt(0, u32arg(12), 0, 0);
  if (al(13) > 0) { r = cl_session_open(sp_mk(ao(13), al(13)), sp_mk(ao(14), al(14)), 0, 0); if (r < 0) { return emit(r, out, 0); } }
  if (al(3) == 272) {
    let q = 1; while (q <= 5) { cl_key_set(q, ao(3), 0, 0); q += 1; }
    cl_host_override(sp_mk(ao(0), al(0)), u32arg(1), 0, 0);
  }
  r = cl_connect(u32arg(2), sp_mk(ao(0), al(0)), u32arg(1), 0); if (r < 0) { return emit(r, out, 0); }
  let nops = u32arg(15); let i = 0; let o = out;
  while (i < nops && o - out < 0x500000) {
    let p = 16 + i * 5; let op = u32arg(p);
    let st = 0; let bl = 0; let pl = o + 16;
    if (op == 1) { st = ap_get_dialogs(i64a(p + 1), i64a(p + 2), i64a(p + 3), i64a(p + 4)); }
    else if (op == 2) { st = ap_get_history(i64a(p + 1), i64a(p + 2), i64a(p + 3), i64a(p + 4)); }
    else if (op == 3) { st = ap_search(i64a(p + 1), sp_mk(ao(p + 2), al(p + 2)), i64a(p + 3), i64a(p + 4)); }
    else if (op == 4) { st = ap_send_text(i64a(p + 1), sp_mk(ao(p + 2), al(p + 2)), i64a(p + 3), i64a(p + 4)); }
    else if (op == 5) { st = ap_edit(i64a(p + 1), i64a(p + 2), sp_mk(ao(p + 3), al(p + 3)), i64a(p + 4)); }
    else if (op == 6) { st = ap_delete(i64a(p + 1), ao(p + 2), i64a(p + 3), i64a(p + 4)); }
    else if (op == 7) { st = ap_forward(i64a(p + 1), i64a(p + 2), ao(p + 3), i64a(p + 4)); }
    else if (op == 8) { st = ap_react(i64a(p + 1), i64a(p + 2), sp_mk(ao(p + 3), al(p + 3)), 0); }
    else if (op == 9) { st = ap_mark_read(i64a(p + 1), i64a(p + 2), 0, 0); }
    else if (op == 10) { st = ap_typing(i64a(p + 1), i64a(p + 2), 0, 0); }
    else if (op == 11) { st = ap_pin(i64a(p + 1), i64a(p + 2), i64a(p + 3), i64a(p + 4)); }
    else if (op == 12) { st = ap_mute(i64a(p + 1), i64a(p + 2), 0, 0); }
    else if (op == 20) { st = ap_catch_up(0, 0, 0, 0); }
    else if (op == 21) { st = ap_poll(i64a(p + 1), 0, 0, 0); }
    else if (op == 22) { ap_state(pl, 0, 0, 0); bl = 48; }
    else if (op == 23) { st = ap_peer_put(i64a(p + 1), i64a(p + 2), i64a(p + 3), 0); }
    else if (op == 24) { st = ap_get_messages(i64a(p + 1), ao(p + 2), i64a(p + 3), 0); }
    else if (op == 25) { st = cl_save(0, 0, 0, 0); }
    else if (op == 26) { st64le(0xE010, i64a(p + 1)); }
    else if (op == 27) { st = ap_state_clear(0, 0, 0, 0); }
    else if (op == 28) { st = cl_home(i64a(p + 1), 0, 0, 0); }
    else if (op == 29) { st = cl_key_set(i64a(p + 1), ao(p + 2), 0, 0); }
    else if (op == 30) { st = ap_file_chunk(ao(p + 1), al(p + 1), i64a(p + 2), i64a(p + 3)); }
    else if (op == 31) { st = ap_up_part(i64a(p + 1), i64a(p + 2), i64a(p + 3), sp_mk(ao(p + 4), al(p + 4))); }
    else if (op == 32) {
      let dsc = out + 0x5F0000; cpy(dsc, ao(p + 2), 112);
      st64le(dsc + 64, ld64le(dsc + 64) + ao(p + 3)); st64le(dsc + 80, ld64le(dsc + 80) + ao(p + 3)); st64le(dsc + 96, ld64le(dsc + 96) + ao(p + 3));
      st = ap_send_media(i64a(p + 1), dsc, i64a(p + 4), 0);
    }
    else if (op == 34) { st = ap_contacts(0, 0, 0, 0); }
    else if (op == 35) { st = ap_resolve(sp_mk(ao(p + 1), al(p + 1)), 0, 0, 0); }
    else if (op == 36) { st = ap_search_contacts(sp_mk(ao(p + 1), al(p + 1)), i64a(p + 2), 0, 0); }
    else if (op == 37) { st = ap_peer_info(i64a(p + 1), 0, 0, 0); }
    else if (op == 38) { st = ap_members(i64a(p + 1), i64a(p + 2), i64a(p + 3), 0); }
    else if (op == 39) { st = ap_join(i64a(p + 1), 0, 0, 0); }
    else if (op == 40) { st = ap_leave(i64a(p + 1), 0, 0, 0); }
    else if (op == 41) { st = ap_chat_title(i64a(p + 1), sp_mk(ao(p + 2), al(p + 2)), 0, 0); }
    else if (op == 42) { st = ap_add_member(i64a(p + 1), i64a(p + 2), 0, 0); }
    else if (op == 43) { st = ap_remove_member(i64a(p + 1), i64a(p + 2), 0, 0); }
    else if (op == 44) { st = ap_delete_history(i64a(p + 1), i64a(p + 2), i64a(p + 3), 0); }
    else if (op == 45) { st = ld64le(0xE010); }     // self user id (from the session)
    else { st = -999; }
    let list = op == 1 || op == 2 || op == 3 || op == 24 || op == 30 || op == 34 || op == 35 || op == 36 || op == 37 || op == 38;
    if (list && st > 0) { bl = st; cpy(pl, ap_ob(0, 0, 0, 0), bl); }
    if (op == 21 || op == 20) {
      let n = 1;
      while (n > 0 && bl < 0x200000) { n = ap_ev_pop(pl + bl, 0x100000, 0, 0); if (n > 0) { bl += n; } }
    }
    if (st == TG_ERR_RPC) { bl = cl_rpc_info(pl, 0, 0, 0); }
    st64le(o, st); st64le(o + 8, bl);
    o += 16 + ((bl + 7) & ~7);
    i += 1;
  }
  net_close();
  if (al(13) > 0) { cl_session_close(0, 0, 0, 0); }
  return emit(0, out, o - out);
}
export func main() {
  init();
  net_init();
  let cmd = parse_cmd();
  let n = read_all();
  let k = parse_args(IN_BASE, n);
  if (k < 0) { emit(k, 0, 0); sys_exit(1); return 1; }
  st64le(0x4E00, k);
  let out = ((IN_BASE + n + 0x1000) + 15) & -16;
  if (ensure_mem(out + 0x800000) < 0) { emit(TG_ERR_NOMEM, 0, 0); sys_exit(1); return 1; }
  let r = 0;
  if (cmd < 30) { r = cmd_crypto(cmd, out); }
  else if (cmd >= 40 && cmd < 50) { r = cmd_tl(cmd, out); }
  else if (cmd >= 50 && cmd < 60 && cmd != 54) { r = cmd_client(cmd, out); }
  else if (cmd >= 60 && cmd < 70) { r = cmd_session(cmd, out); }
  else if (cmd >= 70 && cmd < 80) { r = cmd_qr(cmd, out); }
  else if (cmd >= 80 && cmd < 90) { r = cmd_login(cmd, out); }
  else if (cmd >= 90 && cmd < 100) { r = cmd_api(cmd, out); }
  else if (cmd == 54) { r = cmd_keepalive(cmd, out); }
  else { r = cmd_net(cmd, out); }
  sys_exit(0);
  return 0;
}
