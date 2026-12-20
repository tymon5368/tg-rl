module tg_auth;
cap NET|CLOCK|FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_crypto::sha1(4);
import tg_crypto::sha256(4);
import tg_crypto::rand(4);
import tg_crypto::ige(4);
import tg_crypto::modexp(4);
import tg_crypto::bn_sub(4);
import tg_crypto::be_cmp(4);
import tg_crypto::pq_factor(4);
import tg_net::net_close(0);
import tg_net::tp_connect(4);
import tg_net::tp_send(4);
import tg_net::tp_recv(4);
import tg_net::msg_id_next(0);
import tg_net::set_time_offset(1);
import tg_net::time_offset(0);
include "prelude.wl";

// Telegram public RSA keys (modulus n, e = 65537) and their fingerprints, as shipped by gramjs (MIT) / tdesktop.
data RSA1_N hex "e8bb3305c0b52c6cf2afdf7637313489e63e05268e5badb601af417786472e5f93b85438968e20e6729a301c0afc121bf7151f834436f7fda680847a66bf64accec78ee21c0b316f0edafe2f41908da7bd1f4a5107638eeb67040ace472a14f90d9f7c2b7def99688ba3073adb5750bb02964902a359fe745d8170e36876d4fd8a5d41b2a76cbff9a13267eb9580b2d06d10357448d20d9da2191cb5d8c93982961cdfdeda629e37f1fb09a0722027696032fe61ed663db7a37f6f263d370f69db53a0dc0a1748bdaaff6209d5645485e6e001d1953255757e4b8e42813347b11da6ab500fd0ace7e6dfa3736199ccaf9397ed0745a427dcfa6cd67bcb1acff3";
data RSA2_N hex "c8c11d635691fac091dd9489aedced2932aa8a0bcefef05fa800892d9b52ed03200865c9e97211cb2ee6c7ae96d3fb0e15aeffd66019b44a08a240cfdd2868a85e1f54d6fa5deaa041f6941ddf302690d61dc476385c2fa655142353cb4e4b59f6e5b6584db76fe8b1370263246c010c93d011014113ebdf987d093f9d37c2be48352d69a1683f8f6e6c2167983c761e3ab169fde5daaa12123fa1beab621e4da5935e9c198f82f35eae583a99386d8110ea6bd1abb0f568759f62694419ea5f69847c43462abef858b4cb5edc84e7b9226cd7bd7e183aa974a712c079dde85b9dc063b8a5c08e8f859c0ee5dcd824c7807f20153361a7f63cfd2a433a1be7f5";
data RSA_FP hex "85fd64de851d9dd0 03268d20df9858b2";
// Telegram's fixed 2048-bit safe prime (core.telegram.org/mtproto/auth_key): pinned, the server value must match.
data DH_PRIME hex "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b";

func cd2mem(dst, o, n) { let i = 0; while (i < n) { mem[dst + i] = cd[o + i]; i += 1; } return 0; }

// ---- state map (mem 0x5000..0xA000; harness arg area is < 0x5000 and >= 0x10000) ----
const A_NONCE = 0x5000;   // 16
const A_SN = 0x5010;      // 16 server_nonce
const A_NN = 0x5020;      // 32 new_nonce
const A_AKEY = 0x5100;    // 256 auth_key
const A_AKID = 0x5200;    // 8 auth_key_id
const A_SALT = 0x5208;    // 8 server_salt
const A_TMPKEY = 0x5300;  // 32
const A_KEY = 0x5320;     // 32 tmp aes key
const A_IV = 0x5340;      // 32 tmp aes iv
const A_ZIV = 0x5360;     // 32 zero iv
const A_E = 0x5380;       // 3 bytes 01 00 01
const A_PQ = 0x5400;      // pq (<= 8 bytes)
const A_PQL = 0x5410;     // pq length
const A_PF = 0x5420;      // p(8) q(8) from pq_factor
const A_HH = 0x5500;      // 96 hashes
const A_H = 0x5580;       // 32 scratch hash
const A_KSEL = 0x55C0;    // selected key index
const A_G = 0x55D0;       // g (1 byte)
const A_TX = 0x6000;
const A_RX = 0x6800;      // up to 4096
const A_W = 0x7800;       // working buffers (1024 each)
const A_W2 = 0x7C00;
const A_W3 = 0x8000;
const A_W4 = 0x8400;
const A_RSAN = 0x8800;    // 256
const A_ENC = 0x8900;     // 256
const A_ENC2 = 0x8A00;    // 256
const A_P = 0x9000;       // dh prime 256
const A_GA = 0x9100;
const A_B = 0x9200;
const A_GB = 0x9300;
const A_GAB = 0x9400;
const A_DIFF = 0x9500;
const TMO = 20000;

// The generator must generate the subgroup of prime order (p-1)/2, i.e. be a quadratic residue mod the pinned safe prime
// (core.telegram.org/mtproto/security_guidelines#g-a-and-g-b-validation). For this p (p%8=3, p%3=2, p%5=3, p%7=6, p%24=11)
// of g in 2..7 that leaves g = 3, 4, 7; g = 2, 5, 6 are non-residues and must be rejected.
func g_ok(g) {
  if (g == 3 || g == 4 || g == 7) { return 1; }
  return 0;
}
export func dh_g_ok(g, z, z2, z3) { return g_ok(g); }
export func auth_kdf_test(nn_off, sn_off, out, z) {
  cpy(A_NN, nn_off, 32); cpy(A_SN, sn_off, 16);
  let r = kdf();
  if (r < 0) { return r; }
  cpy(out, A_KEY, 32); cpy(out + 32, A_IV, 32);
  return 64;
}
// tmp_aes_key / tmp_aes_iv from new_nonce + server_nonce (MTProto auth_key spec)
func kdf() {
  cpy(A_W, A_NN, 32); cpy(A_W + 32, A_SN, 16);
  let r = sha1(A_W, 48, A_HH, 0); if (r < 0) { return r; }
  cpy(A_W, A_SN, 16); cpy(A_W + 16, A_NN, 32);
  r = sha1(A_W, 48, A_HH + 32, 0); if (r < 0) { return r; }
  cpy(A_W, A_NN, 32); cpy(A_W + 32, A_NN, 32);
  r = sha1(A_W, 64, A_HH + 64, 0); if (r < 0) { return r; }
  cpy(A_KEY, A_HH, 20); cpy(A_KEY + 20, A_HH + 32, 12);
  cpy(A_IV, A_HH + 44, 8); cpy(A_IV + 8, A_HH + 64, 20); cpy(A_IV + 28, A_NN, 4);
  return 0;
}

func send_plain(blen) {  // body at A_W
  zero(A_TX, 8);
  st64le(A_TX + 8, msg_id_next());
  st32le(A_TX + 16, blen);
  cpy(A_TX + 20, A_W, blen);
  return tp_send(A_TX, 20 + blen, TMO, 0);
}
// receives one unencrypted message into A_RX; returns body length (body at A_RX + 20)
func recv_plain() {
  let n = tp_recv(A_RX, 4096, TMO, 0);
  if (n < 0) { return n; }
  if (n < 24) { return TG_ERR_PROTO; }
  if (ld64le(A_RX) != 0) { return TG_ERR_PROTO; }
  let l = ld32le(A_RX + 16);
  if (l < 4 || l != n - 20) { return TG_ERR_PROTO; }
  if ((ld64le(A_RX + 8) & 1) == 0) { return TG_ERR_PROTO; }
  return l;
}
// first non-zero byte offset of a big-endian number (keeps at least one byte)
func be_skip(off, len) { let i = 0; while (i < len - 1 && mem[off + i] == 0) { i += 1; } return i; }

// 2^1984 <= x <= p - 2^1984, x a 256-byte BE integer at x_off
func dh_range_ok(x_off) {
  if (be_cmp(sp_mk(x_off, 256), sp_mk(A_P, 256), 0, 0) >= 0) { return 0; }
  let i = 0; let nz = 0;
  while (i < 8) { nz |= mem[x_off + i]; i += 1; }
  if (nz == 0) { return 0; }
  let r = bn_sub(sp_mk(A_P, 256), sp_mk(x_off, 256), A_DIFF, 256);
  if (r < 0) { return 0; }
  i = 0; nz = 0;
  while (i < 8) { nz |= mem[A_DIFF + i]; i += 1; }
  return nz != 0;
}

// step 1: req_pq_multi -> resPQ ; leaves pq in A_PQ/A_PQL and the chosen key index in A_KSEL
func step1() {
  let r = rand(A_NONCE, 16, 0, 0); if (r < 0) { return r; }
  st32le(A_W, 0xbe7e8ef1); cpy(A_W + 4, A_NONCE, 16);
  r = send_plain(20); if (r < 0) { return r; }
  let l = recv_plain(); if (l < 0) { return l; }
  let end = A_RX + 20 + l;
  if (l < 56 || ld32le(A_RX + 20) != 0x05162463) { return TG_ERR_PROTO; }
  if (ceq(A_RX + 24, A_NONCE, 16) == 0) { return TG_ERR_NONCE; }
  cpy(A_SN, A_RX + 40, 16);
  let sp = tl_bytes_span(A_RX + 56, end);
  if (sp < 0) { return TG_ERR_TL; }
  let pql = sp_len(sp);
  if (pql < 1 || pql > 8) { return TG_ERR_PROTO; }
  cpy(A_PQ, sp_off(sp), pql); st64le(A_PQL, pql);
  let vo = A_RX + 56 + tl_total(pql);
  if (vo + 8 > end) { return TG_ERR_TL; }
  if (ld32le(vo) != 0x1cb5c415) { return TG_ERR_PROTO; }
  let cnt = ld32le(vo + 4);
  if (cnt < 1 || cnt > 16 || vo + 8 + cnt * 8 > end) { return TG_ERR_TL; }
  cd2mem(A_W2, RSA_FP.off, 16);
  let i = 0; let sel = -1;
  while (i < cnt) {
    if (ceq(vo + 8 + i * 8, A_W2, 8)) { sel = 0; break; }
    if (ceq(vo + 8 + i * 8, A_W2 + 8, 8)) { sel = 1; break; }
    i += 1;
  }
  if (sel < 0) { return TG_ERR_FINGERPRINT; }
  st64le(A_KSEL, sel);
  return 0;
}

// step 2: p_q_inner_data -> RSA_PAD -> req_DH_params ; returns after server_DH_params_ok decrypt into A_W2
func rsa_pad_encrypt(inner_len) {  // inner at A_W[0..inner_len) -> 256-byte ciphertext at A_ENC2
  let sel = ld64le(A_KSEL);
  if (sel == 0) { cd2mem(A_RSAN, RSA1_N.off, 256); } else { cd2mem(A_RSAN, RSA2_N.off, 256); }
  mem[A_E] = 1; mem[A_E + 1] = 0; mem[A_E + 2] = 1;
  let tries = 0;
  while (tries < 16) {
    // data_with_padding (192 bytes) at A_W3, reversed copy at A_W4
    cpy(A_W3, A_W, inner_len);
    let r = rand(A_W3 + inner_len, 192 - inner_len, 0, 0); if (r < 0) { return r; }
    let i = 0;
    while (i < 192) { mem[A_W4 + i] = mem[A_W3 + 191 - i]; i += 1; }
    r = rand(A_TMPKEY, 32, 0, 0); if (r < 0) { return r; }
    // sha256(temp_key + data_with_padding) -> appended after the reversed data (A_W4 + 192)
    cpy(A_W2, A_TMPKEY, 32); cpy(A_W2 + 32, A_W3, 192);
    r = sha256(A_W2, 224, A_W4 + 192, 0); if (r < 0) { return r; }
    zero(A_ZIV, 32);
    r = ige(1, (A_TMPKEY << 32) | A_ZIV, sp_mk(A_W4, 224), A_W4); if (r < 0) { return r; }
    r = sha256(A_W4, 224, A_H, 0); if (r < 0) { return r; }
    i = 0;
    while (i < 32) { mem[A_ENC + i] = mem[A_TMPKEY + i] ^ mem[A_H + i]; i += 1; }
    cpy(A_ENC + 32, A_W4, 224);
    if (be_cmp(sp_mk(A_ENC, 256), sp_mk(A_RSAN, 256), 0, 0) < 0) {
      r = modexp(sp_mk(A_ENC, 256), sp_mk(A_E, 3), sp_mk(A_RSAN, 256), A_ENC2);
      if (r < 0) { return r; }
      zero(A_TMPKEY, 32); zero(A_W4, 256);
      return 0;
    }
    tries += 1;
  }
  return TG_ERR_CRYPTO;
}
func step2() {
  let pql = ld64le(A_PQL);
  let r = pq_factor(A_PQ, pql, A_PF, 0); if (r < 0) { return r; }
  let po = be_skip(A_PF, 8); let pl = 8 - po;
  let qo = be_skip(A_PF + 8, 8); let ql = 8 - qo;
  let pqo = be_skip(A_PQ, pql); let pqn = pql - pqo;
  r = rand(A_NN, 32, 0, 0); if (r < 0) { return r; }
  let off = A_W;
  st32le(off, 0x83c95aec); off += 4;
  off += tlw_bytes(off, A_PQ + pqo, pqn);
  off += tlw_bytes(off, A_PF + po, pl);
  off += tlw_bytes(off, A_PF + 8 + qo, ql);
  cpy(off, A_NONCE, 16); off += 16;
  cpy(off, A_SN, 16); off += 16;
  cpy(off, A_NN, 32); off += 32;
  let ilen = off - A_W;
  if (ilen > 144) { return TG_ERR_PROTO; }
  r = rsa_pad_encrypt(ilen); if (r < 0) { return r; }
  // req_DH_params
  off = A_W;
  st32le(off, 0xd712e4be); off += 4;
  cpy(off, A_NONCE, 16); off += 16;
  cpy(off, A_SN, 16); off += 16;
  off += tlw_bytes(off, A_PF + po, pl);
  off += tlw_bytes(off, A_PF + 8 + qo, ql);
  cd2mem(A_W2, RSA_FP.off, 16);
  cpy(off, A_W2 + ld64le(A_KSEL) * 8, 8); off += 8;
  off += tlw_bytes(off, A_ENC2, 256);
  r = send_plain(off - A_W); if (r < 0) { return r; }
  return 0;
}

// step 3: parse server_DH_params_ok, verify, build client_DH_inner_data, send set_client_DH_params
func step3() {
  let l = recv_plain(); if (l < 0) { return l; }
  let end = A_RX + 20 + l;
  if (l < 40) { return TG_ERR_PROTO; }
  let ctor = ld32le(A_RX + 20);
  if (ctor == 0x79cb045d) { return TG_ERR_AUTH; }
  if (ctor != 0xd0e8075c) { return TG_ERR_PROTO; }
  if (ceq(A_RX + 24, A_NONCE, 16) == 0) { return TG_ERR_NONCE; }
  if (ceq(A_RX + 40, A_SN, 16) == 0) { return TG_ERR_NONCE; }
  let sp = tl_bytes_span(A_RX + 56, end);
  if (sp < 0) { return TG_ERR_TL; }
  let el = sp_len(sp);
  if (el < 64 || el > 1024 || (el & 15) != 0) { return TG_ERR_PROTO; }
  cpy(A_W2, sp_off(sp), el);
  let r = kdf(); if (r < 0) { return r; }
  r = ige(0, (A_KEY << 32) | A_IV, sp_mk(A_W2, el), A_W2); if (r < 0) { return r; }
  let dend = A_W2 + el;
  let p0 = A_W2 + 20;
  if (ld32le(p0) != 0xb5890dba) { return TG_ERR_PROTO; }
  if (ceq(p0 + 4, A_NONCE, 16) == 0 || ceq(p0 + 20, A_SN, 16) == 0) { return TG_ERR_NONCE; }
  let g = ld32le(p0 + 36);
  if (g_ok(g) == 0) { return TG_ERR_DH; }
  let ps = tl_bytes_span(p0 + 40, dend); if (ps < 0) { return TG_ERR_TL; }
  if (sp_len(ps) != 256) { return TG_ERR_DH; }
  cd2mem(A_P, DH_PRIME.off, 256);
  if (ceq(sp_off(ps), A_P, 256) == 0) { return TG_ERR_DH; }
  let gao = p0 + 40 + tl_total(256);
  let gs = tl_bytes_span(gao, dend); if (gs < 0) { return TG_ERR_TL; }
  let gl = sp_len(gs);
  if (gl < 1 || gl > 256) { return TG_ERR_DH; }
  zero(A_GA, 256); cpy(A_GA + 256 - gl, sp_off(gs), gl);
  let to = gao + tl_total(gl);
  if (to + 4 > dend) { return TG_ERR_TL; }
  let stime = ld32le(to);
  let inner_len = to + 4 - p0;
  r = sha1(p0, inner_len, A_H, 0); if (r < 0) { return r; }
  if (ceq(A_H, A_W2, 20) == 0) { return TG_ERR_HASH; }
  if (dh_range_ok(A_GA) == 0) { return TG_ERR_DH; }
  set_time_offset(stime);
  mem[A_G] = g;
  r = rand(A_B, 256, 0, 0); if (r < 0) { return r; }
  r = modexp(sp_mk(A_G, 1), sp_mk(A_B, 256), sp_mk(A_P, 256), A_GB); if (r < 0) { return r; }
  r = modexp(sp_mk(A_GA, 256), sp_mk(A_B, 256), sp_mk(A_P, 256), A_GAB); if (r < 0) { return r; }
  if (dh_range_ok(A_GB) == 0) { return TG_ERR_DH; }
  if (dh_range_ok(A_GAB) == 0) { return TG_ERR_DH; }
  // client_DH_inner_data
  let off = A_W;
  st32le(off, 0x6643b654); off += 4;
  cpy(off, A_NONCE, 16); off += 16;
  cpy(off, A_SN, 16); off += 16;
  st64le(off, 0); off += 8;
  off += tlw_bytes(off, A_GB, 256);
  let clen = off - A_W;
  r = sha1(A_W, clen, A_W2, 0); if (r < 0) { return r; }
  cpy(A_W2 + 20, A_W, clen);
  let tot = (20 + clen + 15) & -16;
  r = rand(A_W2 + 20 + clen, tot - 20 - clen, 0, 0); if (r < 0) { return r; }
  r = kdf(); if (r < 0) { return r; }
  r = ige(1, (A_KEY << 32) | A_IV, sp_mk(A_W2, tot), A_W2); if (r < 0) { return r; }
  off = A_W;
  st32le(off, 0xf5045f1f); off += 4;
  cpy(off, A_NONCE, 16); off += 16;
  cpy(off, A_SN, 16); off += 16;
  off += tlw_bytes(off, A_W2, tot);
  return send_plain(off - A_W);
}

// step 4: dh_gen_ok -> verify new_nonce_hash1, derive auth_key_id and the initial server salt
// Clear every secret the exchange touched: new_nonce, b, g^ab, the temp AES key/iv, the RSA_PAD temp_key and every buffer that held
// p_q_inner_data / the temp_key_xor block / hashes. keep_key = 1 keeps auth_key, key id and salt (success path); runs on EVERY exit.
func wipe(keep_key) {
  zero(A_NN, 32); zero(A_B, 256); zero(A_GAB, 256); zero(A_GB, 256); zero(A_KEY, 32); zero(A_IV, 32); zero(A_TMPKEY, 32);
  zero(A_HH, 96); zero(A_H, 32); zero(A_W, 1024); zero(A_W2, 1024); zero(A_W3, 1024); zero(A_W4, 1024);
  zero(A_ENC, 256); zero(A_ENC2, 256); zero(A_DIFF, 256);
  if (keep_key == 0) { zero(A_AKEY, 256); zero(A_AKID, 8); zero(A_SALT, 8); }
  return 0;
}

func step4() {
  let l = recv_plain(); if (l < 0) { return l; }
  if (l < 52) { return TG_ERR_PROTO; }
  let ctor = ld32le(A_RX + 20);
  if (ceq(A_RX + 24, A_NONCE, 16) == 0 || ceq(A_RX + 40, A_SN, 16) == 0) { return TG_ERR_NONCE; }
  if (ctor == 0x46dc1fb9 || ctor == 0xa69dae02) { return TG_ERR_DH; }
  if (ctor != 0x3bcbf734) { return TG_ERR_PROTO; }
  cpy(A_AKEY, A_GAB, 256);
  let r = sha1(A_AKEY, 256, A_H, 0); if (r < 0) { return r; }
  cpy(A_AKID, A_H + 12, 8);
  cpy(A_W, A_NN, 32); mem[A_W + 32] = 1; cpy(A_W + 33, A_H, 8);
  r = sha1(A_W, 41, A_HH, 0); if (r < 0) { return r; }
  if (ceq(A_HH + 4, A_RX + 56, 16) == 0) { return TG_ERR_HASH; }
  let i = 0;
  while (i < 8) { mem[A_SALT + i] = mem[A_NN + i] ^ mem[A_SN + i]; i += 1; }
  wipe(1);
  return 0;
}

// full unauthenticated key exchange over a fresh intermediate-transport TCP connection (kept open on success)
export func auth_exchange(host_span, port, z, z2) {
  let r = tp_connect(host_span, port, TMO, 0); if (r < 0) { wipe(0); return r; }
  r = step1(); if (r < 0) { net_close(); wipe(0); return r; }
  r = step2(); if (r < 0) { net_close(); wipe(0); return r; }
  r = step3(); if (r < 0) { net_close(); wipe(0); return r; }
  r = step4(); if (r < 0) { net_close(); wipe(0); return r; }
  return 0;
}
// out: auth_key(256) | auth_key_id(8) | server_salt(8) | time_offset(8)
export func auth_out(out, z, z2, z3) {
  cpy(out, A_AKEY, 256); cpy(out + 256, A_AKID, 8); cpy(out + 264, A_SALT, 8); st64le(out + 272, time_offset());
  return 280;
}
