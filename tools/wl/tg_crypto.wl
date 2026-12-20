module tg_crypto;
cap FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 export;
region io "tgm.io" 1 u8 67108864 export;
region aux "tgm.aux" 2 u8 4096 export;

ffi f_sha1 "libcrypto.so.3" "SHA1" (ro, i, mut) -> i64;
ffi f_sha256 "libcrypto.so.3" "SHA256" (ro, i, mut) -> i64;
ffi f_sha512 "libcrypto.so.3" "SHA512" (ro, i, mut) -> i64;
ffi f_evp_sha512 "libcrypto.so.3" "EVP_sha512" () -> i64;
ffi f_hmac_new "libcrypto.so.3" "HMAC_CTX_new" () -> i64;
ffi f_hmac_init "libcrypto.so.3" "HMAC_Init_ex" (i, ro, i, i, i) -> i32;
ffi f_hmac_update "libcrypto.so.3" "HMAC_Update" (i, ro, i) -> i32;
ffi f_hmac_final "libcrypto.so.3" "HMAC_Final" (i, mut, mut) -> i32;
ffi f_hmac_free "libcrypto.so.3" "HMAC_CTX_free" (i) -> void;
ffi f_cctx_new "libcrypto.so.3" "EVP_CIPHER_CTX_new" () -> i64;
ffi f_cctx_free "libcrypto.so.3" "EVP_CIPHER_CTX_free" (i) -> void;
ffi f_cctx_pad "libcrypto.so.3" "EVP_CIPHER_CTX_set_padding" (i, i) -> i32;
ffi f_aes256ecb "libcrypto.so.3" "EVP_aes_256_ecb" () -> i64;
ffi f_enc_init "libcrypto.so.3" "EVP_EncryptInit_ex" (i, i, i, ro, ro) -> i32;
ffi f_dec_init "libcrypto.so.3" "EVP_DecryptInit_ex" (i, i, i, ro, ro) -> i32;
ffi f_enc_update "libcrypto.so.3" "EVP_EncryptUpdate" (i, mut, mut, ro, i) -> i32;
ffi f_dec_update "libcrypto.so.3" "EVP_DecryptUpdate" (i, mut, mut, ro, i) -> i32;
ffi f_rand "libcrypto.so.3" "RAND_bytes" (mut, i) -> i32;
ffi f_cleanse "libcrypto.so.3" "OPENSSL_cleanse" (mut, i) -> void;
ffi f_bnctx_new "libcrypto.so.3" "BN_CTX_new" () -> i64;
ffi f_bnctx_free "libcrypto.so.3" "BN_CTX_free" (i) -> void;
ffi f_bn_new "libcrypto.so.3" "BN_new" () -> i64;
ffi f_bn_free "libcrypto.so.3" "BN_clear_free" (i) -> void;
ffi f_bn_bin2bn "libcrypto.so.3" "BN_bin2bn" (ro, i, i) -> i64;
ffi f_bn_bn2binpad "libcrypto.so.3" "BN_bn2binpad" (i, mut, i) -> i32;
ffi f_bn_setw "libcrypto.so.3" "BN_set_word" (i, i) -> i32;
ffi f_bn_addw "libcrypto.so.3" "BN_add_word" (i, i) -> i32;
ffi f_bn_modexp "libcrypto.so.3" "BN_mod_exp" (i, i, i, i, i) -> i32;
ffi f_bn_setflags "libcrypto.so.3" "BN_set_flags" (i, i) -> void;
ffi f_bn_gcd "libcrypto.so.3" "BN_gcd" (i, i, i, i) -> i32;
ffi f_bn_msqr "libcrypto.so.3" "BN_mod_sqr" (i, i, i, i) -> i32;
ffi f_bn_mmul "libcrypto.so.3" "BN_mod_mul" (i, i, i, i, i) -> i32;
ffi f_bn_madd "libcrypto.so.3" "BN_mod_add" (i, i, i, i, i) -> i32;
ffi f_bn_msub "libcrypto.so.3" "BN_mod_sub" (i, i, i, i, i) -> i32;
ffi f_bn_nnmod "libcrypto.so.3" "BN_nnmod" (i, i, i, i) -> i32;
ffi f_bn_cmp "libcrypto.so.3" "BN_cmp" (i, i) -> i32;
ffi f_bn_isone "libcrypto.so.3" "BN_is_one" (i) -> i32;
ffi f_bn_bit "libcrypto.so.3" "BN_is_bit_set" (i, i) -> i32;
ffi f_bn_div "libcrypto.so.3" "BN_div" (i, i, i, i, i) -> i32;
ffi f_bn_sub "libcrypto.so.3" "BN_sub" (i, i, i) -> i32;
ffi f_bn_add "libcrypto.so.3" "BN_add" (i, i, i) -> i32;
ffi f_bn_mul "libcrypto.so.3" "BN_mul" (i, i, i, i) -> i32;
ffi f_bn_bits "libcrypto.so.3" "BN_num_bits" (i) -> i32;
include "prelude.wl";

// ---- scratch map (docs/MODULE_ABI.md): mem[0x0000..0x1FFF] reserved for crypto scratch; callers use >= 0x2000 ----
const S_PC = 0x100;   // IGE previous ciphertext (16)
const S_PM = 0x110;   // IGE previous plaintext (16)
const S_M = 0x120;    // current input block (16)
const S_T = 0x130;    // temp block (16)
const S_HM = 0x200;   // hmac/pbkdf2 scratch

export func init() {
  region_new(mem, 0x10000);
  region_new(io, 0x10000);
  region_new(aux, 4096);
  return 0;
}
export func ensure(n) { return ensure_mem(n); }
export func zero_keys() {
  if (region_len(mem) >= 0x2000) { zero(0, 0x2000); }
  let il_ = region_len(io); let al_ = region_len(aux);
  if (il_ > 0) { f_cleanse(@io(0, il_), il_); }
  if (al_ > 0) { f_cleanse(@aux(0, al_), al_); }
  return 0;
}
func st64le_aux(o, v) { let i = 0; while (i < 8) { aux[o + i] = (v >> (i * 8)) & 255; i += 1; } return 0; }

export func sha1(in_off, in_len, out_off, z) {
  if (range_ok(in_off, in_len) == 0 || range_ok(out_off, 20) == 0) { return TG_ERR_BOUNDS; }
  let r = f_sha1(@mem(in_off, in_len), in_len, @io(0, 20));
  io2mem(out_off, 0, 20); zio(0, 20);
  return 20;
}
export func sha256(in_off, in_len, out_off, z) {
  if (range_ok(in_off, in_len) == 0 || range_ok(out_off, 32) == 0) { return TG_ERR_BOUNDS; }
  let r = f_sha256(@mem(in_off, in_len), in_len, @io(0, 32));
  io2mem(out_off, 0, 32); zio(0, 32);
  return 32;
}
export func sha512(in_off, in_len, out_off, z) {
  if (range_ok(in_off, in_len) == 0 || range_ok(out_off, 64) == 0) { return TG_ERR_BOUNDS; }
  let r = f_sha512(@mem(in_off, in_len), in_len, @io(0, 64));
  io2mem(out_off, 0, 64); zio(0, 64);
  return 64;
}
export func rand(out_off, n, z, z2) {
  if (n < 0 || n > 65536) { return TG_ERR_ARG; }
  if (range_ok(out_off, n) == 0) { return TG_ERR_BOUNDS; }
  if (n == 0) { return 0; }
  if (ensure_io(n) < 0) { return TG_ERR_NOMEM; }
  let rc = f_rand(@io(0, n), n);
  if (rc != 1) { return TG_ERR_RAND; }
  io2mem(out_off, 0, n); zio(0, n);
  return n;
}

// HMAC-SHA512(key, data) -> 64 bytes at out_off (used by PBKDF2 for the 2FA SRP password hash).
export func hmac_sha512(key_span, data_span, out_off, z) {
  let ko = sp_off(key_span); let kl = sp_len(key_span);
  let dof = sp_off(data_span); let dl = sp_len(data_span);
  if (range_ok(ko, kl) == 0 || range_ok(dof, dl) == 0 || range_ok(out_off, 64) == 0) { return TG_ERR_BOUNDS; }
  let md = f_evp_sha512();
  let ctx = f_hmac_new();
  if (ctx == 0) { return TG_ERR_CRYPTO; }
  let rc = f_hmac_init(ctx, @mem(ko, kl), kl, md, 0);
  if (rc != 1) { f_hmac_free(ctx); return TG_ERR_CRYPTO; }
  rc = f_hmac_update(ctx, @mem(dof, dl), dl);
  if (rc != 1) { f_hmac_free(ctx); return TG_ERR_CRYPTO; }
  st64le_aux(0, 64);
  rc = f_hmac_final(ctx, @io(0, 64), @aux(0, 4));
  f_hmac_free(ctx);
  if (rc != 1) { zio(0, 64); return TG_ERR_CRYPTO; }
  zaux(0, 16); io2mem(out_off, 0, 64); zio(0, 64);
  return 64;
}

// PBKDF2-HMAC-SHA512, 64-byte output (one block), as Telegram's password KDF (salt, iterations) requires.
// pw_span/salt_span in mem; out_off 64 bytes. iter >= 1.
export func pbkdf2_sha512(pw_span, salt_span, iter, out_off) {
  let po = sp_off(pw_span); let pl = sp_len(pw_span);
  let so = sp_off(salt_span); let sl = sp_len(salt_span);
  if (range_ok(po, pl) == 0 || range_ok(so, sl) == 0 || range_ok(out_off, 64) == 0) { return TG_ERR_BOUNDS; }
  if (iter < 1 || iter > 10000000 || sl > 1024) { return TG_ERR_ARG; }
  let u = S_HM;            // U_i (64)
  let acc = S_HM + 64;     // T (64)
  let blk = S_HM + 128;    // salt || INT(1) (<= 1028)
  cpy(blk, so, sl);
  mem[blk + sl] = 0; mem[blk + sl + 1] = 0; mem[blk + sl + 2] = 0; mem[blk + sl + 3] = 1;
  let r = hmac_sha512(sp_mk(po, pl), sp_mk(blk, sl + 4), u, 0);
  if (r < 0) { return r; }
  cpy(acc, u, 64);
  let i = 1;
  while (i < iter) {
    r = hmac_sha512(sp_mk(po, pl), sp_mk(u, 64), u, 0);
    if (r < 0) { zero(S_HM, 1300); return r; }
    let j = 0;
    while (j < 64) { mem[acc + j] = mem[acc + j] ^ mem[u + j]; j += 1; }
    i += 1;
  }
  cpy(out_off, acc, 64);
  zero(S_HM, 1300);
  return 64;
}

func ecb_block(ctx, enc, src, dst) {
  let rc = 0;
  if (enc == 1) { rc = f_enc_update(ctx, @io(0, 16), @aux(0, 4), @mem(src, 16), 16); }
  else { rc = f_dec_update(ctx, @io(0, 16), @aux(0, 4), @mem(src, 16), 16); }
  if (rc != 1) { return TG_ERR_CRYPTO; }
  io2mem(dst, 0, 16);
  return 0;
}

// AES-256-IGE (MTProto). mode 1 = encrypt, 0 = decrypt. keyiv = (key_off << 32) | iv_off (key 32 B, iv 32 B:
// iv[0..16] = previous ciphertext c0, iv[16..32] = previous plaintext m0). in_len must be a multiple of 16.
// out_off may equal the input offset.
export func ige(mode, keyiv, in_span, out_off) {
  let ko = sp_off(keyiv); let vo = sp_len(keyiv);
  let ino = sp_off(in_span); let inl = sp_len(in_span);
  if (range_ok(ko, 32) == 0 || range_ok(vo, 32) == 0 || range_ok(ino, inl) == 0 || range_ok(out_off, inl) == 0) { return TG_ERR_BOUNDS; }
  if (inl <= 0 || (inl & 15) != 0) { return TG_ERR_ARG; }
  let ctx = f_cctx_new();
  if (ctx == 0) { return TG_ERR_CRYPTO; }
  let rc = 0;
  if (mode == 1) { rc = f_enc_init(ctx, f_aes256ecb(), 0, @mem(ko, 32), @mem(S_T, 16)); }
  else { rc = f_dec_init(ctx, f_aes256ecb(), 0, @mem(ko, 32), @mem(S_T, 16)); }
  if (rc != 1) { f_cctx_free(ctx); return TG_ERR_CRYPTO; }
  f_cctx_pad(ctx, 0);
  cpy(S_PC, vo, 16);
  cpy(S_PM, vo + 16, 16);
  let p = 0;
  while (p < inl) {
    cpy(S_M, ino + p, 16);
    let j = 0;
    if (mode == 1) {
      while (j < 16) { mem[S_T + j] = mem[S_M + j] ^ mem[S_PC + j]; j += 1; }
      rc = ecb_block(ctx, 1, S_T, S_T);
      if (rc < 0) { f_cctx_free(ctx); zero(S_PC, 0x40); return rc; }
      j = 0;
      while (j < 16) { mem[S_T + j] = mem[S_T + j] ^ mem[S_PM + j]; j += 1; }
      cpy(out_off + p, S_T, 16);
      cpy(S_PM, S_M, 16);
      cpy(S_PC, S_T, 16);
    } else {
      while (j < 16) { mem[S_T + j] = mem[S_M + j] ^ mem[S_PM + j]; j += 1; }
      rc = ecb_block(ctx, 0, S_T, S_T);
      if (rc < 0) { f_cctx_free(ctx); zero(S_PC, 0x40); return rc; }
      j = 0;
      while (j < 16) { mem[S_T + j] = mem[S_T + j] ^ mem[S_PC + j]; j += 1; }
      cpy(out_off + p, S_T, 16);
      cpy(S_PC, S_M, 16);
      cpy(S_PM, S_T, 16);
    }
    p += 16;
  }
  f_cctx_free(ctx);
  zero(S_PC, 0x40); zio(0, 16); zaux(0, 16);
  return inl;
}

// ---- big-endian BN helpers (all values are big-endian byte strings in mem) ----

// out = base^exp mod m ; result is left-padded with zeros to len(m) bytes at out_off. Returns len(m).
export func modexp(base_span, exp_span, mod_span, out_off) {
  let bo = sp_off(base_span); let bl = sp_len(base_span);
  let eo = sp_off(exp_span); let el = sp_len(exp_span);
  let mo = sp_off(mod_span); let ml = sp_len(mod_span);
  if (range_ok(bo, bl) == 0 || range_ok(eo, el) == 0 || range_ok(mo, ml) == 0 || range_ok(out_off, ml) == 0) { return TG_ERR_BOUNDS; }
  if (bl <= 0 || el <= 0 || ml <= 0 || ml > 4096 || bl > 4096 || el > 4096) { return TG_ERR_ARG; }
  if (ensure_io(ml + 16) < 0) { return TG_ERR_NOMEM; }
  let ctx = f_bnctx_new();
  let b = f_bn_bin2bn(@mem(bo, bl), bl, 0);
  let e = f_bn_bin2bn(@mem(eo, el), el, 0);
  let m = f_bn_bin2bn(@mem(mo, ml), ml, 0);
  let r = f_bn_new();
  let rc = 0;
  if (ctx == 0 || b == 0 || e == 0 || m == 0 || r == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == 0) {
    f_bn_setflags(e, 4);                 // BN_FLG_CONSTTIME on the exponent: BN_mod_exp takes the constant-time Montgomery path (secret b, SRP a/x)
    let x = f_bn_modexp(r, b, e, m, ctx);
    if (x != 1) { rc = TG_ERR_CRYPTO; }
  }
  if (rc == 0) {
    let y = f_bn_bn2binpad(r, @io(0, ml), ml);
    if (y != ml) { rc = TG_ERR_CRYPTO; }
  }
  if (rc == 0) { io2mem(out_off, 0, ml); rc = ml; }
  zio(0, ml);
  if (b != 0) { f_bn_free(b); }
  if (e != 0) { f_bn_free(e); }
  if (m != 0) { f_bn_free(m); }
  if (r != 0) { f_bn_free(r); }
  if (ctx != 0) { f_bnctx_free(ctx); }
  return rc;
}

// out = (a * b) mod m, all left-padded to len(m); returns len(m).
export func modmul(a_span, b_span, mod_span, out_off) {
  let ao = sp_off(a_span); let al = sp_len(a_span);
  let bo = sp_off(b_span); let bl = sp_len(b_span);
  let mo = sp_off(mod_span); let ml = sp_len(mod_span);
  if (range_ok(ao, al) == 0 || range_ok(bo, bl) == 0 || range_ok(mo, ml) == 0 || range_ok(out_off, ml) == 0) { return TG_ERR_BOUNDS; }
  if (al <= 0 || bl <= 0 || ml <= 0 || ml > 4096 || al > 4096 || bl > 4096) { return TG_ERR_ARG; }
  if (ensure_io(ml + 16) < 0) { return TG_ERR_NOMEM; }
  let ctx = f_bnctx_new();
  let a = f_bn_bin2bn(@mem(ao, al), al, 0);
  let b = f_bn_bin2bn(@mem(bo, bl), bl, 0);
  let m = f_bn_bin2bn(@mem(mo, ml), ml, 0);
  let r = f_bn_new();
  let rc = 0;
  if (ctx == 0 || a == 0 || b == 0 || m == 0 || r == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == 0) { let x = f_bn_mmul(r, a, b, m, ctx); if (x != 1) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { let y = f_bn_bn2binpad(r, @io(0, ml), ml); if (y != ml) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { io2mem(out_off, 0, ml); rc = ml; }
  zio(0, ml);
  if (a != 0) { f_bn_free(a); }
  if (b != 0) { f_bn_free(b); }
  if (m != 0) { f_bn_free(m); }
  if (r != 0) { f_bn_free(r); }
  if (ctx != 0) { f_bnctx_free(ctx); }
  return rc;
}

// out = (a - b) mod m (non-negative), padded to len(m); returns len(m).
export func modsub(a_span, b_span, mod_span, out_off) {
  let ao = sp_off(a_span); let al = sp_len(a_span);
  let bo = sp_off(b_span); let bl = sp_len(b_span);
  let mo = sp_off(mod_span); let ml = sp_len(mod_span);
  if (range_ok(ao, al) == 0 || range_ok(bo, bl) == 0 || range_ok(mo, ml) == 0 || range_ok(out_off, ml) == 0) { return TG_ERR_BOUNDS; }
  if (al <= 0 || bl <= 0 || ml <= 0 || ml > 4096 || al > 4096 || bl > 4096) { return TG_ERR_ARG; }
  if (ensure_io(ml + 16) < 0) { return TG_ERR_NOMEM; }
  let ctx = f_bnctx_new();
  let a = f_bn_bin2bn(@mem(ao, al), al, 0);
  let b = f_bn_bin2bn(@mem(bo, bl), bl, 0);
  let m = f_bn_bin2bn(@mem(mo, ml), ml, 0);
  let r = f_bn_new();
  let rc = 0;
  if (ctx == 0 || a == 0 || b == 0 || m == 0 || r == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == 0) { let x = f_bn_msub(r, a, b, m, ctx); if (x != 1) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { let y = f_bn_bn2binpad(r, @io(0, ml), ml); if (y != ml) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { io2mem(out_off, 0, ml); rc = ml; }
  zio(0, ml);
  if (a != 0) { f_bn_free(a); }
  if (b != 0) { f_bn_free(b); }
  if (m != 0) { f_bn_free(m); }
  if (r != 0) { f_bn_free(r); }
  if (ctx != 0) { f_bnctx_free(ctx); }
  return rc;
}

// out = (a + b) mod m, padded to len(m); returns len(m).
export func modadd(a_span, b_span, mod_span, out_off) {
  let ao = sp_off(a_span); let al = sp_len(a_span);
  let bo = sp_off(b_span); let bl = sp_len(b_span);
  let mo = sp_off(mod_span); let ml = sp_len(mod_span);
  if (range_ok(ao, al) == 0 || range_ok(bo, bl) == 0 || range_ok(mo, ml) == 0 || range_ok(out_off, ml) == 0) { return TG_ERR_BOUNDS; }
  if (al <= 0 || bl <= 0 || ml <= 0 || ml > 4096 || al > 4096 || bl > 4096) { return TG_ERR_ARG; }
  if (ensure_io(ml + 16) < 0) { return TG_ERR_NOMEM; }
  let ctx = f_bnctx_new();
  let a = f_bn_bin2bn(@mem(ao, al), al, 0);
  let b = f_bn_bin2bn(@mem(bo, bl), bl, 0);
  let m = f_bn_bin2bn(@mem(mo, ml), ml, 0);
  let r = f_bn_new();
  let rc = 0;
  if (ctx == 0 || a == 0 || b == 0 || m == 0 || r == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == 0) { let x = f_bn_madd(r, a, b, m, ctx); if (x != 1) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { let y = f_bn_bn2binpad(r, @io(0, ml), ml); if (y != ml) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { io2mem(out_off, 0, ml); rc = ml; }
  zio(0, ml);
  if (a != 0) { f_bn_free(a); }
  if (b != 0) { f_bn_free(b); }
  if (m != 0) { f_bn_free(m); }
  if (r != 0) { f_bn_free(r); }
  if (ctx != 0) { f_bnctx_free(ctx); }
  return rc;
}

// out = a * b (full product, big-endian, left-padded to out_len); returns out_len or error if it does not fit.
export func bn_mul(a_span, b_span, out_off, out_len) {
  let ao = sp_off(a_span); let al = sp_len(a_span);
  let bo = sp_off(b_span); let bl = sp_len(b_span);
  if (range_ok(ao, al) == 0 || range_ok(bo, bl) == 0 || range_ok(out_off, out_len) == 0) { return TG_ERR_BOUNDS; }
  if (al <= 0 || bl <= 0 || out_len <= 0 || out_len > 4096 || al > 4096 || bl > 4096) { return TG_ERR_ARG; }
  if (ensure_io(out_len + 16) < 0) { return TG_ERR_NOMEM; }
  let ctx = f_bnctx_new();
  let a = f_bn_bin2bn(@mem(ao, al), al, 0);
  let b = f_bn_bin2bn(@mem(bo, bl), bl, 0);
  let r = f_bn_new();
  let rc = 0;
  if (ctx == 0 || a == 0 || b == 0 || r == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == 0) { let x = f_bn_mul(r, a, b, ctx); if (x != 1) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { let y = f_bn_bn2binpad(r, @io(0, out_len), out_len); if (y != out_len) { rc = TG_ERR_TOO_BIG; } }
  if (rc == 0) { io2mem(out_off, 0, out_len); rc = out_len; }
  zio(0, out_len);
  if (a != 0) { f_bn_free(a); }
  if (b != 0) { f_bn_free(b); }
  if (r != 0) { f_bn_free(r); }
  if (ctx != 0) { f_bnctx_free(ctx); }
  return rc;
}

// out = a - b (a >= b required, big-endian), padded to out_len. Returns out_len, TG_ERR_ARG when a < b.
export func bn_sub(a_span, b_span, out_off, out_len) {
  let ao = sp_off(a_span); let al = sp_len(a_span);
  let bo = sp_off(b_span); let bl = sp_len(b_span);
  if (range_ok(ao, al) == 0 || range_ok(bo, bl) == 0 || range_ok(out_off, out_len) == 0) { return TG_ERR_BOUNDS; }
  if (al <= 0 || bl <= 0 || out_len <= 0 || out_len > 4096 || al > 4096 || bl > 4096) { return TG_ERR_ARG; }
  if (ensure_io(out_len + 16) < 0) { return TG_ERR_NOMEM; }
  let a = f_bn_bin2bn(@mem(ao, al), al, 0);
  let b = f_bn_bin2bn(@mem(bo, bl), bl, 0);
  let r = f_bn_new();
  let rc = 0;
  if (a == 0 || b == 0 || r == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == 0) { if (f_bn_cmp(a, b) < 0) { rc = TG_ERR_ARG; } }
  if (rc == 0) { let x = f_bn_sub(r, a, b); if (x != 1) { rc = TG_ERR_CRYPTO; } }
  if (rc == 0) { let y = f_bn_bn2binpad(r, @io(0, out_len), out_len); if (y != out_len) { rc = TG_ERR_TOO_BIG; } }
  if (rc == 0) { io2mem(out_off, 0, out_len); rc = out_len; }
  zio(0, out_len);
  if (a != 0) { f_bn_free(a); }
  if (b != 0) { f_bn_free(b); }
  if (r != 0) { f_bn_free(r); }
  return rc;
}

// Compare two big-endian unsigned integers (any lengths, leading zeros allowed): -1, 0, 1.
export func be_cmp(a_span, b_span, z, z2) {
  let ao = sp_off(a_span); let al = sp_len(a_span);
  let bo = sp_off(b_span); let bl = sp_len(b_span);
  if (range_ok(ao, al) == 0 || range_ok(bo, bl) == 0) { return TG_ERR_BOUNDS; }
  while (al > 0 && mem[ao] == 0) { ao += 1; al -= 1; }
  while (bl > 0 && mem[bo] == 0) { bo += 1; bl -= 1; }
  if (al < bl) { return -1; }
  if (al > bl) { return 1; }
  let i = 0;
  while (i < al) {
    if (mem[ao + i] < mem[bo + i]) { return -1; }
    if (mem[ao + i] > mem[bo + i]) { return 1; }
    i += 1;
  }
  return 0;
}

// Pollard-rho factorisation of pq (big-endian, <= 8 bytes). Writes p then q (p < q), each 8 bytes big-endian,
// at out_off. Returns 16, or TG_ERR_AUTH when no factor is found within the iteration budget.
export func pq_factor(pq_off, pq_len, out_off, z) {
  if (range_ok(pq_off, pq_len) == 0 || range_ok(out_off, 16) == 0) { return TG_ERR_BOUNDS; }
  if (pq_len < 1 || pq_len > 8) { return TG_ERR_ARG; }
  if (ensure_io(32) < 0) { return TG_ERR_NOMEM; }
  let ctx = f_bnctx_new();
  let n = f_bn_bin2bn(@mem(pq_off, pq_len), pq_len, 0);
  let x = f_bn_new(); let y = f_bn_new(); let t = f_bn_new(); let d = f_bn_new();
  let df = f_bn_new(); let q = f_bn_new(); let rm = f_bn_new();
  let rc = TG_ERR_AUTH;
  if (ctx == 0 || n == 0 || x == 0 || y == 0 || t == 0 || d == 0 || df == 0 || q == 0 || rm == 0) { rc = TG_ERR_CRYPTO; }
  if (rc == TG_ERR_AUTH) {
    let found = 0;
    if (f_bn_bit(n, 0) == 0) { f_bn_setw(d, 2); found = 1; }
    let c = 1; let budget = 2097152;
    while (found == 0 && budget > 0 && c < 4096) {
      f_bn_setw(x, 2); f_bn_setw(y, 2);
      let it = 0;
      while (budget > 0 && found == 0) {
        f_bn_msqr(t, x, n, ctx); f_bn_addw(t, c); f_bn_nnmod(x, t, n, ctx);
        f_bn_msqr(t, y, n, ctx); f_bn_addw(t, c); f_bn_nnmod(y, t, n, ctx);
        f_bn_msqr(t, y, n, ctx); f_bn_addw(t, c); f_bn_nnmod(y, t, n, ctx);
        f_bn_msub(df, x, y, n, ctx);
        f_bn_gcd(d, df, n, ctx);
        if (f_bn_isone(d) == 0) { found = 1; }
        budget -= 1; it += 1;
      }
      if (found == 1 && f_bn_cmp(d, n) == 0) { found = 0; }
      c += 1;
    }
    if (found == 1) {
      f_bn_div(q, rm, n, d, ctx);
      if (f_bn_cmp(d, q) > 0) { let sw = d; d = q; q = sw; }
      let r1 = f_bn_bn2binpad(d, @io(0, 8), 8);
      let r2 = f_bn_bn2binpad(q, @io(8, 8), 8);
      if (r1 == 8 && r2 == 8) { io2mem(out_off, 0, 16); rc = 16; } else { rc = TG_ERR_CRYPTO; }
      zio(0, 16);
    }
  }
  if (n != 0) { f_bn_free(n); } if (x != 0) { f_bn_free(x); } if (y != 0) { f_bn_free(y); } if (t != 0) { f_bn_free(t); }
  if (d != 0) { f_bn_free(d); } if (df != 0) { f_bn_free(df); } if (q != 0) { f_bn_free(q); } if (rm != 0) { f_bn_free(rm); }
  if (ctx != 0) { f_bnctx_free(ctx); }
  return rc;
}
