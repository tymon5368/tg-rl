module tg_session;
cap FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
import tg_crypto::rand(4);
import tg_crypto::ige(4);
import tg_crypto::hmac_sha512(4);
ffi c_open "libc.so.6" "open" (ro, i, i) -> i32;
ffi c_close "libc.so.6" "close" (i) -> i32;
ffi c_read "libc.so.6" "read" (i, mut, i) -> i64;
ffi c_write "libc.so.6" "write" (i, ro, i) -> i64;
ffi c_fsync "libc.so.6" "fsync" (i) -> i32;
ffi c_fchmod "libc.so.6" "fchmod" (i, i) -> i32;
ffi c_rename "libc.so.6" "rename" (ro, ro) -> i32;
ffi c_flock "libc.so.6" "flock" (i, i) -> i32;
ffi c_cleanse "libcrypto.so.3" "OPENSSL_cleanse" (mut, i) -> void;
include "prelude.wl";

// Encrypted session file. One file per app + account (the caller picks the path); never shared between processes (flock on <path>.lock).
//   file  = "TGRS" | u32 version | iv(32) | AES-256-IGE(plaintext 8192) | HMAC-SHA512(everything before) (64)   = 8296 bytes, mode 0600
//   key   = 32 random bytes from env TG_SESSION_KEY (64 hex chars, passed in by the caller) or the 0600 file <path>.key (created on first use).
//           The .key file beside the session is an honest limitation: it protects against the session file leaking alone (backups, sync, logs),
//           not against an attacker who reads the whole directory. Set TG_SESSION_KEY (or put the key file elsewhere) for a stronger split.
//   enc/mac keys = HMAC-SHA512(key, "tg-rl session v1") -> 32 | 32
// The plaintext lives at SSP (fixed, shared with tg_client): header(64) | 5 DC key slots x 296 | pad | opaque state blob (4096) at +2048.
// The file is never deleted by this module (AUTH_KEY_DUPLICATED must not destroy the session).

const ERR_LOCKED = -26;
const SSP = 0xE000;
const SS_FD = 0xDB00; const SS_WS = 0xDB08; const SS_OPEN = 0xDB10; const SS_PLEN = 0xDB18; const SS_KEY = 0xDB20; const SS_MAC = 0xDB40; const SS_T = 0xDB60;
const W_PATH = 0; const W_KEYP = 512; const W_TMP = 1024; const W_LOCK = 1536; const W_BUF = 2048; const W_KEY32 = 12000; const W_SCR = 12064;
const FILE_LEN = 8296;
const O_RDONLY = 0; const O_WRONLY = 1; const O_RDWR = 2; const O_CREAT = 64; const O_EXCL = 128; const O_TRUNC = 512; const O_CLOEXEC = 524288; const O_NOFOLLOW = 131072;
const MODE600 = 384;
data S_LBL str "tg-rl session v1";
data S_SUF str ".key.tmp.lock";

func hexv(c) { if (c >= 48 && c <= 57) { return c - 48; } if (c >= 97 && c <= 102) { return c - 87; } if (c >= 65 && c <= 70) { return c - 55; } return -1; }
func wrk(o) { return ld64le(SS_WS) + o; }
func put_suffix(dst, plen, which) { // which 0 ".key" 1 ".tmp" 2 ".lock"
  cpy(dst, wrk(W_PATH), plen);
  let so = which == 0 ? 0 : (which == 1 ? 4 : 8); let sl = which == 2 ? 5 : 4;
  let i = 0; while (i < sl) { mem[dst + plen + i] = cd[S_SUF.off + so + i]; i += 1; }
  mem[dst + plen + sl] = 0;
  return 0;
}
func read_full(fd, off, n) {
  let got = 0;
  while (got < n) {
    let r = c_read(fd, @mem(off + got, n - got), n - got);
    if (r <= 0) { break; }
    got += r;
  }
  return got;
}
func write_full(fd, off, n) {
  let put = 0;
  while (put < n) {
    let r = c_write(fd, @mem(off + put, n - put), n - put);
    if (r <= 0) { return TG_ERR_NET; }
    put += r;
  }
  return 0;
}
func derive_keys() {
  let k = wrk(W_KEY32); let s = wrk(W_SCR);
  let i = 0; while (i < 16) { mem[s + i] = cd[S_LBL.off + i]; i += 1; }
  let r = hmac_sha512(sp_mk(k, 32), sp_mk(s, 16), s + 16, 0); if (r < 0) { return r; }
  cpy(SS_KEY, s + 16, 32); cpy(SS_MAC, s + 48, 32);
  c_cleanse(@mem(s, 96), 96); c_cleanse(@mem(k, 32), 32);
  return 0;
}
func mac_of(buf, n, out) { return hmac_sha512(sp_mk(SS_MAC, 32), sp_mk(buf, n), out, 0); }

// path_span: session path (<= 400 bytes) ; key_span: optional 64-hex key (empty -> key file) ; ws: >= 16 KiB scratch.
// returns 0 = existing session loaded, 1 = new (empty) session, < 0 error (ERR_LOCKED -26, TG_ERR_HASH -18 tampered/wrong key, TG_ERR_AUTH -4 key file missing)
export func ss_open(path_span, key_span, ws, z) {
  if (ld64le(SS_OPEN) == 1) { return TG_ERR_STATE; }
  let po = sp_off(path_span); let pl = sp_len(path_span);
  if (range_ok(po, pl) == 0 || pl < 1 || pl > 400 || range_ok(ws, 16384) == 0) { return TG_ERR_ARG; }
  st64le(SS_WS, ws);
  cpy(wrk(W_PATH), po, pl); mem[wrk(W_PATH) + pl] = 0; st64le(SS_PLEN, pl);
  put_suffix(wrk(W_KEYP), pl, 0); put_suffix(wrk(W_TMP), pl, 1); put_suffix(wrk(W_LOCK), pl, 2);
  // exclusive lock for the lifetime of the open session: a second process on the same session fails fast
  let lfd = c_open(@mem(wrk(W_LOCK), pl + 6), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, MODE600);
  if (lfd < 0) { return TG_ERR_NET; }
  c_fchmod(lfd, MODE600);
  if (c_flock(lfd, 6) != 0) { c_close(lfd); return ERR_LOCKED; }
  st64le(SS_FD, lfd);
  // does the session file exist?
  let sfd = c_open(@mem(wrk(W_PATH), pl + 1), O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0);
  // key
  let have_key = 0;
  let ko = sp_off(key_span); let kl = sp_len(key_span);
  if (kl == 64 && range_ok(ko, 64) != 0) {
    let i = 0; let bad = 0;
    while (i < 32) { let h = hexv(mem[ko + i * 2]); let l = hexv(mem[ko + i * 2 + 1]); if (h < 0 || l < 0) { bad = 1; } mem[wrk(W_KEY32) + i] = h * 16 + l; i += 1; }
    if (bad) { if (sfd >= 0) { c_close(sfd); } c_flock(lfd, 8); c_close(lfd); return TG_ERR_ARG; }
    have_key = 1;
  } else if (kl != 0) { if (sfd >= 0) { c_close(sfd); } c_flock(lfd, 8); c_close(lfd); return TG_ERR_ARG; }
  if (have_key == 0) {
    let kfd = c_open(@mem(wrk(W_KEYP), pl + 5), O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0);
    if (kfd >= 0) {
      let n = read_full(kfd, wrk(W_KEY32), 32); c_close(kfd);
      if (n != 32) { if (sfd >= 0) { c_close(sfd); } c_flock(lfd, 8); c_close(lfd); return TG_ERR_AUTH; }
      have_key = 1;
    } else if (sfd >= 0) {
      c_close(sfd); c_flock(lfd, 8); c_close(lfd); return TG_ERR_AUTH;   // a session without its key: refuse instead of orphaning it
    } else {
      let r = rand(wrk(W_KEY32), 32, 0, 0); if (r < 0) { c_flock(lfd, 8); c_close(lfd); return r; }
      let nfd = c_open(@mem(wrk(W_KEYP), pl + 5), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, MODE600);
      if (nfd < 0) { c_flock(lfd, 8); c_close(lfd); return TG_ERR_NET; }
      c_fchmod(nfd, MODE600);
      let w = write_full(nfd, wrk(W_KEY32), 32); if (w == 0) { c_fsync(nfd); }
      c_close(nfd);
      if (w < 0) { c_flock(lfd, 8); c_close(lfd); return w; }
    }
  }
  let r = derive_keys(); if (r < 0) { if (sfd >= 0) { c_close(sfd); } c_flock(lfd, 8); c_close(lfd); return r; }
  zero(SSP, 8192);
  if (sfd < 0) {
    st32le(SSP, 1); st64le(SS_OPEN, 1);
    return 1;
  }
  let buf = wrk(W_BUF);
  let n = read_full(sfd, buf, FILE_LEN + 1); c_close(sfd);
  if (n != FILE_LEN || mem[buf] != 84 || mem[buf + 1] != 71 || mem[buf + 2] != 82 || mem[buf + 3] != 83 || ld32le(buf + 4) != 1) { c_flock(lfd, 8); c_close(lfd); return TG_ERR_TL; }
  r = mac_of(buf, FILE_LEN - 64, wrk(W_SCR)); if (r < 0) { c_flock(lfd, 8); c_close(lfd); return r; }
  if (ceq(wrk(W_SCR), buf + FILE_LEN - 64, 64) == 0) { c_flock(lfd, 8); c_close(lfd); return TG_ERR_HASH; }
  // decrypt: iv at buf+8, ciphertext at buf+40
  cpy(wrk(W_SCR), SS_KEY, 32); cpy(wrk(W_SCR) + 32, buf + 8, 32);
  r = ige(0, (wrk(W_SCR) << 32) | (wrk(W_SCR) + 32), sp_mk(buf + 40, 8192), SSP); if (r < 0) { c_flock(lfd, 8); c_close(lfd); return r; }
  c_cleanse(@mem(buf, FILE_LEN), FILE_LEN);
  if (ld32le(SSP) != 1) { zero(SSP, 8192); c_flock(lfd, 8); c_close(lfd); return TG_ERR_TL; }
  st64le(SS_OPEN, 1);
  return 0;
}

// atomically persist the plaintext at SSP (temp file in the same directory, fsync, rename; mode 0600)
export func ss_save(z, z1, z2, z3) {
  if (ld64le(SS_OPEN) != 1) { return TG_ERR_STATE; }
  let pl = ld64le(SS_PLEN);
  let buf = wrk(W_BUF);
  mem[buf] = 84; mem[buf + 1] = 71; mem[buf + 2] = 82; mem[buf + 3] = 83; st32le(buf + 4, 1);
  let r = rand(buf + 8, 32, 0, 0); if (r < 0) { return r; }
  cpy(wrk(W_SCR), SS_KEY, 32); cpy(wrk(W_SCR) + 32, buf + 8, 32);
  r = ige(1, (wrk(W_SCR) << 32) | (wrk(W_SCR) + 32), sp_mk(SSP, 8192), buf + 40); if (r < 0) { return r; }
  r = mac_of(buf, FILE_LEN - 64, buf + FILE_LEN - 64); if (r < 0) { return r; }
  c_cleanse(@mem(wrk(W_SCR), 64), 64);
  let fd = c_open(@mem(wrk(W_TMP), pl + 5), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, MODE600);
  if (fd < 0) { return TG_ERR_NET; }
  c_fchmod(fd, MODE600);
  r = write_full(fd, buf, FILE_LEN);
  if (r == 0 && c_fsync(fd) != 0) { r = TG_ERR_NET; }
  c_close(fd);
  if (r < 0) { return r; }
  if (c_rename(@mem(wrk(W_TMP), pl + 5), @mem(wrk(W_PATH), pl + 1)) != 0) { return TG_ERR_NET; }
  return 0;
}
export func ss_close(z, z1, z2, z3) {
  if (ld64le(SS_OPEN) != 1) { return 0; }
  c_cleanse(@mem(SSP, 8192), 8192); c_cleanse(@mem(SS_KEY, 64), 64);
  let lfd = ld64le(SS_FD);
  c_flock(lfd, 8); c_close(lfd);
  st64le(SS_OPEN, 0); st64le(SS_FD, -1);
  return 0;
}
export func ss_ptr(z, z1, z2, z3) { return SSP; }
