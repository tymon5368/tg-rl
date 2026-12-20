// shared helpers (textually included into each module). Regions mem/io/aux must be declared by the including module.
// Telegram (tg-rl) status codes: 0 / positive = ok, negative = error.
const TG_OK = 0;
const TG_ERR_ARG = -1;
const TG_ERR_BOUNDS = -2;
const TG_ERR_CRYPTO = -3;
const TG_ERR_AUTH = -4;
const TG_ERR_RAND = -5;
const TG_ERR_ZLIB = -6;
const TG_ERR_TOO_BIG = -7;
const TG_ERR_PROTO = -8;
const TG_ERR_STATE = -9;
const TG_ERR_NET = -10;
const TG_ERR_TIMEOUT = -11;
const TG_ERR_TL = -12;
const TG_ERR_NOMEM = -13;
const TG_ERR_SERVER = -14;
const TG_ERR_NONCE = -15;
const TG_ERR_FINGERPRINT = -16;
const TG_ERR_DH = -17;
const TG_ERR_HASH = -18;
const TG_ERR_TRUNC = -19;
const TG_ERR_RPC = -20;
const TG_ERR_SEQ = -21;
const TG_ERR_UTF8 = -22;
const TG_ERR_UNSUPPORTED = -23;

func sp_off(s) { return s >> 32; }
func sp_len(s) { return s & 0xFFFFFFFF; }
func sp_mk(o, l) { return (o << 32) | l; }

func ld16be(o) { return (mem[o] << 8) | mem[o + 1]; }
func ld32be(o) { return (mem[o] << 24) | (mem[o + 1] << 16) | (mem[o + 2] << 8) | mem[o + 3]; }
func ld32le(o) { return mem[o] | (mem[o + 1] << 8) | (mem[o + 2] << 16) | (mem[o + 3] << 24); }
func ld64le(o) { return ld32le(o) | (ld32le(o + 4) << 32); }
func ld64be(o) { return (ld32be(o) << 32) | ld32be(o + 4); }
func st16be(o, v) { mem[o] = (v >> 8) & 255; mem[o + 1] = v & 255; return 0; }
func st32be(o, v) { mem[o] = (v >> 24) & 255; mem[o + 1] = (v >> 16) & 255; mem[o + 2] = (v >> 8) & 255; mem[o + 3] = v & 255; return 0; }
func st32le(o, v) { mem[o] = v & 255; mem[o + 1] = (v >> 8) & 255; mem[o + 2] = (v >> 16) & 255; mem[o + 3] = (v >> 24) & 255; return 0; }
func st64le(o, v) { st32le(o, v & 0xFFFFFFFF); st32le(o + 4, (v >> 32) & 0xFFFFFFFF); return 0; }
func st64be(o, v) { st32be(o, (v >> 32) & 0xFFFFFFFF); st32be(o + 4, v & 0xFFFFFFFF); return 0; }

func cpy(dst, src, n) { let i = 0; while (i < n) { mem[dst + i] = mem[src + i]; i += 1; } return 0; }
func cpyr(dst, src, n) { let i = n; while (i > 0) { i -= 1; mem[dst + i] = mem[src + i]; } return 0; }
func zero(off, n) { let i = 0; while (i < n) { mem[off + i] = 0; i += 1; } return 0; }
func ceq(a, b, n) { let i = 0; let d = 0; while (i < n) { d |= mem[a + i] ^ mem[b + i]; i += 1; } return d == 0; }
func io2mem(dst, o, n) { let i = 0; while (i < n) { mem[dst + i] = io[o + i]; i += 1; } return 0; }
func mem2io(o, src, n) { let i = 0; while (i < n) { io[o + i] = mem[src + i]; i += 1; } return 0; }
func aux2mem(dst, o, n) { let i = 0; while (i < n) { mem[dst + i] = aux[o + i]; i += 1; } return 0; }
func mem2aux(o, src, n) { let i = 0; while (i < n) { aux[o + i] = mem[src + i]; i += 1; } return 0; }
func zio(o, n) { let i = 0; while (i < n) { io[o + i] = 0; i += 1; } return 0; }
func zaux(o, n) { let i = 0; while (i < n) { aux[o + i] = 0; i += 1; } return 0; }
// true when [o, o+n) lies inside the mem region (overflow-safe: o and n are checked separately)
func range_ok(o, n) {
  if (o < 0 || n < 0) { return 0; }
  let ml = region_len(mem);
  if (ltu(ml, o)) { return 0; }
  if (ltu(ml - o, n)) { return 0; }
  return 1;
}
func ensure_mem(n) {
  let cur = region_len(mem);
  if (n > 67108864) { return TG_ERR_NOMEM; }
  if (n > cur) { let d = n - cur; region_grow(mem, d); if (region_len(mem) < n) { return TG_ERR_NOMEM; } }
  return 0;
}
func ensure_io(n) {
  let cur = region_len(io);
  if (n > 67108864) { return TG_ERR_NOMEM; }
  if (n > cur) { let d = n - cur; region_grow(io, d); if (region_len(io) < n) { return TG_ERR_NOMEM; } }
  return 0;
}

// ---- TL (Type Language) primitives shared by every module (little-endian wire format) ----
// bytes/string: len < 254 -> 1 length byte, else 0xFE + 3-byte LE length; data zero-padded to a multiple of 4.
func tl_hdr(len) { if (len < 254) { return 1; } return 4; }
func tl_total(len) { return (tl_hdr(len) + len + 3) & -4; }
// write TL bytes at dst from mem[src, len); returns number of bytes written (multiple of 4)
func tlw_bytes(dst, src, len) {
  let h = tl_hdr(len);
  if (h == 1) { mem[dst] = len; } else { mem[dst] = 254; mem[dst + 1] = len & 255; mem[dst + 2] = (len >> 8) & 255; mem[dst + 3] = (len >> 16) & 255; }
  cpy(dst + h, src, len);
  let tot = tl_total(len);
  let i = h + len;
  while (i < tot) { mem[dst + i] = 0; i += 1; }
  return tot;
}
// read TL bytes header at off (bounded by end): returns span (data_off << 32 | len) or TG_ERR_TL (<0)
func tl_bytes_span(off, end) {
  if (off + 1 > end) { return TG_ERR_TL; }
  let b = mem[off];
  let h = 1; let l = b;
  if (b == 254) {
    if (off + 4 > end) { return TG_ERR_TL; }
    h = 4; l = mem[off + 1] | (mem[off + 2] << 8) | (mem[off + 3] << 16);
  } else if (b > 254) { return TG_ERR_TL; }
  if (off + h + l > end) { return TG_ERR_TL; }
  return sp_mk(off + h, l);
}

