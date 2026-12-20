module tg_qr;
cap FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
ffi f_compress2 "libz.so.1" "compress2" (mut, mut, ro, i, i) -> i32;
ffi f_crc32 "libz.so.1" "crc32" (i, ro, i) -> i64;
include "prelude.wl";

// QR code encoder (ISO/IEC 18004), byte mode, error-correction level M, versions 1..10, all 8 masks with the standard penalty score.
// Used for the Telegram QR login (tg://login?token=...). Output: one byte per module (1 = dark) + renderers (terminal half blocks, 1-bit PNG).
// Workspace (caller-provided, >= 16 KiB): matrix | reserved flags | candidate | codewords | scratch | GF tables.

const Q_N = 0xDC00; const Q_WS = 0xDC08; const Q_V = 0xDC10; const Q_MASK = 0xDC18;
const WM = 0; const WR = 4096; const WC = 8192; const WD = 12288; const WT = 12800; const WEXP = 13824; const WLOG = 14336;
// level M per version 1..10: ec_per_block, g1_blocks, g1_data, g2_blocks, g2_data
data QBLK hex "0a0110000010011c00001a012c0000120220000018022b000010041b000012041f0000160226022716032402251a042b012c";
const MAXV = 10;

func ws() { return ld64le(Q_WS); }
func nn() { return ld64le(Q_N); }
func mget(o, x, y) { return mem[ws() + o + y * nn() + x]; }
func mset(o, x, y, v) { mem[ws() + o + y * nn() + x] = v; return 0; }
func blk(v, k) { return cd[QBLK.off + (v - 1) * 5 + k]; }
func dcw(v) { return blk(v, 1) * blk(v, 2) + blk(v, 3) * blk(v, 4); }
func gexp(i) { return mem[ws() + WEXP + i]; }
func glog(x) { return mem[ws() + WLOG + x]; }
func gmul(a, b) { if (a == 0 || b == 0) { return 0; } return gexp(glog(a) + glog(b)); }

func gf_init() {
  let x = 1; let i = 0;
  while (i < 255) { mem[ws() + WEXP + i] = x; mem[ws() + WLOG + x] = i; x = x << 1; if (x >= 256) { x = x ^ 0x11D; } i += 1; }
  i = 255; while (i < 512) { mem[ws() + WEXP + i] = mem[ws() + WEXP + i - 255]; i += 1; }
  return 0;
}
// Reed-Solomon: ec codewords of data[doff..+dlen) into out[0..ecn) ; generator in scratch
func rs_ec(doff, dlen, ecn, out) {
  let g = ws() + WT + 256;           // generator poly coefficients (ecn+1), highest first
  zero(g, ecn + 1); mem[g] = 1;
  let i = 0;
  while (i < ecn) {
    // multiply g by (x - a^i)
    let j = ecn; while (j >= 1) { mem[g + j] = mem[g + j] ^ gmul(mem[g + j - 1], gexp(i)); j -= 1; }
    i += 1;
  }
  zero(out, ecn);
  i = 0;
  while (i < dlen) {
    let f = mem[doff + i] ^ mem[out];
    let j = 0; while (j < ecn - 1) { mem[out + j] = mem[out + j + 1] ^ gmul(mem[g + j + 1], f); j += 1; }
    mem[out + ecn - 1] = gmul(mem[g + ecn], f);
    i += 1;
  }
  return 0;
}

func is_res(x, y) { return mem[ws() + WR + y * nn() + x]; }
func res_rect(x0, y0, w, h) { let y = y0; while (y < y0 + h) { let x = x0; while (x < x0 + w) { if (x >= 0 && y >= 0 && x < nn() && y < nn()) { mem[ws() + WR + y * nn() + x] = 1; } x += 1; } y += 1; } return 0; }
func put(o, x, y, v) { if (x >= 0 && y >= 0 && x < nn() && y < nn()) { mset(o, x, y, v); mem[ws() + WR + y * nn() + x] = 1; } return 0; }
func finder(cx, cy) {   // 7x7 finder + 1-module separator centred at top-left (cx, cy)
  let dy = -1; while (dy <= 7) { let dx = -1; while (dx <= 7) {
    let v = 0;
    if (dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6) { if (dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4)) { v = 1; } }
    put(WM, cx + dx, cy + dy, v); dx += 1; } dy += 1; }
  return 0;
}
func align_at(cx, cy) { let dy = -2; while (dy <= 2) { let dx = -2; while (dx <= 2) {
  let m = dx < 0 ? -dx : dx; let k = dy < 0 ? -dy : dy; let v = 0; if (m == 2 || k == 2 || (m == 0 && k == 0)) { v = 1; }
  put(WM, cx + dx, cy + dy, v); dx += 1; } dy += 1; } return 0; }
func bch_fmt(d) { let r = d << 10; let i = 14; while (i >= 10) { if (((r >> i) & 1) != 0) { r = r ^ (0x537 << (i - 10)); } i -= 1; } return ((d << 10) | r) ^ 0x5412; }
func bch_ver(v) { let r = v << 12; let i = 17; while (i >= 12) { if (((r >> i) & 1) != 0) { r = r ^ (0x1F25 << (i - 12)); } i -= 1; } return (v << 12) | r; }

func build_function(v) {
  let n = nn();
  zero(ws() + WM, 4096); zero(ws() + WR, 4096);
  finder(0, 0); finder(n - 7, 0); finder(0, n - 7);
  // timing
  let i = 8; while (i < n - 8) { put(WM, i, 6, (i + 1) & 1); put(WM, 6, i, (i + 1) & 1); i += 1; }
  // alignment
  if (v >= 2) {
    let count = v / 7 + 2; let t = (n - 13 + count - 2) / (count - 1); let step = (t + 1) & -2;
    let k = 0; while (k < count) {
      let px = k == 0 ? 6 : (n - 7 - step * (count - 1 - k));
      let l = 0; while (l < count) {
        let py = l == 0 ? 6 : (n - 7 - step * (count - 1 - l));
        let skip = 0;
        if (k == 0 && l == 0) { skip = 1; } if (k == 0 && l == count - 1) { skip = 1; } if (k == count - 1 && l == 0) { skip = 1; }
        if (skip == 0) { align_at(px, py); }
        l += 1; }
      k += 1; }
  }
  // reserve format areas + dark module
  res_rect(0, 8, 9, 1); res_rect(8, 0, 1, 9); res_rect(n - 8, 8, 8, 1); res_rect(8, n - 7, 1, 7);
  put(WM, 8, n - 8, 1);
  // version info
  if (v >= 7) {
    let bits = bch_ver(v); let b = 0;
    while (b < 18) { let bit = (bits >> b) & 1; let a = n - 11 + (b % 3); let c = b / 3; put(WM, a, c, bit); put(WM, c, a, bit); b += 1; }
  }
  return 0;
}
func set_format(o, mask) {
  let n = nn(); let f = bch_fmt((0 << 3) | mask);   // level M = 00
  let i = 0;
  while (i < 15) {
    let bit = (f >> i) & 1;
    // around the top-left finder
    if (i < 6) { mset(o, 8, i, bit); } else if (i < 8) { mset(o, 8, i + 1, bit); } else if (i == 8) { mset(o, 7, 8, bit); } else { mset(o, 14 - i, 8, bit); }
    // split copy: top-right row 8 / bottom-left column 8
    if (i < 8) { mset(o, n - 1 - i, 8, bit); } else { mset(o, 8, n - 15 + i, bit); }
    i += 1;
  }
  mset(o, 8, n - 8, 1);
  return 0;
}
func mask_bit(m, x, y) {
  if (m == 0) { return ((x + y) & 1) == 0; }
  if (m == 1) { return (y & 1) == 0; }
  if (m == 2) { return x % 3 == 0; }
  if (m == 3) { return (x + y) % 3 == 0; }
  if (m == 4) { return ((y / 2 + x / 3) & 1) == 0; }
  if (m == 5) { return ((x * y) & 1) + ((x * y) % 3) == 0; }
  if (m == 6) { return ((((x * y) & 1) + ((x * y) % 3)) & 1) == 0; }
  return ((((x + y) & 1) + ((x * y) % 3)) & 1) == 0;
}
// zig-zag placement of the interleaved codewords into the matrix at offset o (before masking), then mask m (-1 = none)
func place(o, total_bits) {
  let n = nn(); let bit = 0; let x = n - 1; let up = 1;
  while (x > 0) {
    if (x == 6) { x -= 1; }
    let k = 0;
    while (k < n) {
      let y = up ? (n - 1 - k) : k;
      let c = 0;
      while (c < 2) {
        let xx = x - c;
        if (is_res(xx, y) == 0) {
          let v = 0;
          if (bit < total_bits) { v = (mem[ws() + WD + (bit >> 3)] >> (7 - (bit & 7))) & 1; }
          mset(o, xx, y, v); bit += 1;
        }
        c += 1;
      }
      k += 1;
    }
    up = up ? 0 : 1; x -= 2;
  }
  return 0;
}
func apply_mask(o, m) {
  let n = nn(); let y = 0;
  while (y < n) { let x = 0; while (x < n) { if (is_res(x, y) == 0 && mask_bit(m, x, y)) { mset(o, x, y, mget(o, x, y) ^ 1); } x += 1; } y += 1; }
  return 0;
}
func penalty(o) {
  let n = nn(); let p = 0;
  // N1 runs (rows, cols)
  let dir = 0;
  while (dir < 2) {
    let a = 0;
    while (a < n) {
      let run = 1; let b = 1; let prev = dir == 0 ? mget(o, 0, a) : mget(o, a, 0);
      while (b < n) {
        let cur = dir == 0 ? mget(o, b, a) : mget(o, a, b);
        if (cur == prev) { run += 1; } else { if (run >= 5) { p += run - 2; } run = 1; prev = cur; }
        b += 1;
      }
      if (run >= 5) { p += run - 2; }
      a += 1;
    }
    dir += 1;
  }
  // N2 2x2 blocks
  let y = 0; while (y < n - 1) { let x = 0; while (x < n - 1) {
    let c = mget(o, x, y);
    if (mget(o, x + 1, y) == c && mget(o, x, y + 1) == c && mget(o, x + 1, y + 1) == c) { p += 3; }
    x += 1; } y += 1; }
  // N3 finder-like patterns 1:1:3:1:1 with 4 light modules on one side
  dir = 0;
  while (dir < 2) {
    let a = 0;
    while (a < n) {
      let b = 0;
      while (b + 11 <= n) {
        let pa = 0; let pb = 0; let i = 0;
        // pattern A: 1 0 1 1 1 0 1 0 0 0 0 ; pattern B: 0 0 0 0 1 0 1 1 1 0 1
        let ok1 = 1; let ok2 = 1;
        while (i < 11) {
          let cur = dir == 0 ? mget(o, b + i, a) : mget(o, a, b + i);
          let wa = i == 0 || i == 2 || i == 3 || i == 4 || i == 6;
          let wb = i == 4 || i == 6 || i == 7 || i == 8 || i == 10;
          if ((wa ? 1 : 0) != cur) { ok1 = 0; }
          if ((wb ? 1 : 0) != cur) { ok2 = 0; }
          i += 1;
        }
        if (ok1) { p += 40; } if (ok2) { p += 40; }
        b += 1;
      }
      a += 1;
    }
    dir += 1;
  }
  // N4 dark proportion
  let dark = 0; y = 0; while (y < n) { let x = 0; while (x < n) { dark += mget(o, x, y); x += 1; } y += 1; }
  let ratio = (dark * 100) / (n * n); let dv = ratio >= 50 ? ratio - 50 : 50 - ratio;
  p += (dv / 5) * 10;
  return p;
}

// Encode mem[text_off, +len) -> module matrix (1 byte per module) at out_off. Returns the side length n (21 + 4*(version-1)), or an error.
export func qr_encode(text_off, text_len, ws_off, out_off) {
  if (range_ok(text_off, text_len) == 0 || range_ok(ws_off, 16384) == 0 || range_ok(out_off, 4096) == 0) { return TG_ERR_BOUNDS; }
  if (text_len < 1) { return TG_ERR_ARG; }
  st64le(Q_WS, ws_off);
  let v = 1;
  while (v <= MAXV) {
    let cb = v >= 10 ? 16 : 8;
    if (4 + cb + text_len * 8 <= dcw(v) * 8) { break; }
    v += 1;
  }
  if (v > MAXV) { return TG_ERR_TOO_BIG; }
  st64le(Q_V, v); st64le(Q_N, 17 + 4 * v);
  let n = nn();
  gf_init();
  // ---- data bits ----
  let dc = dcw(v); zero(ws() + WD, 512);
  let bitpos = 0;
  // writer: put `cnt` bits of val (MSB first)
  let d = ws() + WD;
  // mode 0100
  let b = 0;
  let cbits = v >= 10 ? 16 : 8;
  // header: 4 + cbits bits
  let hdr = (4 << cbits) | text_len; let hn = 4 + cbits;
  b = 0; while (b < hn) { let bit = (hdr >> (hn - 1 - b)) & 1; mem[d + (bitpos >> 3)] = mem[d + (bitpos >> 3)] | (bit << (7 - (bitpos & 7))); bitpos += 1; b += 1; }
  let i = 0;
  while (i < text_len) { let ch = mem[text_off + i]; b = 0; while (b < 8) { let bit = (ch >> (7 - b)) & 1; mem[d + (bitpos >> 3)] = mem[d + (bitpos >> 3)] | (bit << (7 - (bitpos & 7))); bitpos += 1; b += 1; } i += 1; }
  // terminator (up to 4 zero bits), then byte alignment is implicit (zeros), then pad bytes
  let used = (bitpos + 4 + 7) >> 3; if (used > dc) { used = dc; }
  let pad = 0xEC; while (used < dc) { mem[d + used] = pad; pad = pad == 0xEC ? 0x11 : 0xEC; used += 1; }
  // ---- blocks + EC + interleave ----
  let ecn = blk(v, 0); let nb1 = blk(v, 1); let dl1 = blk(v, 2); let nb2 = blk(v, 3); let dl2 = blk(v, 4);
  let nbk = nb1 + nb2;
  let ecbuf = ws() + WT + 512;             // nbk * ecn (<= 5*26)
  let k = 0; let off = 0;
  while (k < nbk) { let l = k < nb1 ? dl1 : dl2; rs_ec(d + off, l, ecn, ecbuf + k * ecn); off += l; k += 1; }
  // interleave into a second buffer at WD+256
  let il = ws() + WD + 256; let w = 0; let col = 0; let maxl = nb2 > 0 ? dl2 : dl1;
  while (col < maxl) {
    let kk = 0; let st = 0;
    while (kk < nbk) {
      let l = kk < nb1 ? dl1 : dl2;
      if (col < l) { mem[il + w] = mem[d + st + col]; w += 1; }
      st += l; kk += 1;
    }
    col += 1;
  }
  col = 0; while (col < ecn) { let kk = 0; while (kk < nbk) { mem[il + w] = mem[ecbuf + kk * ecn + col]; w += 1; kk += 1; } col += 1; }
  // codewords now at il (w bytes); copy back to WD for placement
  cpy(d, il, w);
  let total_bits = w * 8;
  // ---- matrix ----
  build_function(v);
  let best = -1; let bestp = 0; let mk = 0;
  while (mk < 8) {
    // candidate = function patterns + data, masked, with format info
    cpy(ws() + WC, ws() + WM, n * n);
    place(WC, total_bits);
    apply_mask(WC, mk);
    set_format(WC, mk);
    let pen = penalty(WC);
    if (best < 0 || pen < bestp) { best = mk; bestp = pen; }
    mk += 1;
  }
  cpy(ws() + WC, ws() + WM, n * n);
  place(WC, total_bits); apply_mask(WC, best); set_format(WC, best);
  st64le(Q_MASK, best);
  cpy(out_off, ws() + WC, n * n);
  return n;
}
export func qr_mask(z, z1, z2, z3) { return ld64le(Q_MASK); }

// Terminal rendering with Unicode half blocks (2 rows per text line), quiet zone `q` modules. Returns the UTF-8 byte count.
export func qr_term(mat_off, n, q, out_off) {
  if (range_ok(mat_off, n * n) == 0 || range_ok(out_off, (n + 2 * q) * (n + 2 * q) * 2) == 0 || q < 0 || q > 8 || n < 21) { return TG_ERR_BOUNDS; }
  let size = n + 2 * q; let w = 0; let y = 0 - q;
  while (y < n + q) {
    let x = 0 - q;
    while (x < n + q) {
      let t = 0; let bt = 0;
      if (x >= 0 && x < n && y >= 0 && y < n) { t = mem[mat_off + y * n + x]; }
      if (x >= 0 && x < n && y + 1 >= 0 && y + 1 < n) { bt = mem[mat_off + (y + 1) * n + x]; }
      // dark module = black on a light terminal background is inverted for readability: draw LIGHT modules as filled so it scans on dark terminals too
      let c = 0; let tl = t == 0; let bl = bt == 0;
      // upper half / lower half block characters (U+2580 ▀, U+2584 ▄, U+2588 █, space)
      if (tl && bl) { mem[out_off + w] = 0xE2; mem[out_off + w + 1] = 0x96; mem[out_off + w + 2] = 0x88; w += 3; }
      else if (tl && !bl) { mem[out_off + w] = 0xE2; mem[out_off + w + 1] = 0x96; mem[out_off + w + 2] = 0x80; w += 3; }
      else if (!tl && bl) { mem[out_off + w] = 0xE2; mem[out_off + w + 1] = 0x96; mem[out_off + w + 2] = 0x84; w += 3; }
      else { mem[out_off + w] = 32; w += 1; }
      x += 1;
    }
    mem[out_off + w] = 10; w += 1;
    y += 2;
  }
  return w;
}

// 1-bit grayscale PNG (0 = black = dark module) with `scale` pixels per module and quiet zone `q`. Returns the PNG byte count.
// work: scratch >= (scanlines + zlib) ; out >= that + 100.
func png_chunk(o, typ, dlen) {   // data already at o+8 ; typ = 4 ASCII bytes big-endian; writes length/type/crc, returns total chunk size
  st32be(o, dlen); st32be(o + 4, typ);
  let c = f_crc32(0, @mem(o + 4, dlen + 4), dlen + 4) & 0xFFFFFFFF;
  st32be(o + 8 + dlen, c);
  return dlen + 12;
}
export func qr_png(mat_off, n, sq, out_off) {   // sq = scale | (quiet << 8) ; work area = out_off + 0x40000
  let scale = sq & 255; let q = (sq >> 8) & 255;
  if (scale < 1 || scale > 32 || q > 16 || n < 21 || range_ok(mat_off, n * n) == 0) { return TG_ERR_ARG; }
  let side = (n + 2 * q) * scale; let rowb = (side + 7) >> 3;
  let raw = out_off + 0x40000; let rawlen = (rowb + 1) * side;
  if (rawlen > 0x30000 || range_ok(out_off, 0x80000) == 0) { return TG_ERR_TOO_BIG; }
  let y = 0;
  while (y < side) {
    let ro = raw + y * (rowb + 1); mem[ro] = 0; zero(ro + 1, rowb);
    let my = y / scale - q;
    let x = 0;
    while (x < side) {
      let mx = x / scale - q; let dark = 0;
      if (mx >= 0 && mx < n && my >= 0 && my < n) { dark = mem[mat_off + my * n + mx]; }
      if (dark == 0) { mem[ro + 1 + (x >> 3)] = mem[ro + 1 + (x >> 3)] | (0x80 >> (x & 7)); }   // light = bit 1 (white)
      x += 1;
    }
    y += 1;
  }
  // zlib
  let zo = raw + rawlen + 64;
  st64le_aux(0, 0x20000);
  if (ensure_io(0x20000 + rawlen + 64) < 0) { return TG_ERR_NOMEM; }
  mem2io(0x20000, raw, rawlen);
  let rc = f_compress2(@io(0, 0x20000), @aux(0, 8), @mem(raw, rawlen), rawlen, 6);
  if (rc != 0) { zaux(0, 16); return TG_ERR_ZLIB; }
  let zl = ld64le_aux(0); zaux(0, 16);
  if (zl > 0x20000) { return TG_ERR_TOO_BIG; }
  io2mem(zo, 0, zl);
  // assemble
  let w = out_off;
  mem[w] = 0x89; mem[w + 1] = 0x50; mem[w + 2] = 0x4E; mem[w + 3] = 0x47; mem[w + 4] = 0x0D; mem[w + 5] = 0x0A; mem[w + 6] = 0x1A; mem[w + 7] = 0x0A; w += 8;
  st32be(w + 8, side); st32be(w + 12, side); mem[w + 16] = 1; mem[w + 17] = 0; mem[w + 18] = 0; mem[w + 19] = 0; mem[w + 20] = 0;
  w += png_chunk(w, 0x49484452, 13);
  cpy(w + 8, zo, zl);
  w += png_chunk(w, 0x49444154, zl);
  w += png_chunk(w, 0x49454E44, 0);
  return w - out_off;
}
func st64le_aux(o, v) { let i = 0; while (i < 8) { aux[o + i] = (v >> (i * 8)) & 255; i += 1; } return 0; }
func ld64le_aux(o) { let v = 0; let i = 7; while (i >= 0) { v = (v << 8) | aux[o + i]; i -= 1; } return v; }
