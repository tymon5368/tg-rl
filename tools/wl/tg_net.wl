module tg_net;
cap NET|CLOCK|FFI|DIVERGE;
region mem "tgm.mem" 0 u8 67108864 import;
region io "tgm.io" 1 u8 67108864 import;
region aux "tgm.aux" 2 u8 4096 import;
ffi c_socket "libc.so.6" "socket" (i, i, i) -> i32;
ffi c_setsockopt "libc.so.6" "setsockopt" (i, i, i, ro, i) -> i32;
ffi c_getsockopt "libc.so.6" "getsockopt" (i, i, i, mut, mut) -> i32;
ffi c_connect "libc.so.6" "connect" (i, ro, i) -> i32;
ffi c_send "libc.so.6" "send" (i, ro, i, i) -> i64;
ffi c_recv "libc.so.6" "recv" (i, mut, i, i) -> i64;
ffi c_close "libc.so.6" "close" (i) -> i32;
ffi c_poll "libc.so.6" "poll" (mut, i, i) -> i32;
ffi c_fcntl "libc.so.6" "fcntl" (i, i, i) -> i32;
ffi c_memcpy "libc.so.6" "memcpy" (mut, i, i) -> i64;
ffi c_errno_loc "libc.so.6" "__errno_location" () -> i64;
ffi c_cleanse "libcrypto.so.3" "OPENSSL_cleanse" (mut, i) -> void;
include "prelude.wl";

// ---- state (mem 0x2000..0x2FFF, see docs/MODULE_ABI.md) ----
const N_FD = 0x2000;        // i64 LE, -1 when closed
const N_SOCKADDR = 0x2010;  // sockaddr_in (16)
const N_OPT = 0x2030;
const N_LASTID = 0x2040;    // last issued msg_id
const N_TOFF = 0x2048;      // server_time - local_time (seconds, signed)
const N_SRVERR = 0x2050;    // last transport-level error code sent by the server (negative int32, e.g. -404)
const N_HDR = 0x2060;       // 4-byte transport header scratch
const N_END = 0x2100;

const AF_INET = 2; const SOCK_STREAM = 1; const IPPROTO_TCP = 6; const TCP_NODELAY = 1;
const F_GETFL = 3; const F_SETFL = 4; const O_NONBLOCK = 2048;
const EINTR = 4; const EAGAIN = 11; const EINPROGRESS = 115;
const SOL_SOCKET = 1; const SO_ERROR = 4;
const POLLIN = 1; const POLLOUT = 4; const POLLERR = 8; const POLLHUP = 16; const POLLNVAL = 32;
const MSG_NOSIGNAL = 16384;
const MAX_PKT = 16777216;   // 16 MiB hard cap on one transport packet

func now_ms() { return sys_clock(1) / 1000000; }
func ld32le_aux(o) { return aux[o] | (aux[o + 1] << 8) | (aux[o + 2] << 16) | (aux[o + 3] << 24); }
func st32le_aux(o, v) { aux[o] = v & 255; aux[o + 1] = (v >> 8) & 255; aux[o + 2] = (v >> 16) & 255; aux[o + 3] = (v >> 24) & 255; return 0; }
func ld16le_aux(o) { return aux[o] | (aux[o + 1] << 8); }
func st16le_aux(o, v) { aux[o] = v & 255; aux[o + 1] = (v >> 8) & 255; return 0; }
func get_errno() {
  zaux(0, 8);
  let p = c_errno_loc();
  if (p > 0) { c_memcpy(@aux(0, 4), p, 4); }
  let e = ld32le_aux(0);
  zaux(0, 8);
  return e;
}
func poll_fd(fd, ev, tms) {
  zaux(0, 16);
  st32le_aux(0, fd); st16le_aux(4, ev); st16le_aux(6, 0);
  let rc = c_poll(@aux(0, 8), 1, tms);
  let rev = ld16le_aux(6);
  zaux(0, 16);
  if (rc < 0) { if (get_errno() == EINTR) { return 0; } return -1; }
  if (rc == 0) { return 0; }
  return rev;
}

export func net_init() { st64le(N_FD, -1); st64le(N_LASTID, 0); st64le(N_TOFF, 0); st64le(N_SRVERR, 0); return 0; }
export func net_fd() { return ld64le(N_FD); }
export func net_srverr() { return ld64le(N_SRVERR); }
export func net_close() {
  let fd = ld64le(N_FD);
  if (fd >= 0) { c_close(fd); }
  st64le(N_FD, -1);
  return 0;
}

// ---- time / msg_id ----
export func unix_now() { return sys_clock(0) / 1000000000 + ld64le(N_TOFF); }
export func set_time_offset(server_time) { st64le(N_TOFF, server_time - sys_clock(0) / 1000000000); return 0; }
export func time_offset() { return ld64le(N_TOFF); }
export func time_offset_set(v) { if (v < -86400 || v > 86400) { return -1; } st64le(N_TOFF, v); return 0; }
// MTProto client msg_id: unix time << 32 | sub-second fraction, divisible by 4, strictly increasing.
export func msg_id_next() {
  let ns = sys_clock(0);
  let secs = ns / 1000000000 + ld64le(N_TOFF);
  let frac = ((ns % 1000000000) << 2) / 1000000000;   // 0..3 -> coarse; refined below
  let sub = (((ns % 1000000000) * 4294967296) / 1000000000) & 0xFFFFFFFC;
  let id = (secs << 32) | sub;
  let last = ld64le(N_LASTID);
  if (id <= last) { id = last + 4; }
  st64le(N_LASTID, id);
  return id;
}

// parse dotted IPv4 "a.b.c.d" from mem[o, n) into 4 bytes at dst; returns 0 or TG_ERR_ARG
func parse_ipv4(o, n, dst) {
  let i = 0; let part = 0; let k = 0; let digits = 0;
  while (i <= n) {
    let c = 46;
    if (i < n) { c = mem[o + i]; }
    if (c >= 48 && c <= 57) { part = part * 10 + (c - 48); digits += 1; if (part > 255 || digits > 3) { return TG_ERR_ARG; } }
    else if (c == 46) {
      if (digits == 0 || k > 3) { return TG_ERR_ARG; }
      mem[dst + k] = part; k += 1; part = 0; digits = 0;
    } else { return TG_ERR_ARG; }
    i += 1;
  }
  if (k != 4) { return TG_ERR_ARG; }
  return 0;
}

// Non-blocking TCP connect to an IPv4 literal. host_span = dotted quad in mem. Returns 0 or error.
export func net_connect(host_span, port, timeout_ms, z) {
  let ho = sp_off(host_span); let hl = sp_len(host_span);
  if (range_ok(ho, hl) == 0) { return TG_ERR_BOUNDS; }
  if (port < 1 || port > 65535) { return TG_ERR_ARG; }
  if (timeout_ms <= 0) { timeout_ms = 15000; }
  if (ld64le(N_FD) >= 0) { net_close(); }
  zero(N_SOCKADDR, 16);
  mem[N_SOCKADDR] = AF_INET;
  mem[N_SOCKADDR + 2] = (port >> 8) & 255; mem[N_SOCKADDR + 3] = port & 255;
  if (parse_ipv4(ho, hl, N_SOCKADDR + 4) < 0) { return TG_ERR_ARG; }
  let deadline = now_ms() + timeout_ms;
  let fd = c_socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) { return TG_ERR_NET; }
  st64le(N_FD, fd);
  st32le(N_OPT, 1);
  c_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, @mem(N_OPT, 4), 4);
  let fl = c_fcntl(fd, F_GETFL, 0);
  if (fl >= 0) { c_fcntl(fd, F_SETFL, fl | O_NONBLOCK); }
  let crc = c_connect(fd, @mem(N_SOCKADDR, 16), 16);
  if (crc < 0) {
    let er = get_errno();
    if (er != EINPROGRESS) { net_close(); return TG_ERR_NET; }
    let rem = deadline - now_ms();
    if (rem <= 0) { net_close(); return TG_ERR_TIMEOUT; }
    let pr = poll_fd(fd, POLLOUT, rem);
    if (pr == 0) { net_close(); return TG_ERR_TIMEOUT; }
    if (pr < 0 || (pr & (POLLERR | POLLHUP | POLLNVAL))) { net_close(); return TG_ERR_NET; }
    zaux(0, 8); zio(0, 8);
    io[0] = 4;
    let grc = c_getsockopt(fd, SOL_SOCKET, SO_ERROR, @aux(0, 4), @io(0, 4));
    let so_err = ld32le_aux(0);
    zaux(0, 8); zio(0, 8);
    if (grc < 0 || so_err != 0) { net_close(); return TG_ERR_NET; }
  }
  return 0;
}

// send exactly len bytes from mem[off..]
export func net_send(off, len, timeout_ms, z) {
  if (range_ok(off, len) == 0) { return TG_ERR_BOUNDS; }
  let fd = ld64le(N_FD);
  if (fd < 0) { return TG_ERR_STATE; }
  if (timeout_ms <= 0) { timeout_ms = 15000; }
  let deadline = now_ms() + timeout_ms;
  let sent = 0;
  while (sent < len) {
    let w = c_send(fd, @mem(off + sent, len - sent), len - sent, MSG_NOSIGNAL);
    if (w > 0) { sent += w; }
    else {
      let er = get_errno();
      if (w == 0) { return TG_ERR_NET; }
      if (er == EINTR) { continue; }
      if (er != EAGAIN) { return TG_ERR_NET; }
      let rem = deadline - now_ms();
      if (rem <= 0) { return TG_ERR_TIMEOUT; }
      let pr = poll_fd(fd, POLLOUT, rem);
      if (pr == 0) { return TG_ERR_TIMEOUT; }
      if (pr < 0 || (pr & (POLLERR | POLLNVAL))) { return TG_ERR_NET; }
    }
  }
  return len;
}

// receive exactly len bytes into mem[off..]. 0 < timeout. Returns len, TG_ERR_TIMEOUT (nothing consumed only when got == 0
// is not guaranteed: a partial read keeps the stream position, so callers treat TIMEOUT mid-packet as fatal) or TG_ERR_NET.
export func net_recv(off, len, timeout_ms, mode) {
  if (range_ok(off, len) == 0) { return TG_ERR_BOUNDS; }
  let fd = ld64le(N_FD);
  if (fd < 0) { return TG_ERR_STATE; }
  if (timeout_ms < 0) { timeout_ms = 0; }
  let deadline = now_ms() + timeout_ms;
  let got = 0;
  while (got < len) {
    let chunk = len - got;
    if (chunk > 65536) { chunk = 65536; }
    if (ensure_io(chunk + 16) < 0) { return TG_ERR_NOMEM; }
    let r = c_recv(fd, @io(0, chunk), chunk, 0);
    if (r > 0) {
      io2mem(off + got, 0, r); zio(0, r); got += r;
      if (mode == 1) { return got; }
    } else if (r == 0) { return TG_ERR_NET; }
    else {
      let er = get_errno();
      if (er == EINTR) { continue; }
      if (er != EAGAIN) { return TG_ERR_NET; }
      let rem = deadline - now_ms();
      if (rem <= 0) { if (got == 0) { return TG_ERR_TIMEOUT; } return TG_ERR_TRUNC; }
      let pr = poll_fd(fd, POLLIN, rem);
      if (pr == 0) { if (got == 0) { return TG_ERR_TIMEOUT; } return TG_ERR_TRUNC; }
      if (pr < 0 || (pr & POLLNVAL)) { return TG_ERR_NET; }
      if ((pr & (POLLERR | POLLHUP)) && (pr & POLLIN) == 0) { return TG_ERR_NET; }
    }
  }
  return got;
}

// ---- MTProto "intermediate" transport: 0xEEEEEEEE once, then [u32 LE length][payload] ----
export func tp_connect(host_span, port, timeout_ms, z) {
  let r = net_connect(host_span, port, timeout_ms, 0);
  if (r < 0) { return r; }
  mem[N_HDR] = 238; mem[N_HDR + 1] = 238; mem[N_HDR + 2] = 238; mem[N_HDR + 3] = 238;
  r = net_send(N_HDR, 4, timeout_ms, 0);
  if (r < 0) { net_close(); return r; }
  st64le(N_SRVERR, 0);
  return 0;
}
// payload at mem[off, off+len) with >= 4 bytes of free headroom at off-4 (overwritten with the length prefix)
export func tp_send(off, len, timeout_ms, z) {
  if (off < 4 || len <= 0 || len > MAX_PKT || (len & 3) != 0) { return TG_ERR_ARG; }
  st32le(off - 4, len);
  let r = net_send(off - 4, len + 4, timeout_ms, 0);
  if (r < 0) { return r; }
  return len;
}
// receive one packet into mem[off, off+cap). Returns payload length, or error. A 4-byte packet is a server-side
// transport error (negative int32, e.g. -404 auth key unknown, -429 flood): stored in N_SRVERR, returns TG_ERR_SERVER.
export func tp_recv(off, cap, timeout_ms, z) {
  let r = net_recv(N_HDR, 4, timeout_ms, 0);
  if (r < 0) { return r; }
  let len = ld32le(N_HDR);
  if (len <= 0 || len > MAX_PKT || (len & 3) != 0) { net_close(); return TG_ERR_PROTO; }
  if (len > cap) { net_close(); return TG_ERR_TOO_BIG; }
  let body_tmo = timeout_ms > 30000 ? timeout_ms : 30000;
  r = net_recv(off, len, body_tmo, 0);
  if (r < 0) { if (r == TG_ERR_TIMEOUT) { r = TG_ERR_TRUNC; } net_close(); return r; }
  if (len == 4) {
    let code = ld32le(off);
    if (code >= 2147483648) { code -= 4294967296; }
    st64le(N_SRVERR, code);
    return TG_ERR_SERVER;
  }
  return len;
}
