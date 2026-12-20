# tg-rl module ABI

All modules share three regions exported by `tg_crypto` and imported by the others: `tgm.mem` (slot 0, up to 64 MiB, grown on demand),
`tgm.io` (slot 1, FFI staging) and `tgm.aux` (slot 2, 4 KiB). Values are i64; exported functions take at most 4 arguments
(buffers are passed as offsets/lengths into `tgm.mem`, spans are `(off << 32) | len`). Errors are negative `TG_ERR_*` codes (see `tools/wl/prelude.wl`).

## `tgm.mem` map

Machine-checked: `scripts/check-mem-map.ts` (CI step "tgm.mem address map") parses the first two columns of this table. Rules: ranges must not overlap each other,
and every absolute address constant (`const X = 0x2000..0xFFFF`, names not starting with `O_`, which are scratch-relative offsets) declared in `tools/wl/tg_*.wl`
must lie in a range whose owner column lists that module. The owner column lists every module that may declare constants inside the range (the first is the owner, the rest
only read it). Add the range here before using a new address.

| Range | Owner | Use |
|---|---|---|
| `0x0000..0x1FFF` | tg_crypto | scratch (IGE blocks, HMAC); not checked (below `0x2000`) |
| `0x2000..0x21FF` | tg_net | fd, sockaddr, last msg_id, time offset, transport header |
| `0x4000..0x4FFF` | tg_harness | harness only: argv/arg table (`0x4100`), status (`0x4F00`) |
| `0x5000..0x50FF` | tg_auth | handshake state: nonces |
| `0x5100..0x51FF` | tg_auth, tg_mtproto | auth_key (256 B) at `0x5100` (tg_mtproto copies it with `mt_adopt`) |
| `0x5200..0x9FFF` | tg_auth | key id (`0x5200`), salt (`0x5208`), packet/working buffers, DH state up to `0x95FF` |
| `0xA000..0xA83F` | tg_mtproto | incoming msg_id replay ring, **a page of its own, nothing else may use it**: counter (`0xA000`) + last 256 accepted server msg_ids (`0xA040..0xA83F`) |
| `0xB000..0xBFFF` | tg_mtproto | installed key, session id, seq, salt, container cursor, event fields, ack queue |
| `0xC000..0xC0FF` | tg_tl | decoder state (`D_TAPE 0xC000`, `D_CAP`, `D_N`, `D_ERRID`, `D_END`) |
| `0xC100..0xC1FF` | tg_client | call-loop window (`W_CUR`, `W_END`, `W_ERR`) |
| `0xC200..0xC2FF` | tg_client | client state (`CL_*`; `CL_LGW 0xC2D0`, `CL_HOVR 0xC2D8` host override len, `CL_HPORT 0xC2E0`, `CL_LTPEND 0xC2E8` pending updateLoginToken) |
| `0xC400..0xC8FF` | tg_client | client config block `CFGB` (8 x 128 B, `0xC400..0xC7FF`) and the last rpc_error message `RPCMSG` (`0xC840..0xC8BF`) |
| `0xD800..0xDAFF` | tg_client | host buffer `HOSTB 0xD800`, host override `HOVB 0xD840` (<= 64 B), key scratch `AKTMP 0xD900`, current-event copy `CL_CUR 0xDA40` |
| `0xDB00..0xDB9F` | tg_session | session file state (`SS_*`) |
| `0xDC00..0xDC3F` | tg_qr | QR encoder state |
| `0xDC40..0xDF17` | tg_login | login flow state (`LG_*`) |
| `0xDF18..0xDFFF` | tg_client | `KEYS` base: DC slot n (1..5) is at `KEYS + n*296`, i.e. inside the session plaintext below |
| `0xE000..0xFFFF` | tg_session, tg_client, tg_login | session plaintext (8192 B, `SSP`): version `+0`, home dc `+8`, user id `+16`, api_id `+24`, **server clock offset `+32`**, key slots `+64..` , updates state blob `+2048` (4096 B) |
| caller-owned | tg_mtproto | rx/tx packet buffers (`mt_cfg(rx_off, rx_cap, tx_off, tx_cap)`; each needs >= 4096 B, 64 B headroom is used for the hash prefix) |

## Entry points

* `tg_net`: `net_init`, `tp_connect(host_span, port, timeout_ms)`, `tp_send`, `tp_recv`, `net_close`, `msg_id_next`, `set_time_offset`
* `tg_auth`: `auth_exchange(host_span, port)` (connects, runs the exchange, leaves the transport open), `auth_out(out)` = key(256)|key_id(8)|salt(8)|time_offset(8)
* `tg_mtproto`: `mt_cfg`, `mt_adopt` (use the key just negotiated) / `mt_install(key_off, salt_off)`, `mt_send(body_off, body_len, content)` → msg_id, `mt_poll(timeout_ms)` → event kind (`NONE/RESULT/UPDATE/PONG/BADSALT/BADMSG/RPCERR/SESSION`), `mt_cur(out)`, `mt_flush_acks`

## Harness commands (`tg_harness`, `argv[0]`)

`<30` crypto, `30..36` net/auth, `40..49` TL, `50..59` client (`54` = keepalive: ping / reconnect / clock-offset persistence), `60..69` session file, `70..79` QR, `80..89` login. stdin = TLV args (u32 BE length + bytes), stdout = i64 LE status + payload.

## M2 entry points

* `tg_client`: `cl_init`, `cl_key_set`, `cl_connect(dc, host_span, port, z)`, `cl_call`, `cl_ping(timeout_ms)`, `cl_reconnect(max_tries, base_ms)` -> attempt index or negative error, `cl_host_override` (tests/proxies), `cl_session_open/cl_save` (also persists/restores the server clock offset so the msg_id window stays valid after a restart)
* `tg_login`: `lg_qr_step`, `lg_qr_url`, `lg_qr_login(path, total_ms, flags)`, `lg_send_code`, `lg_sign_in`, `lg_password`
