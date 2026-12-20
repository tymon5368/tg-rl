# tg-rl module ABI

All modules share three regions exported by `tg_crypto` and imported by the others: `tgm.mem` (slot 0, up to 64 MiB, grown on demand),
`tgm.io` (slot 1, FFI staging) and `tgm.aux` (slot 2, 4 KiB). Values are i64; exported functions take at most 4 arguments
(buffers are passed as offsets/lengths into `tgm.mem`, spans are `(off << 32) | len`). Errors are negative `TG_ERR_*` codes (see `tools/wl/prelude.wl`).

## `tgm.mem` map

| Range | Owner | Use |
|---|---|---|
| `0x0000..0x1FFF` | tg_crypto | scratch (IGE blocks, HMAC) |
| `0x2000..0x20FF` | tg_net | fd, sockaddr, last msg_id, time offset, transport header |
| `0x4000..0x4FFF` | harness only | argv/arg table/status |
| `0x5000..0xA000` | tg_auth | handshake state: nonces, auth_key (`0x5100`, 256 B), key id (`0x5200`), salt (`0x5208`), packet/working buffers |
| `0xB000..0xBFFF` | tg_mtproto | installed key, session id, seq, salt, container cursor, event fields, ack queue |
| `0xC000..0xC83F` | tg_mtproto | incoming msg_id replay ring: counter (`0xC000`) + last 256 accepted server msg_ids (`0xC040`) |
| caller-owned | tg_mtproto | rx/tx packet buffers (`mt_cfg(rx_off, rx_cap, tx_off, tx_cap)`; each needs >= 4096 B, 64 B headroom is used for the hash prefix) |

## Entry points

* `tg_net`: `net_init`, `tp_connect(host_span, port, timeout_ms)`, `tp_send`, `tp_recv`, `net_close`, `msg_id_next`, `set_time_offset`
* `tg_auth`: `auth_exchange(host_span, port)` (connects, runs the exchange, leaves the transport open), `auth_out(out)` = key(256)|key_id(8)|salt(8)|time_offset(8)
* `tg_mtproto`: `mt_cfg`, `mt_adopt` (use the key just negotiated) / `mt_install(key_off, salt_off)`, `mt_send(body_off, body_len, content)` → msg_id, `mt_poll(timeout_ms)` → event kind (`NONE/RESULT/UPDATE/PONG/BADSALT/BADMSG/RPCERR/SESSION`), `mt_cur(out)`, `mt_flush_acks`
