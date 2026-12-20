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
| `0xC100..0xC1FF` | tg_client, tg_api | call-loop window (`W_CUR`, `W_END`, `W_ERR`) |
| `0xC200..0xC30F` | tg_client, tg_api | client state (`CL_*`; `CL_LGW 0xC2D0`, `CL_HOVR 0xC2D8` host override len, `CL_HPORT 0xC2E0`, `CL_LTPEND 0xC2E8` pending updateLoginToken) |
| `0xC400..0xC8FF` | tg_client | client config block `CFGB` (8 x 128 B, `0xC400..0xC7FF`) and the last rpc_error message `RPCMSG` (`0xC840..0xC8BF`) |
| `0xC900..0xCFFF` | tg_api | M3 state (`AP_*`: output list, event queue, peer buffer, saved sink, dirty flags, message scratch `AP_MW`, locator and name scratch) |
| `0xD000..0xD0FF` | tg_api | events scratch `AP_EVN 0xD000`, size picks `AP_TMPS 0xD080` |
| `0xD100..0xD7FF` | tg_api | DC switching: `AP_HOME`, `AP_DCAUTH`, `AP_RI`, `AP_XB` (`0xD400..0xD5FF`), queue-overflow flag `AP_CHOVF 0xD110` and catch-up bookkeeping (`AP_CHSTALL`, `AP_SWEEPI` at `0xD118..0xD138`, `AP_SWEEPT` = consecutive-5xx counter of the sweep channel, `AP_CHW 0xD140` = one account-wide unix time before which no `getChannelDifference` is sent), catch-up channel queue `AP_CHQ 0xD600..0xD7FF` (count + 63 ids = 512 B) |
| `0xD800..0xDAFF` | tg_client | host buffer `HOSTB 0xD800`, host override `HOVB 0xD840` (<= 64 B), key scratch `AKTMP 0xD900`, current-event copy `CL_CUR 0xDA40` |
| `0xDB00..0xDB9F` | tg_session | session file state (`SS_*`) |
| `0xDC00..0xDC3F` | tg_qr | QR encoder state |
| `0xDC40..0xDF17` | tg_login | login flow state (`LG_*`) |
| `0xDF18..0xDFFF` | tg_client | `KEYS` base: DC slot n (1..5) is at `KEYS + n*296`, i.e. inside the session plaintext below |
| `0xE000..0xFFFF` | tg_session, tg_client, tg_login, tg_api | session plaintext (8192 B, `SSP`): version `+0`, home dc `+8`, user id `+16`, api_id `+24`, **server clock offset `+32`**, key slots `+64..` , updates state blob `+2048` (4096 B) |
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

## M3 API (`tg_api`)

All exports take 4 i64 args (spans are `(off << 32) | len`). Dialog ids are Bot-API style: user = `id`, basic group = `-chat_id`, channel/supergroup = `-(1000000000000 + channel_id)`.

Memory map additions (`tgm.mem`): `0xC900..0xCFFF` M3 state (`AP_*`), `0xD000..0xD07F` events scratch, `0xD080..0xD0FF` size picks, `0xD100..0xD5FF` DC switching (`AP_HOME`, `AP_DCAUTH`, `AP_RI`, `AP_XB`) + `AP_CHOVF`, `0xD600..0xD7FF` catch-up channel queue `AP_CHQ` (count + 63 ids), update state blob at `0xE800` (`+0 version, +8 pts, +16 qts, +24 date, +32 seq, +40 nchan, +48.. (channel_id, pts)*<=200`).

Record wire format (little-endian i64 words): `total_len | kind | word[0..n) | string bytes`; strings are `(offset,len)` word pairs relative to the record start, offset 0 = absent. List calls return `nrec | err | record*` at `ap_ob()`.

| kind | meaning | words |
|---|---|---|
| 1 MSG | message (36 words) | dialog, id, from, date, flags, reply_to, fwd_from, edit_date, grouped, media_kind, text(2), media locator(2), size, w, h, duration, mime(2), filename(2), thumb locator(2), views, forwards, service ctor, reply_top, entities(2), fwd name(2), reactions(2) |
| 2 EDIT | edited message | as MSG |
| 3 DELETE | | dialog, 0, count, ids... |
| 4/5 READ_INBOX/OUTBOX | | dialog, max_id, unread |
| 6 TYPING | | dialog, from, action |
| 7 STATUS | | user, status, ts |
| 8 REACTIONS | | dialog, msg_id, packed reactions |
| 9 PINNED | | dialog, pinned, count, ids... |
| 10 MSG_ID | | dialog, id |
| 11 NOTIFY | | dialog, mute_until |
| 12 DIALOG_PINNED | | dialog, pinned |
| 13 CHANNEL_UPDATED | | channel dialog |
| 20 PEER | user/chat/channel | dialog, access_hash, kind, flags, title/name(2), username(2), phone(2), ... |
| 21 DIALOG | | dialog, top msg, unread, read in/out, flags, ... |
| 22 LISTINFO | | total, more |
| 23 PEER_FULL | | dialog, about(2), participants, admins, pinned_msg_id, linked_chat, slowmode_s, common_chats, ttl, kicked, flags, online |
| 24 MEMBER | | dialog, user, role (1 member 2 creator 3 admin 4 banned 5 left 6 self), inviter, date |
| 30 RESYNC | `DifferenceTooLong`: refetch dialogs | |

Media locator blob (bytes): `[0]` kind (1 photo, 2 document), `[1]` dc, `[2]` thumb type length, `[3..7)` thumb type, `[7]` file_reference length, `[8..16)` id, `[16..24)` access_hash, `[24..)` file_reference. `ap_file_chunk(loc, len, offset, limit)` returns `[n][0]` + n bytes (n = 0: EOF); `FILE_MIGRATE_X` is followed (export/import authorization), `FILE_REFERENCE_EXPIRED` is an RPC error (refetch the message for a fresh locator).

Send media: `ap_up_part(file_id, part, (total_parts << 1) | big, data)` for each part (<= 512 KiB, big = > 10 MiB), then `ap_send_media(dialog, descriptor, reply_to, flags)`; descriptor = 14 i64 words: `file_id, parts, big, kind (1 photo 2 file 3 voice 4 audio 5 video 6 animation 7 sticker 8 round), w, h, duration_s, flags (1 silent, 2 spoiler), name(off,len), mime(off,len), caption(off,len)`.

Harness `cmd 90` (scripted API session) ops: 1 dialogs, 2 history, 3 search, 4 send, 5 edit, 6 delete, 7 forward, 8 react, 9 read, 10 typing, 11 pin, 12 mute, 20 catch_up, 21 poll, 22 state, 23 peer_put, 24 get_messages, 25 save, 26 set self id, 27 state_clear, 28 set home, 29 key_set, 30 file_chunk, 31 up_part, 32 send_media, 34 contacts, 35 resolve, 36 search_contacts, 37 peer_info, 38 members, 39 join, 40 leave, 41 chat_title, 42 add_member, 43 remove_member, 44 delete_history.
