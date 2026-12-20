# tg-rl architecture

```
 rsale-tg-worker (M4, NDJSON stdio)      <- engine contract, inbox/outbox/media spool
        |
 tg_client / tg_updates / tg_login (M2/M3)  <- TL codec (generated from api.tl, layer 198), login, getDifference
        |
 tg_mtproto   MTProto 2.0 session: msg_key v2, IGE, containers, acks, salt, bad_msg, resend decisions
        |
 tg_auth      unauthenticated DH key exchange (RSA_PAD, pinned prime, range checks)
        |
 tg_net       libc TCP + intermediate transport + server clock
        |
 tg_crypto    libcrypto FFI: SHA, HMAC/PBKDF2, AES-ECB -> IGE, BN, pq factorisation
```

Design notes

* **Transport**: plain TCP *intermediate* (`0xEEEEEEEE`), which works on port 443 without obfuscation. The obfuscated transport is only needed behind proxies and is deferred.
* **Fail closed**: every length is bounded (packets <= 16 MiB, 4-byte packets are server transport errors such as `-404`), `msg_key`/`new_nonce_hash`/SHA-1 of `server_DH_inner_data` are always verified (gramjs skips the last one), the DH prime is pinned, `g` must be a quadratic residue mod p (for the pinned prime only 3, 4, 7 of 2..7) and `g_a`, `g_b`, `g^ab` are range-checked (2^1984 <= x <= p - 2^1984). Incoming server `msg_id`s are validated (odd, within -300 s/+30 s of the server-synced clock, `bad_msg_notification` exempt from the window only, replays dropped via a 256-entry ring, ids below a full ring's minimum dropped); a dropped message is neither surfaced nor acked. The persisted session stores the server clock offset (`SSP+32`), restored on open, so a restart keeps the window correct.
* **Secrets**: `new_nonce`, `b`, `g^ab`, temp AES key/iv and the RSA padding are zeroed after the exchange; the auth key lives in `tgm.mem` and, at rest, only inside the encrypted `0600` session file (AES-256-IGE + HMAC-SHA512, flock, atomic rename).
* **Clock**: `server_time` from `server_DH_inner_data` sets an offset used for every `msg_id`; `bad_msg_notification` 16/17 re-syncs it.
* **Events not requests**: `mt_poll` returns one event at a time and handles service messages itself (acks, new session, salt); the caller (M2 client) owns request tracking and resends on `EV_BADSALT`.
* **Tests**: differential against gramjs/node:crypto, a TS mock server for the session layer, and the real DC2.

## Shared api_id/api_hash policy (binding for M2+; owner decision 2026-12-20)

The owner shares one `api_id`/`api_hash` across several apps, so:

1. **Configurable client identity**: `initConnection` takes `device_model`, `app_version`, `system_version`, `lang_code` from config. RSale sets `device_model="RSale"`. No default pretends to be another official client.
2. **One session file per app and per account** (`0600`, encrypted at rest). An `auth_key` is never shared between processes: a session file is opened with an exclusive lock, and a second process on the same file refuses to start. On `AUTH_KEY_DUPLICATED` the worker stops, reports a clear error to the user, and **never deletes the session file** (the user decides to re-login).
3. **Credentials come from config or env** (`TG_API_ID`, `TG_API_HASH`), never hardcoded or committed, so a public RSale release can ship its own key pair without code changes.

## Updates and DC switching (M3)

The update engine keeps `pts/qts/date/seq` (+ per-channel pts) in the persisted state blob; an out-of-order `pts` or a `seq` gap triggers `getDifference` (slices until caught up), channel gaps trigger `getChannelDifference`, `DifferenceTooLong` resets the state and emits a RESYNC record. Pushed updates are only drained on the next network pump, so hosts call `ap_poll(timeout>0)`. Only the home DC receives updates: media downloads switch to the media DC (authorized with `auth.exportAuthorization`/`importAuthorization`) and every other call reconnects to home first; updates missed meanwhile are recovered through `getDifference`: every switch back to the home DC (API call, or `ap_poll` with a timeout) schedules one, and `ap_poll` first returns to the home DC before it pumps. Channel gaps queue in `AP_CHQ` (63 ids); a channel the server rejects permanently (`CHANNEL_PRIVATE`, 4xx except 401/420) is dropped from the queue; `FLOOD_WAIT` longer than the client's flood limit is account-wide (the limit is per method, not per channel): one 420 sets a single global backoff (`AP_CHW`) and stops all catch-up (queue and sweep) until it expires, with no further request, a 5xx rotates the channel to the back of the queue (the sweep skips a channel after 3 tries), and in both cases `ap_poll` still pumps (no error to the host); 401 `AUTH_*` is returned to the host. A `getDifference` / `getChannelDifference` answer that inflates past the 2 MiB client buffer (`TG_ERR_TOO_BIG`) is asked again for fewer updates (`pts_total_limit` 100, then 10; channel limit 100, 20, 5); if even that is too big, the gap is handled like `differenceTooLong` (getState baseline + RESYNC record) or the channel is dropped, and `ap_poll` delivers events already queued even when catch-up fails (the error resurfaces on the next poll). When the queue overflowed, a resumable sweep asks every known channel once the queue is empty (a flood wait pauses the sweep and it resumes at the same channel).

## Reconnect and keepalive (M2)

`cl_ping` sends `ping` and only accepts the `pong` whose `msg_id` matches the request. `cl_reconnect(max_tries, base_ms)` closes the socket, sleeps `base*2^(i-1)` (cap 30 s, plus small jitter) between attempts and reconnects with the stored auth_key and a fresh `session_id`; it refuses to run after a fatal error (`AUTH_KEY_DUPLICATED`).
