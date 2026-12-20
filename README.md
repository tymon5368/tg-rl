# tg-rl

**`tg-rl`** is a 100% pure-[Rul](https://github.com/rul-lang/rul) Telegram **MTProto 2.0** client library (0 Rust, 0 Node.js at runtime), ported from [`gramjs`](https://github.com/gram-js/gramjs) 2.26.22 (MIT, TL layer 198) and cross-checked against [`gotd/td`](https://github.com/gotd/td) (MIT) and [TDLib](https://github.com/tdlib/td) (BSL-1.0). See [`NOTICE`](NOTICE) for provenance.

Target: a personal-account channel for RustSale (QR login, realtime updates, offline catch-up, media), shipped as `rsale-tg-worker`, same shape as `rsale-wa-worker` (wa-rl) and the Zalo worker (zca-rl).

## Roadmap

| Milestone | Content | State |
|---|---|---|
| **M1** | libcrypto primitives (SHA-1/256/512, AES-256-IGE, HMAC/PBKDF2-SHA512, BN, pq factorisation), TCP intermediate transport (libc FFI), **auth_key exchange against a real DC**, MTProto 2.0 encrypted session (msg_key v2, containers, acks, salt, new_session, bad_msg), tests + CI | code done, awaiting QA |
| **M2** | TL schema codegen (layer 198) + generic codec, `invokeWithLayer`/`initConnection`, QR login (`auth.exportLoginToken`) + phone/code/2FA (SRP), encrypted session persistence, FLOOD_WAIT/backoff/ping | code done, awaiting QA |
| **M3** | updates (realtime + `getDifference`/`getChannelDifference` catch-up, persisted pts/qts/seq/date), dialogs/history/send/edit/delete/forward/reactions, media (chunked up/download, cross-DC), groups, contacts, pin/mute/search | code done, awaiting QA |
| M4 | `rsale-tg-worker` wired into RustSale (engine contract, inbox, outbox, media spool, CLI/MCP, minimal QR screen) | planned |

## M1 modules

| Module | Caps | Content |
|---|---|---|
| `src/tg_crypto.rul` | `FFI\|DIVERGE` | SHA-1/256/512, HMAC/PBKDF2-SHA512, AES-256-IGE (on AES-ECB), RAND_bytes, big-number modexp/mul/sub/cmp, Pollard-rho `pq` factorisation (fail-closed budget) |
| `src/tg_net.rul` | `NET\|CLOCK\|FFI\|DIVERGE` | non-blocking IPv4 TCP over libc FFI (connect/poll/send/recv with deadlines), MTProto *intermediate* transport (`0xEEEEEEEE`, LE length), transport-error packets (e.g. `-404`), server-time offset and monotonic `msg_id` |
| `src/tg_auth.rul` | `NET\|CLOCK\|FFI\|DIVERGE` | `req_pq_multi` → `resPQ` → RSA_PAD (2 pinned Telegram keys) → `req_DH_params` → `server_DH_inner_data` (SHA-1 check, **pinned DH safe prime**, `g_a`/`g_b` range checks) → `set_client_DH_params` → `dh_gen_ok` + `new_nonce_hash1` |
| `src/tg_mtproto.rul` | `NET\|CLOCK\|FFI\|DIVERGE` | MTProto 2.0 encrypt/decrypt (SHA-256 `msg_key`, AES-IGE), `seq_no`, containers, `msgs_ack` batching, `new_session_created`, `bad_server_salt`, `bad_msg_notification` (time resync), `rpc_result`/`rpc_error`, `pong` |

## M2 modules

| Module | Content |
|---|---|
| `src/tg_tl.rul` (+`tools/tlgen.ts`, dev-only) | TL constructor ids and a generic serializer/decoder for the pinned layer-198 subset (generated from the schema; ids checked against gramjs) |
| `src/tg_client.rul` | `invokeWithLayer(198, initConnection)` with configurable `device_model`/`app_version`/..., `cl_call` (FLOOD_WAIT sleep+resend up to a cap, `*_MIGRATE_n` DC switch, `AUTH_KEY_DUPLICATED` is fatal and never deletes the session, RPC errors via `cl_rpc_info`), `cl_ping`, `cl_reconnect` (exponential backoff + jitter, reuses the stored key) |
| `src/tg_session.rul` | session file `TGRS` v1: AES-256-IGE + HMAC-SHA512, `0600`, `flock`, atomic save; stores auth_key, salt, home DC, user id, api_id, server clock offset, updates state blob |
| `src/tg_qr.rul` | QR encoder (byte mode, ECC L, versions 1-10, mask selection) + PNG writer (`0600`) |
| `src/tg_login.rul` | QR login (`auth.exportLoginToken`, `updateLoginToken` wake-up, token re-export, migrate/import), phone -> code -> 2FA (SRP, pinned prime, `g` in {3,4,5,7}) |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/MODULE_ABI.md`](docs/MODULE_ABI.md).

## M3 modules

`tools/wl/tg_api.wl` (-> `src/tg_api.rul`): peer/access_hash cache, normalized records, dialogs/history/search/getMessages, send text + media (upload parts + `sendMedia`), edit, delete, forward, reactions, read, typing, pin, mute, contacts, resolve/search, peer info, members, join/leave/title/add/remove, clear history; the update engine (pts/qts/seq/date, gap detection, `getDifference`, `getChannelDifference`, `DifferenceTooLong` -> RESYNC record), event queue, persisted update state; media download with `FILE_MIGRATE`/`exportAuthorization` cross-DC handling. Output is a flat record stream (see `docs/MODULE_ABI.md`).

## Build & verify

```bash
./scripts/build.sh --check-only   # rul check --module on every module
./scripts/build.sh                # check + rul link -O + rul build -O -> ~/.cache/tg-rl/tg_harness
bun test tests/                   # builds through build.sh, then runs every test
TG_RL_OFFLINE=1 bun test tests/   # skip the tests that need the real Telegram DC2 (149.154.167.50:443)
```

Tests compare against `node:crypto`, `BigInt`, an independent TypeScript MTProto 2.0 reference (mock server) and gramjs (`TG_RL_GRAMJS` = path of `node_modules/telegram`, default `/tmp/tgref/full/node_modules/telegram`; CI installs `telegram@2.26.22` in a temp dir). Runtime needs only `libcrypto.so.3` and `libc`.

`api_id` / `api_hash` (from my.telegram.org) are needed from M2 on and are read **only** from config or the environment (`TG_API_ID`, `TG_API_HASH`); they are never committed or hardcoded. M1 needs neither. The key pair may be shared by several apps, so M2 makes `device_model`/`app_version` configurable (RSale: `device_model="RSale"`), keeps one encrypted `0600` session file per app+account (never a shared `auth_key`), and stops without deleting the session on `AUTH_KEY_DUPLICATED` — see `docs/ARCHITECTURE.md`.

## Source of truth

The shipped artifacts are the generated Compact `.rul` files in `src/` and `tests/tg_harness.rul`, generated from the readable sources in `tools/wl/*.wl` by `tools/wlc.ts` (dev-only, needs `bun`): `./scripts/regen.sh`. Never hand-edit the `.rul` files; CI fails if regeneration changes them.
