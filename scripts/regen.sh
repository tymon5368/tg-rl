#!/usr/bin/env bash
# Regenerate src/*.rul and tests/*_harness.rul from tools/wl/*.wl (dev only; needs bun).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}/tools"
MODS="${TG_RL_MODS:-tg_crypto tg_net tg_auth tg_mtproto tg_tl tg_session tg_client tg_api tg_qr tg_login}"
for m in ${MODS}; do bun wlc.ts "wl/${m}.wl" "../src/${m}.rul"; done
for h in wl/*_harness.wl; do [ -f "$h" ] && bun wlc.ts "$h" "../tests/$(basename "${h%.wl}").rul"; done
echo "[tg-rl] regenerated src/*.rul + tests/*_harness.rul"
