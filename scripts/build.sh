#!/usr/bin/env bash
# tg-rl build: check every module, link (rul link -O) and build (rul build -O) the test harness.
#   ./scripts/build.sh --check-only   only `rul check --module` on every module
#   ./scripts/build.sh                check + link + build  ->  ${OUT_DIR}/tg_harness
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUL_BIN="${RUL_BIN:-$(command -v rul || echo "${HOME}/.cargo/bin/rul")}"
[[ -x "${RUL_BIN}" ]] || { echo "error: rul binary not found (set RUL_BIN)" >&2; exit 1; }
if [[ -z "${RUL_STDLIB_DIR:-}" ]]; then
  for cand in "${REPO_ROOT}/../rul/stdlib" "${HOME}/Project/rul/stdlib"; do
    if [[ -d "${cand}" && -f "${cand}/json_tape.rul" ]]; then RUL_STDLIB_DIR="${cand}"; break; fi
  done
fi
OUT_DIR="${TG_RL_OUT:-${XDG_CACHE_HOME:-${HOME}/.cache}/tg-rl}"
SRC_DIR="${TG_RL_SRC_DIR:-${REPO_ROOT}/src}"
TEST_DIR="${TG_RL_TEST_DIR:-${REPO_ROOT}/tests}"
CHECK_ONLY=0
[[ "${1:-}" == "--check-only" ]] && CHECK_ONLY=1

# module order matters for linking: leaves first
APP_MODS=(
  "${SRC_DIR}/tg_crypto.rul"
  "${SRC_DIR}/tg_net.rul"
  "${SRC_DIR}/tg_auth.rul"
  "${SRC_DIR}/tg_mtproto.rul"
  "${SRC_DIR}/tg_tl.rul"
  "${SRC_DIR}/tg_session.rul"
  "${SRC_DIR}/tg_client.rul"
  "${SRC_DIR}/tg_api.rul"
  "${SRC_DIR}/tg_qr.rul"
  "${SRC_DIR}/tg_login.rul"
)
HARNESS_MOD="${TEST_DIR}/tg_harness.rul"

echo "[tg-rl] Checking all modules..."
n=0
for mod in "${APP_MODS[@]}" "${HARNESS_MOD}"; do
  [[ -f "${mod}" ]] || { echo "error: missing module ${mod}" >&2; exit 1; }
  "${RUL_BIN}" check --module "${mod}"; n=$((n + 1))
done
if [[ "${CHECK_ONLY}" -eq 1 ]]; then echo "[tg-rl] checked ${n} module(s) OK"; exit 0; fi

mkdir -p "${OUT_DIR}"
LINKED_RL="${OUT_DIR}/tg_harness.rl"
OUT_BIN="${OUT_DIR}/tg_harness"
echo "[tg-rl] Linking modules -> ${LINKED_RL}..."
"${RUL_BIN}" link -O "${APP_MODS[@]}" "${HARNESS_MOD}" --entry tg_harness::main -o "${LINKED_RL}"
echo "[tg-rl] Building native binary -> ${OUT_BIN}..."
"${RUL_BIN}" build -O -o "${OUT_BIN}" "${LINKED_RL}"
chmod +x "${OUT_BIN}"
echo "[tg-rl] Built ${OUT_BIN} ($(wc -c < "${OUT_BIN}") bytes)"
