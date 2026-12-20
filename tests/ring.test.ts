// Regression for QA B1 (PR #3): the incoming msg_id replay ring (tg_mtproto M_RXN/M_RING) used to overlap the tg_tl decoder state and the
// tg_client state, so a long run of server updates corrupted the client and crashed the worker. Now the ring owns 0xA000..0xA83F.
import { beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { buildOnce, runAsync, u32, REPO_ROOT } from "./lib";
import { BOOL_TRUE, keyBlob, le32, rpcResult, withDc } from "./mock";

beforeAll(() => { buildOnce(); });

const cfg = [u32(4242), Buffer.from("0123456789abcdef0123456789abcdef"), ...["RSale", "Linux 6.1", "1.2.3", "en", "", "vi"].map((s) => Buffer.from(s))];
const UPDATES_TOO_LONG = 0xe317af7e;
const GET_CONFIG = 0xc4f9186b;

describe("replay ring does not corrupt other modules", () => {
  // [updates sent before every rpc_result, rpc calls in the same harness process]; the total always exceeds the 256-entry ring in the last rows
  const CASES: [number, number][] = [[150, 1], [58, 2], [5, 12], [70, 1], [40, 2], [320, 1], [110, 3], [31, 20]];
  for (const [N, calls] of CASES) {
    test(`${N} updates x ${calls} call(s) = ${N * calls} updates`, async () => {
      await withDc((r) => [...Array.from({ length: N }, () => le32(UPDATES_TOO_LONG)), rpcResult(r.mid, BOOL_TRUE)], async (port, key, salt) => {
        const r = await runAsync(53, [Buffer.from("127.0.0.1"), u32(port), u32(2), keyBlob(key, salt), ...cfg, u32(8000), u32(10), ...Array(calls).fill(le32(GET_CONFIG))], { timeout: 60000 });
        expect(r.status).toBe(4);
        expect(Number(r.out.readBigInt64LE(0))).toBe(N * calls);
      });
    }, 120000);
  }
});

describe("tgm.mem address map (docs/MODULE_ABI.md) has no overlaps", () => {
  test("scripts/check-mem-map.ts passes", () => {
    const r = spawnSync("bun", [path.join(REPO_ROOT, "scripts", "check-mem-map.ts")], { encoding: "utf8" });
    expect((r.stdout ?? "") + (r.stderr ?? "")).toContain("tgm.mem map OK");
    expect(r.status).toBe(0);
  });
});
