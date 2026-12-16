import { test } from "bun:test";

// Other route tests replace the detector module for the whole Bun process.
// Exercise the real proxy pipeline in a fresh process with synthetic HTTP peers.
if (process.env.PASTEGUARD_ISOLATED_PRIVACY_TEST === "1") {
  await import("../test-utils/privacy-control-scenarios");
} else {
  test("privacy panel, proxy, and CLI pass the isolated end-to-end scenarios", () => {
    const result = Bun.spawnSync([process.execPath, "--no-env-file", "test", import.meta.path], {
      env: { PASTEGUARD_ISOLATED_PRIVACY_TEST: "1" },
    });
    if (!result.success) throw new Error(result.stderr.toString());
  });
}
