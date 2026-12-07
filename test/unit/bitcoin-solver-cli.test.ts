// SPDX-License-Identifier: MIT OR Apache-2.0
// The owned solver against Bitcoin Core regtest, through the SolverPort. Skipped unless BOLI_SOLVER_BIN names the built
// boli-solver binary and a bitcoind is found (PATH, or BOLI_BITCOIND_WSL). Uses the 64-bit debug level so it finishes in
// seconds; the 80-bit run is not part of this test. Regtest coins only.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { RegtestNode, dryRun, findBitcoind } from "../../src/bitcoin/regtest.ts";
import { CliSolver } from "../../src/bitcoin/solver-cli.ts";
import { buildTx } from "../../src/bitcoin/tx.ts";

const bin = process.env["BOLI_SOLVER_BIN"];
const cmd = findBitcoind();
const SKIP = !bin ? "BOLI_SOLVER_BIN not set: solver regtest test skipped" : !cmd ? "bitcoind not found: skipped" : false;

test("regtest: the owned solver's spend is accepted by consensus, mined, and tampering is rejected", { skip: SKIP, timeout: 300000 }, async () => {
  const keys = join(mkdtempSync(join(tmpdir(), "boli-keys-")), "keys.json");
  execFileSync(bin!, ["keygen", "--level", "debug-64", "--out", keys, "--seed", "5"]);
  const solver = new CliSolver({ binary: bin!, keysFile: keys, threads: 2, seed: 1 });
  const node = new RegtestNode(cmd!, 18951);
  await node.start();
  try {
    const { report, tx, template } = await dryRun(node, solver, { valueSats: 1_000_000n, feeSats: 5000n, bitLevel: "debug-64" });
    assert.equal(report.allowed, true, String(report.rejectReason));
    assert.equal(report.bitLevel, "debug-64");
    assert.ok((report.solverMs ?? -1) >= 0 && (report.trials ?? 0) > 0);
    assert.ok(report.vsize < 1200, `vsize ${report.vsize}`);

    // The solver's witness with the payment reduced by one satoshi must be rejected by the node (checked before the spend is mined).
    const stack = tx.hex; // the built transaction carries the witness; rebuild with a changed output through buildTx
    assert.ok(stack.length > 0);
    const witness = (await solver.solve(template, "debug-64"));
    assert.equal(witness.ok, true);
    if (!witness.ok) return;
    const less = { ...template, outputs: [{ ...template.outputs[0]!, valueSats: template.outputs[0]!.valueSats - 1n }] };
    const [bad] = await node.rpc<any[]>("testmempoolaccept", [[buildTx(less, witness.witness).hex]]);
    assert.equal(bad.allowed, false);
    assert.match(String(bad["reject-reason"]), /script|witness|signature|verif/i);
    const [good] = await node.rpc<any[]>("testmempoolaccept", [[buildTx(template, witness.witness).hex]]);
    assert.equal(good.allowed, true);

    // Mine it.
    const sent: string = await node.rpc("sendrawtransaction", [tx.hex]);
    const addr: string = await node.rpc("getnewaddress", [], "w");
    const [hash] = await node.rpc<string[]>("generatetoaddress", [1, addr], "w");
    assert.ok((await node.rpc("getblock", [hash])).tx.includes(sent));
  } finally { await node.stop(); }
});
