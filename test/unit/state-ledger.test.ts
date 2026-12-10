// SPDX-License-Identifier: MIT OR Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { StateLedger, StateRefusal, type StateKey } from "../../src/pq/state-ledger.ts";
import { attestationText } from "../../src/pure/state-ledger.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";

const operator = generateKey("ed25519");
const signer = generateKey("ed25519");
const signerKey = { id: "signer", algorithm: "ed25519", public_key: signer.publicKey };
const h = (s: string) => sha256Hex(s);
const fresh = (uses = 4) => { const l = new StateLedger(operator); l.register({ id: "k", scheme: "xmss-sha2-10-256", uses, signerKey }); return l; };
// The request hash is the canonical JSON hash; use simple objects whose canonical form is stable.
const req = (n: number) => ({ n });
const reqHash = (n: number) => sha256Hex(canonicalJson({ n }));
const refused = (fn: () => unknown, reason: string) => assert.throws(fn, (e: unknown) => e instanceof StateRefusal && e.reason === reason);
const used = (l: StateLedger, n: number, index: number, counter: number) => {
  const body = { key_id: "k", index, request_sha256: reqHash(n), status: "used" as const, counter, attested_by: "signer" };
  return l.markUsed("k", { request: req(n), signature: "x", index, counter, attestation: signer.sign(Buffer.from(attestationText(body))) });
};

test("reserve precedes signing: markUsed without a reservation is refused", () => {
  refused(() => used(fresh(), 1, 0, 1), "no_reservation");
});

test("reservation is a record the store can take before anything is signed (reserve, persist, then sign)", () => {
  const l = fresh();
  const { record } = l.reserve("k", reqHash(1));
  const taken = l.takeNew();
  assert.equal(taken.records[0]!.records[0]!.status, "reserved");
  assert.equal(record.index, 0);
});

test("crash between reserve and persist: the retried request gets the same index, and no other request can take it", () => {
  const l = fresh(1);
  l.reserve("k", reqHash(1)); // reserved, signer may have signed, nothing persisted/used
  assert.equal(l.reserve("k", reqHash(1)).created, false); // retry is idempotent
  refused(() => l.reserve("k", reqHash(2)), "reuse"); // another request never gets the index
  // after a reload that kept the reservation, the same holds
  const key = l.get("k").key;
  const l2 = new StateLedger(operator);
  l2.restore({ ...key, records: [...key.records] }, 1);
  refused(() => l2.reserve("k", reqHash(2)), "reuse");
});

test("burned and used indices are never reused", () => {
  const l = fresh(4);
  l.reserve("k", reqHash(1)); used(l, 1, 0, 1);
  refused(() => used(l, 1, 0, 2), "status_transition");
  refused(() => l.reserve("k", reqHash(2), 0), "reuse");
  l.burn("k", 2);
  refused(() => l.reserve("k", reqHash(3), 2), "use_after_burn");
  refused(() => l.reserve("k", reqHash(3), 3), "use_after_burn");
  assert.equal(l.reserve("k", reqHash(3)).record.index, 1);
});

test("concurrent signers racing for the same index: exactly one wins", async () => {
  const l = fresh(1);
  const results = await Promise.allSettled([1, 2, 3, 4].map((n) => Promise.resolve().then(() => l.reserve("k", reqHash(n), 0))));
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  assert.equal(results.filter((r) => r.status === "rejected").length, 3);
  assert.equal(l.get("k").key.records.length, 1);
});

test("racing without an index picks distinct indices", () => {
  const l = fresh(4);
  const idx = [1, 2, 3, 4].map((n) => l.reserve("k", reqHash(n)).record.index).sort();
  assert.deepEqual(idx, [0, 1, 2, 3]);
  refused(() => l.reserve("k", reqHash(5)), "exhausted");
});

test("rollback: a snapshot with fewer records than the store holds is refused on restore", () => {
  const l = fresh(4);
  l.reserve("k", reqHash(1)); used(l, 1, 0, 1); l.reserve("k", reqHash(2));
  const key = l.get("k").key;
  const old: StateKey = { ...key, records: key.records.slice(0, 1) }; // backup taken after the first reservation only
  const l2 = new StateLedger(operator);
  refused(() => l2.restore(old, 3), "rollback");
});

test("rollback: an older but self-consistent snapshot is refused against a high-water mark", () => {
  const l = fresh(4);
  l.reserve("k", reqHash(1)); used(l, 1, 0, 1); l.reserve("k", reqHash(2));
  const key = l.get("k").key;
  const floor = { records: key.records.length, counter: l.get("k").progress.counter };
  const old: StateKey = { ...key, records: key.records.slice(0, 1) };
  refused(() => new StateLedger(operator).restore(old, 1, floor), "rollback");
  // the current state restores fine
  new StateLedger(operator).restore({ ...key }, key.records.length, floor);
});

test("rollback: tampered or reordered stored records fail the consistency check", () => {
  const l = fresh(4);
  l.reserve("k", reqHash(1)); l.reserve("k", reqHash(2));
  const key = l.get("k").key;
  const swapped: StateKey = { ...key, records: [key.records[1]!, key.records[0]!] };
  assert.throws(() => new StateLedger(operator).restore(swapped, 0), /not consistent/);
});

test("rollback of the signer is detected by its state report and closes the key", () => {
  const l = fresh(4);
  l.reserve("k", reqHash(1)); used(l, 1, 0, 1);
  l.reserve("k", reqHash(2)); used(l, 2, 1, 2);
  const r = l.declareLost("k");
  assert.ok(r);
  assert.ok(l.isLost("k"));
  refused(() => l.reserve("k", reqHash(9)), "state_lost");
});
