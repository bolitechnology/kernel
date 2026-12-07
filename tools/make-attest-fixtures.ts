// SPDX-License-Identifier: MIT OR Apache-2.0
// Makes the SYNTHETIC attestation chains used by attest/test/android.test.ts: a test root (not any vendor's)
// and a leaf carrying a hand-built Android key description, so the security-level and boot-state policy can be
// tested with values real devices in the recorded samples do not show. Needs the openssl command line tool.
//   node --experimental-strip-types tools/make-attest-fixtures.ts
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const len = (n: number) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]));
const tlv = (tag: number | number[], body: Buffer) => Buffer.concat([Buffer.from(Array.isArray(tag) ? tag : [tag]), len(body.length), body]);
const seq = (...p: Buffer[]) => tlv(0x30, Buffer.concat(p));
const set = (...p: Buffer[]) => tlv(0x31, Buffer.concat(p));
const int = (n: number) => tlv(0x02, Buffer.from(n < 128 ? [n] : [n >> 8, n & 255]));
const enu = (n: number) => tlv(0x0a, Buffer.from([n]));
const oct = (b: Buffer | string) => tlv(0x04, Buffer.from(b));
const bool = (b: boolean) => tlv(0x01, Buffer.from([b ? 255 : 0]));
const ctx = (tag: number, inner: Buffer) => (tag < 31 ? tlv(0xa0 | tag, inner) : tlv([0xbf, 0x80 | (tag >> 7), tag & 0x7f], inner));

function description(o: { level: number; challenge: string; boot: number; locked: boolean; pkg: string; digest: Buffer }): Buffer {
  const rot = seq(oct(Buffer.alloc(32, 1)), bool(o.locked), enu(o.boot), oct(Buffer.alloc(32, 2)));
  const appId = seq(set(seq(oct(o.pkg), int(1))), set(oct(o.digest)));
  const tee = seq(ctx(1, set(int(2))), ctx(702, int(0)), ctx(704, rot));
  const sw = seq(ctx(709, oct(appId)));
  return seq(int(300), enu(o.level), int(300), enu(o.level), oct(o.challenge), oct(""), sw, tee);
}

const dir = mkdtempSync(join(tmpdir(), "attest-"));
const run = (...a: string[]) => execFileSync("openssl", a, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
try {
  run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "root.key");
  run("req", "-x509", "-new", "-key", "root.key", "-subj", "/CN=Synthetic test root (not a vendor root)", "-days", "36500", "-sha256", "-addext", "basicConstraints=critical,CA:TRUE", "-out", "root.pem");
  const digest = Buffer.alloc(32, 7);
  const variants: Record<string, { level: number; boot: number; locked: boolean }> = {
    "software": { level: 0, boot: 0, locked: true },
    "strongbox-verified": { level: 2, boot: 0, locked: true },
    "tee-verified": { level: 1, boot: 0, locked: true },
    "tee-unlocked": { level: 1, boot: 2, locked: false },
  };
  const out: Record<string, string> = { root: readFileSync(join(dir, "root.pem"), "utf8") };
  for (const [name, v] of Object.entries(variants)) {
    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", `${name}.key`);
    run("req", "-new", "-key", `${name}.key`, "-subj", "/CN=Synthetic Android Keystore Key", "-out", `${name}.csr`);
    const der = description({ ...v, challenge: "challenge-1", pkg: "com.example.app.test", digest });
    writeFileSync(join(dir, `${name}.ext`), `1.3.6.1.4.1.11129.2.1.17=DER:${der.toString("hex")}\n`);
    run("x509", "-req", "-in", `${name}.csr`, "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "36500", "-sha256", "-extfile", `${name}.ext`, "-out", `${name}.pem`);
    out[name] = readFileSync(join(dir, `${name}.pem`), "utf8");
  }
  writeFileSync(new URL("../attest/test/fixtures/synthetic-android.json", import.meta.url), JSON.stringify({ note: "SYNTHETIC: made by tools/make-attest-fixtures.ts with a test root; not a recorded device chain.", package: "com.example.app.test", signing_sha256: digest.toString("hex"), challenge: "challenge-1", ...out }, null, 1) + "\n");
} finally { rmSync(dir, { recursive: true, force: true }); }
