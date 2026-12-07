// SPDX-License-Identifier: MIT OR Apache-2.0
// A thin wrapper over the WebAssembly verifier. It adds no verification logic of its own: every
// answer is computed inside the module, which has no imports (no network, clock or file access).
async function sha256Hex(bytes) {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
function toBase64(b) {
    let s = "";
    for (const x of b)
        s += String.fromCharCode(x);
    return btoa(s);
}
/** Loads the module from its bytes (and records their hash), or from a Response. */
export async function load(source) {
    const bytes = source instanceof Response ? await source.arrayBuffer() : source;
    const moduleSha256 = await sha256Hex(bytes);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return bind(instance, moduleSha256);
}
/**
 * Loads the module synchronously (Node, workers). The module's hash is not computed here: pass the hash you pinned as
 * `expectedSha256` and compare it yourself with a hash of the bytes you loaded, or leave it null.
 */
export function loadSync(bytes, moduleSha256 = null) {
    const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), {});
    return bind(instance, moduleSha256);
}
function bind(instance, moduleSha256) {
    const x = instance.exports;
    const put = (b) => {
        const p = x.pc_alloc(b.length);
        new Uint8Array(x.memory.buffer, p, b.length).set(b);
        return p;
    };
    const runText = (kind, inputJson) => {
        const k = enc.encode(kind), i = enc.encode(inputJson);
        const kp = put(k), ip = put(i);
        const rp = x.pc_run(kp, k.length, ip, i.length);
        x.pc_free(kp, Math.max(k.length, 1));
        x.pc_free(ip, Math.max(i.length, 1));
        const total = x.pc_result_len(rp);
        const out = dec.decode(new Uint8Array(x.memory.buffer, rp + 4, total - 4).slice());
        x.pc_free(rp, total);
        return out;
    };
    const run = (kind, input) => JSON.parse(runText(kind, JSON.stringify(input)));
    return {
        moduleSha256, runText, run,
        verifyBundle: (bundle) => run("bundle", { bundle }),
        verifyReceipt: (receipt, keys) => run("receipt", { receipt, keys }),
        verifyExport: (exportDoc, tsaCertificates = []) => run("export", { export: exportDoc, tsa_certificates: tsaCertificates }),
        verifyTimestampToken: (token, expected, roots = []) => run("timestamp_token", { token, expected_sha256: expected, trusted_certificates: roots }),
        verifyAuditChain: (entries, previousHead = null) => run("audit_chain", { entries, previous_head: previousHead }),
        verifySignature: (alg, publicKey, data, signature) => (run("signature", { alg, public_key: publicKey, data: toBase64(data), signature })).valid === true,
        clearSign: (descriptor, receipt, keys, transaction) => run("clear_sign", { descriptor, receipt, keys, transaction }),
        authScheme: (id) => run("auth_scheme", { id }),
        checkState: (key, records, keys) => run("state_ledger", { key, records, keys }),
    };
}
/** The capabilities this module declares; vectors that require others are skipped. */
export const CAPABILITIES = ["es256", "clear_sign", "rfc3161"];
