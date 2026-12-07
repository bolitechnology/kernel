export type Json = null | boolean | number | string | Json[] | {
    [key: string]: Json;
};
export interface Verifier {
    /** SHA-256 of the module's bytes, lower-case hex, when the module was loaded from bytes. */
    readonly moduleSha256: string | null;
    /** Runs one operation on JSON text and returns JSON text. */
    runText(kind: string, inputJson: string): string;
    /** Runs one operation on a value. */
    run<T = Json>(kind: string, input: unknown): T;
    verifyBundle(bundle: unknown): Json;
    verifyReceipt(receipt: unknown, keys: unknown): Json;
    verifyExport(exportDoc: unknown, tsaCertificates?: string[]): Json;
    /** Checks an RFC 3161 token (base64) over a SHA-256 (hex). */
    verifyTimestampToken(tokenBase64: string, expectedSha256: string, trustedCertificates?: string[]): Json;
    verifyAuditChain(entries: unknown, previousHead?: string | null): Json;
    verifySignature(alg: string, publicKey: string, data: Uint8Array, signature: string): boolean;
    clearSign(descriptor: unknown, receipt: unknown, keys: unknown, transaction: unknown): ClearSignResult;
    /** The AuthScheme descriptor for a scheme id (spec 14), or `{error:"unknown_scheme"}`. */
    authScheme(id: string): Json;
    /** Checks the ledger of one one-time or stateful key (spec 15). */
    checkState(key: {
        id: string;
        uses: number;
        signer_key: string;
    }, records: unknown, keys: unknown): StateVerdict;
}
export interface StateVerdict {
    ok: boolean;
    records: number;
    first_bad: number | null;
    reason: "malformed" | "wrong_key" | "attester" | "attestation" | "index_out_of_range" | "rollback" | "use_after_burn" | "reuse" | "status_transition" | null;
}
export interface ClearSignResult {
    valid: boolean;
    reason: string | null;
    title?: string;
    lines?: {
        label: string;
        value: string;
    }[];
    receipt_id?: string;
    descriptor_sha256?: string;
    transaction_sha256?: string;
    receipt_reason?: string | null;
    field?: string;
}
/** Loads the module from its bytes (and records their hash), or from a Response. */
export declare function load(source: BufferSource | Response): Promise<Verifier>;
/**
 * Loads the module synchronously (Node, workers). The module's hash is not computed here: pass the hash you pinned as
 * `expectedSha256` and compare it yourself with a hash of the bytes you loaded, or leave it null.
 */
export declare function loadSync(bytes: BufferSource, moduleSha256?: string | null): Verifier;
/** The capabilities this module declares; vectors that require others are skipped. */
export declare const CAPABILITIES: readonly string[];
