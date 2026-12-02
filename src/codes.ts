/**
 * IANA TLS registry codes used to project profile names onto wire values.
 *
 * These are the canonical 2-byte codes from the IANA TLS parameter registries.
 * Only the codes referenced by the shipped profiles are mapped here — an
 * unknown name is a bug in a profile definition and surfaces as a
 * {@link ProfileError} at projection time, so the tables double as an
 * allow-list that keeps profile data honest.
 *
 * ┌─────────────────────────────────────────────────────────────────────────┐
 * │ DUPLICATED IN @browsercore/tls/src/iana/                                 │
 * │                                                                         │
 * │ The same IANA tables exist in @browsercore/tls (cipher-suites.ts,       │
 * │ named-groups.ts, signature-schemes.ts, versions.ts). This is            │
 * │ intentional — no dependency between the two packages. When adding a     │
 * │ new cipher suite, named group, or signature scheme, update BOTH copies. │
 * │ (@browsercore/tls's signature-schemes.ts copy is in development; the    │
 * │ three rsa_pss_pss_* names are this package's to add first.)             │
 * │ The IANA TLS registries barely change (once every few years), so the    │
 * │ maintenance cost of two copies is lower than a shared package.          │
 * └─────────────────────────────────────────────────────────────────────────┘
 *
 * Registries:
 *   - Cipher suites: tls-parameters.xhtml#tls-parameters-4
 *   - Named groups:   tls-parameters.xhtml#tls-parameters-8
 *   - Signature schemes: tls-parameters.xhtml#tls-parameters-16
 */

import { ProfileError } from "./errors.js";

/**
 * The name Chrome/Edge use in their cipher list to mark a GREASE slot (RFC 8701).
 * The real value is randomized per-connection (0x0a0a..0xfafa); validation accepts
 * any GREASE-pattern byte pair at a slot marked with this placeholder.
 *
 * @see cipherSuiteToWire which throws if an unknown name is projected.
 */
export const CIPHER_GREASE_PLACEHOLDER = "TLS_GREASE_RESERVED_0";

/**
 * Selected IANA TLS Cipher Suite codes, keyed by the canonical suite name used in profiles.
 *
 * Only the codes referenced by the shipped profiles are mapped here — an unknown name
 * is a bug in a profile definition and surfaces as a {@link ProfileError} at projection
 * time, so the table doubles as an allow-list that keeps profile data honest.
 *
 * @see https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4
 */
export const CIPHER_SUITE_CODES: Readonly<Record<string, number>> = {
    // GREASE: real value is randomized per-connection (0x0a0a..0xfafa). We use the
    // first canonical GREASE code for the expected representation; validation
    // accepts any GREASE-pattern value at a GREASE slot.
    [CIPHER_GREASE_PLACEHOLDER]: 0x0a0a,
    TLS_AES_128_GCM_SHA256: 0x1301,
    TLS_AES_256_GCM_SHA384: 0x1302,
    TLS_CHACHA20_POLY1305_SHA256: 0x1303,
    TLS_AES_128_CCM_SHA256: 0x1304,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: 0xc02b,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: 0xc02f,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: 0xc02c,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: 0xc030,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: 0xcca9,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: 0xcca8,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: 0xc013,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: 0xc014,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: 0xc009,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: 0xc00a,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: 0xc023,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: 0xc024,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: 0xc027,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: 0xc028,
    TLS_RSA_WITH_AES_128_GCM_SHA256: 0x009c,
    TLS_RSA_WITH_AES_256_GCM_SHA384: 0x009d,
    TLS_RSA_WITH_AES_128_CBC_SHA: 0x002f,
    TLS_RSA_WITH_AES_256_CBC_SHA: 0x0035,
    TLS_RSA_WITH_AES_128_CBC_SHA256: 0x003c,
    TLS_RSA_WITH_AES_256_CBC_SHA256: 0x003d,
    // Safari legacy tail: 3DES ciphers (RFC 3268). BoringSSL dropped these, but
    // curl-impersonate restores them so Safari's ClientHello matches byte-for-byte.
    TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: 0xc008,
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: 0xc012,
    TLS_RSA_WITH_3DES_EDE_CBC_SHA: 0x000a,
};

/** Selected IANA TLS Supported Groups (named groups) codes.
 * @see https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8
 */
export const NAMED_GROUP_CODES: Readonly<Record<string, number>> = {
    x25519: 0x001d,
    secp256r1: 0x0017,
    secp384r1: 0x0018,
    secp521r1: 0x0019,
    ffdhe2048: 0x0100,
    ffdhe3072: 0x0101,
    // Chrome 124+ adds the hybrid post-quantum group. The draft Kyber768 code
    // (0x6399) shipped in Chrome 124–130; the final MLKEM768 code (0x11ec) has
    // been used since Chrome 131. Both appear at the front of the group list.
    X25519Kyber768: 0x6399,
    X25519MLKEM768: 0x11ec,
};

/** Selected IANA TLS SignatureScheme codes.
 * @see https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-16
 */
export const SIGNATURE_SCHEME_CODES: Readonly<Record<string, number>> = {
    ecdsa_secp256r1_sha256: 0x0403,
    ecdsa_secp384r1_sha384: 0x0503,
    ecdsa_secp521r1_sha512: 0x0603,
    ecdsa_sha1: 0x0203,
    rsa_pss_rsae_sha256: 0x0804,
    rsa_pss_rsae_sha384: 0x0805,
    rsa_pss_rsae_sha512: 0x0806,
    // Real Chrome 158 offers 0x0904/0x0905/0x0906 at the head of
    // signature_algorithms (after a GREASE value); the capture and the
    // cross-repo @browsercore/tls table call them rsa_pss_pss_sha256/384/512,
    // so the profile maps these names to those bytes.
    //
    // Registry caveat (verified 2026-12-02): the live IANA "TLS SignatureScheme"
    // registry (https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv)
    // lists rsa_pss_pss_sha256/384/512 at 0x0809/0x080A/0x080B and 0x0904/0x0905/
    // 0x0906 as mldsa44/65/87. The brief's "RFC 8463 section 3" citation is the
    // wrong document — RFC 8463 is "A New Cryptographic Signature Method for
    // DomainKeys Identified Mail (DKIM)" and defines no TLS SignatureScheme
    // values. The profile must reproduce the captured bytes, so the capture's
    // names are kept; the mismatch is recorded in the handoff report.
    rsa_pss_pss_sha256: 0x0904,
    rsa_pss_pss_sha384: 0x0905,
    rsa_pss_pss_sha512: 0x0906,
    rsa_pkcs1_sha256: 0x0401,
    rsa_pkcs1_sha384: 0x0501,
    rsa_pkcs1_sha512: 0x0601,
    rsa_pkcs1_sha1: 0x0201,
    ed25519: 0x0807,
};

/** IANA TLS ProtocolVersion codes for the supported_versions extension. */
export const VERSION_CODES: Readonly<Record<string, number>> = {
    "TLS 1.3": 0x0304,
    "TLS 1.2": 0x0303,
    "TLS 1.1": 0x0302,
    "TLS 1.0": 0x0301,
};

/**
 * Map a cipher-suite name to its 2-byte IANA wire code.
 *
 * This is the single projection seam from a profile's cipher name to the bytes
 * a ClientHello carries. It throws on an unknown name rather than returning a
 * sentinel: 0x0000 would be ambiguous (it collides with
 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV), and a silent default would hide a bug in
 * a profile definition. An unknown name is therefore always an error here,
 * never a 0x0000 fallback.
 *
 * @param name - Canonical cipher-suite name as used in a {@link TlsProfile}
 *   (e.g. `"TLS_AES_128_GCM_SHA256"`).
 * @returns The 2-byte IANA code for the cipher suite.
 * @throws {ProfileError} With kind `"UnknownCipherSuite"` if the name is not
 *   in {@link CIPHER_SUITE_CODES}.
 *
 * @example
 * ```ts
 * cipherSuiteToWire("TLS_AES_128_GCM_SHA256"); // 0x1301
 * cipherSuiteToWire("TLS_GREASE_RESERVED_0");  // 0x0a0a (placeholder)
 * ```
 *
 * @see CIPHER_SUITE_CODES for the full code table.
 * @since 0.1.0
 */
export function cipherSuiteToWire(name: string): number {
    const code = CIPHER_SUITE_CODES[name];
    if (code === undefined) {
        throw new ProfileError("UnknownCipherSuite", `Unknown cipher suite: ${name}`);
    }
    return code;
}
