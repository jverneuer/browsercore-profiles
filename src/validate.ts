/**
 * Profile validation against real captures.
 *
 * Real Wireshark / JA4 captures are produced later by the testing package; this
 * module is the reusable utility that consumes them. It projects a profile's TLS
 * fields onto the wire values a ClientHello would carry, then compares those
 * expectations to a captured ClientHello, reporting diffs.
 *
 * A key honesty: GREASE (RFC 8701) values are randomized per-connection, so a
 * profile cannot predict the exact GREASE bytes. We handle this where the data
 * lets us — cipher suites mark GREASE slots with a named placeholder, so a
 * GREASE slot in the profile matches any GREASE-pattern byte pair in the
 * capture; named-group lists (key_share / supported_groups) and
 * supported_versions are diffed with the capture's GREASE-pattern entries
 * skipped for greasing profiles; a leading
 * GREASE value is likewise accepted at the head of signature_algorithms when
 * the profile sets `greaseSignatureAlgorithms`; and GREASE extension types in
 * the capture are skipped for greasing profiles. Extension TYPES are compared
 * element-by-element by default (order is the primary fingerprint signal); real
 * Chrome permutes its extension order per connection, so
 * {@link validateProfileAgainstCapture} takes `{ ignoreExtensionOrder: true }`
 * to compare the types as a multiset for a permuted capture. See the
 * per-field comments below.
 */

import type { BrowserProfile } from "./types.js";
import type { ProfileDiff } from "./diff.js";
import { ProfileError } from "./errors.js";
import {
    CIPHER_GREASE_PLACEHOLDER,
    CIPHER_SUITE_CODES,
    NAMED_GROUP_CODES,
    SIGNATURE_SCHEME_CODES,
    VERSION_CODES,
} from "./codes.js";

/** A captured ClientHello, as parsed out of a packet capture by the testing package. */
export interface TlsCapture {
    /** Offered cipher suites as IANA 2-byte codes, in wire order. */
    readonly cipherSuites: readonly number[];
    /** Extension type codes present, in wire order. */
    readonly extensionTypes: readonly number[];
    /** Supported versions advertised, as 2-byte codes, highest first. */
    readonly supportedVersions: readonly number[];
    /** Key-share named-group ids offered in the key_share extension. */
    readonly keyShareGroups: readonly number[];
    /**
     * Named-group ids advertised in supported_groups. Superset of
     * {@link keyShareGroups}. Absent when the capture tool doesn't record them.
     */
    readonly keyShareAdvertisedGroups?: readonly number[];
    /** Signature algorithm codes offered. */
    readonly signatureAlgorithms: readonly number[];
    /** EC point formats observed (wire codes). Absent when the capture tool doesn't record them. */
    readonly ecPointFormats?: readonly number[];
    /** compress_certificate algorithms observed (wire codes). Absent when not recorded. */
    readonly compressCertificateAlgorithms?: readonly number[];
    /**
     * Extension bodies keyed by ExtensionType code, as lowercase hex. Absent
     * when the capture tool doesn't record bodies. Only the profile's
     * {@link TlsProfile.opaqueExtensions} entries are compared against it.
     */
    readonly extensionBodies?: Readonly<Record<number, string>>;
    /** Whether the ClientHello used GREASE randomization. */
    readonly grease: boolean;
    /** Optional JA3 / JA4 strings, when the capture tool computed them. */
    readonly ja3?: string;
    readonly ja4?: string;
}

/** The wire values a profile's ClientHello is expected to carry. */
export interface ClientHelloExpected {
    /** Cipher suites as IANA 2-byte codes, in wire order. */
    readonly cipherSuites: readonly number[];
    /** Extension type codes, in wire order. */
    readonly extensionTypes: readonly number[];
    /** Supported versions as 2-byte codes, highest first. */
    readonly supportedVersions: readonly number[];
    /** Key-share named-group ids. */
    readonly keyShareGroups: readonly number[];
    /**
     * Named-group ids advertised in supported_groups. Undefined when the
     * profile doesn't split advertised from shared groups (consumers then
     * derive advertised = keyShareGroups).
     */
    readonly keyShareAdvertisedGroups?: readonly number[];
    /** Signature algorithm codes. */
    readonly signatureAlgorithms: readonly number[];
    /** EC point formats offered (wire codes). Undefined when the profile doesn't specify them. */
    readonly ecPointFormats?: readonly number[];
    /** compress_certificate algorithms offered (wire codes). Undefined when unspecified. */
    readonly compressCertificateAlgorithms?: readonly number[];
    /** Whether GREASE randomization is expected. */
    readonly grease: boolean;
    /** SNI hostname the client would send, derived from the connection target. */
    readonly sni: string;
}

/** Validation / projection failure (unknown profile value, bad capture, etc.). */
export class ValidationError extends ProfileError {
    public override readonly kind = "ValidationError" as const;

    /**
     * @param message - Description of what failed to validate or project.
     * @param options - `cause` wraps the underlying error.
     */
    constructor(message: string, options?: { cause?: Error }) {
        super("ValidationError", message, options);
        this.name = "ValidationError";
    }
}

/**
 * Outcome of validating a profile against a captured ClientHello.
 *
 * Produced by {@link validateProfileAgainstCapture}.
 */
export interface ValidationResult {
    /** True when every field matches (respecting GREASE randomization for cipher suites). */
    readonly ok: boolean;
    /** Empty when `ok` is true; otherwise one {@link ProfileDiff} per mismatched field. */
    readonly diffs: ProfileDiff[];
}

function lookupCode(
    map: Readonly<Record<string, number>>,
    name: string,
    field: string,
): number {
    const code = map[name];
    if (code === undefined) {
        throw new ValidationError(`Unknown ${field}: ${name}`);
    }
    return code;
}

/** Map a cipher-suite name to its 2-byte IANA code. */
function mapCipherSuite(name: string): number {
    return lookupCode(CIPHER_SUITE_CODES, name, "cipher suite");
}

/** Map a named-group name to its IANA id. */
function mapNamedGroup(name: string): number {
    return lookupCode(NAMED_GROUP_CODES, name, "named group");
}

/** Map a signature-scheme name to its IANA code. */
function mapSignatureScheme(name: string): number {
    return lookupCode(SIGNATURE_SCHEME_CODES, name, "signature scheme");
}

/** Map a TLS version string to its 2-byte wire code. */
function mapVersion(name: string): number {
    return lookupCode(VERSION_CODES, name, "TLS version");
}

/**
 * Extension types the stack encodes from other profile fields (or derives
 * itself), so an opaque extension must never claim one.
 *
 * Mirrors `ExtensionType` in `@browsercore/tls` (src/extensions/extensions.ts)
 * — the types its ClientHello builder knows: server_name, status_request,
 * supported_groups, ec_point_formats, signature_algorithms, use_srtp, ALPN,
 * application_settings (both codepoints), ECH, SCT, EMS, compress_certificate,
 * session_ticket, pre_shared_key, early_data, supported_versions, cookie, psk
 * modes, key_share, padding, renegotiation_info. Kept as a local copy because
 * the two packages deliberately share no dependency (see codes.ts).
 */
const STACK_ENCODED_EXTENSION_TYPES: ReadonlySet<number> = new Set([
    0, 5, 10, 11, 13, 14, 16, 18, 21, 23, 27, 35, 41, 42, 43, 44, 45, 51, 65281,
    17513, 17613, 65037,
]);

/** Lowercase hex, even length (an empty body is valid). */
const HEX_BODY_PATTERN = /^[0-9a-f]*$/u;

/**
 * Validate a profile's {@link TlsProfile.opaqueExtensions} against its
 * {@link TlsProfile.extensionOrder}.
 *
 * Rules (each enforced here so every consumer fails the same way):
 *   - the extension `type` must appear in `extensionOrder` (its position there
 *     is its wire position);
 *   - the `type` must not be one the stack encodes from other fields;
 *   - the same `type` must not be listed twice;
 *   - the `body` must be even-length lowercase hex.
 *
 * @throws {ValidationError} On the first violated rule.
 */
function validateOpaqueExtensions(profile: BrowserProfile): void {
    const opaque = profile.tls.opaqueExtensions;
    if (opaque === undefined) {
        return;
    }
    const seen = new Set<number>();
    for (const extension of opaque) {
        const type = extension.type;
        const wire = `0x${type.toString(16)}`;
        if (!profile.tls.extensionOrder.includes(type)) {
            throw new ValidationError(
                `opaque extension type ${type} (${wire}) is not in tls.extensionOrder ` +
                    "(its position there is its wire position)",
            );
        }
        if (STACK_ENCODED_EXTENSION_TYPES.has(type)) {
            throw new ValidationError(
                `opaque extension type ${type} (${wire}) is encoded by the stack from other ` +
                    "profile fields; do not list it in tls.opaqueExtensions",
            );
        }
        if (seen.has(type)) {
            throw new ValidationError(
                `opaque extension type ${type} (${wire}) is listed more than once`,
            );
        }
        seen.add(type);
        if (extension.body.length % 2 !== 0 || !HEX_BODY_PATTERN.test(extension.body)) {
            throw new ValidationError(
                `opaque extension type ${type} (${wire}) body must be even-length lowercase hex`,
            );
        }
    }
}

/**
 * Project a profile's TLS fields onto the wire values its ClientHello should
 * carry for a connection to `serverName`.
 *
 * Extension order is taken verbatim from the profile (already stored as wire
 * codes), since extension order is a fingerprint signal. Cipher suites, named
 * groups, signature schemes, and TLS versions are projected through the IANA
 * code tables in {@link codes.ts}. Opaque extensions are validated (not
 * projected — their bodies are already wire bytes).
 *
 * @param profile - The {@link BrowserProfile} to project.
 * @param serverName - The SNI server name the connection targets.
 * @returns The {@link ClientHelloExpected} wire values.
 * @throws {ValidationError} If the profile references an unknown cipher suite,
 *   named group, signature scheme, or TLS version, or carries an invalid
 *   opaque extension.
 *
 * @example
 * ```ts
 * const expected = buildExpectedClientHello(chrome140, "example.com");
 * // expected.cipherSuites = [0x1301, 0x1302, ...]
 * ```
 *
 * @since 0.1.0
 */
export function buildExpectedClientHello(
    profile: BrowserProfile,
    serverName: string,
): ClientHelloExpected {
    validateOpaqueExtensions(profile);
    return {
        cipherSuites: profile.tls.cipherSuites.map(mapCipherSuite),
        extensionTypes: Array.from(profile.tls.extensionOrder),
        supportedVersions: profile.tls.supportedVersions.map(mapVersion),
        keyShareGroups: profile.tls.keyShareGroups.map(mapNamedGroup),
        signatureAlgorithms: profile.tls.signatureAlgorithms.map(mapSignatureScheme),
        grease: profile.tls.grease,
        // Conditionally spread optional fields so absent properties are truly
        // absent (exactOptionalPropertyTypes forbids assigning undefined).
        ...(profile.tls.keyShareAdvertisedGroups
            ? {
                  keyShareAdvertisedGroups: profile.tls.keyShareAdvertisedGroups.map(
                      mapNamedGroup,
                  ),
              }
            : {}),
        ...(profile.tls.ecPointFormats
            ? { ecPointFormats: Array.from(profile.tls.ecPointFormats) }
            : {}),
        ...(profile.tls.compressCertificateAlgorithms
            ? { compressCertificateAlgorithms: Array.from(profile.tls.compressCertificateAlgorithms) }
            : {}),
        sni: serverName,
    };
}

/**
 * A 2-byte value matches the GREASE pattern 0x?a?a (high byte === low byte).
 * RFC 8701 reserves the range 0x0a0a..0xfafa in steps of 0x1010, so values below
 * 0x0a0a (notably 0x0000) are excluded even though they share the high===low
 * byte shape.
 */
function isGreaseValue(v: number): boolean {
    return v >= 0x0a0a && (v >> 8) === (v & 0xff);
}

/**
 * Element-wise diff of two numeric arrays, reporting one {@link ProfileDiff} per
 * mismatched index (including length differences).
 */
function diffNumberArray(
    path: string,
    expected: readonly number[],
    actual: readonly number[],
    out: ProfileDiff[],
): void {
    const n = Math.max(expected.length, actual.length);
    for (let i = 0; i < n; i++) {
        const e = expected[i];
        const c = actual[i];
        if (e !== c) {
            out.push({ path: `${path}[${i}]`, a: e, b: c });
        }
    }
}

/**
 * Diff a wire-order list with GREASE awareness. Profiles never carry GREASE
 * values — the profile's `grease` flag drives those randomized slots (see the
 * convention note in profiles/chrome.ts) — so for a greasing profile the
 * capture's GREASE-pattern entries are skipped rather than counted as
 * mismatches. Everything else is diffed in wire order.
 *
 * Used for named-group lists (key_share / supported_groups, whose GREASE slot
 * the stack injects from the `grease` flag) and for supported_versions (same
 * rule: the capture prefixes a GREASE value).
 */
function diffGreaseAwareArray(
    path: string,
    profileGreased: boolean,
    expected: readonly number[],
    capture: readonly number[],
    out: ProfileDiff[],
): void {
    const captureValues = profileGreased
        ? capture.filter((v) => !isGreaseValue(v))
        : [...capture];
    diffNumberArray(path, expected, captureValues, out);
}

/** Diff cipher suites with GREASE awareness: a GREASE slot matches any GREASE-pattern value. */
function diffCipherSuites(
    profile: BrowserProfile,
    expected: readonly number[],
    capture: readonly number[],
    out: ProfileDiff[],
): void {
    const n = Math.max(expected.length, capture.length);
    for (let i = 0; i < n; i++) {
        const path = `tls.cipherSuites[${i}]`;
        const e = expected[i];
        const c = capture[i];
        const greaseSlot = profile.tls.cipherSuites[i] === CIPHER_GREASE_PLACEHOLDER;
        if (greaseSlot) {
            // Profile reserves a GREASE slot; accept any GREASE-pattern value, but a
            // missing or non-GREASE value is still a mismatch.
            if (c === undefined || !isGreaseValue(c)) {
                out.push({ path, a: e, b: c });
            }
            continue;
        }
        if (e !== c) {
            out.push({ path, a: e, b: c });
        }
    }
}

/**
 * Diff extension TYPES, skipping GREASE-pattern types in a greasing profile's
 * capture (the profile stores no placeholder for those randomized slots).
 *
 * The DEFAULT is an element-by-element comparison: extension order is the
 * primary fingerprint signal, and for clients that do not permute it
 * (curl-impersonate, Firefox, Safari) a wrong `extensionOrder` must surface as
 * a diff. Real Chrome is different — it permutes its extension order per
 * connection (`tls_permute_extensions`; the chrome-158 capture shows 39
 * distinct wire orders over the same 17-extension set), so for a Chrome capture
 * only the SET is observable. Pass `{ ignoreExtensionOrder: true }` to compare
 * the types as a multiset (equal counts, no missing, no extra) instead of by
 * position.
 */
function diffExtensionTypes(
    profileGreased: boolean,
    expected: readonly number[],
    capture: readonly number[],
    out: ProfileDiff[],
    options?: { readonly ignoreExtensionOrder?: boolean },
): void {
    const captureTypes = profileGreased
        ? capture.filter((v) => !isGreaseValue(v))
        : [...capture];
    if (options?.ignoreExtensionOrder === true) {
        const remaining = new Map<number, number>();
        for (const type of captureTypes) {
            remaining.set(type, (remaining.get(type) ?? 0) + 1);
        }
        for (const type of expected) {
            const count = remaining.get(type) ?? 0;
            if (count === 0) {
                out.push({
                    path: `tls.extensionTypes.missing(0x${type.toString(16)})`,
                    a: type,
                    b: undefined,
                });
                continue;
            }
            remaining.set(type, count - 1);
        }
        for (const [type, count] of remaining) {
            if (count > 0) {
                out.push({
                    path: `tls.extensionTypes.extra(0x${type.toString(16)})`,
                    a: undefined,
                    b: type,
                });
            }
        }
        return;
    }
    diffNumberArray("tls.extensionTypes", expected, captureTypes, out);
}

/**
 * Diff signature algorithms, accepting a leading GREASE value when the profile
 * sets `greaseSignatureAlgorithms` (RFC 8701 — the value is randomized per
 * connection and drawn independently of the other GREASE slots, so the profile
 * cannot predict it). The GREASE slot is not part of the profile's
 * `signatureAlgorithms` list; it is prepended on the wire. This is the same
 * rule {@link diffCipherSuites} applies to GREASE cipher slots.
 *
 * RFC 8701 §2 reserves these values for "extensions, named groups, signature
 * algorithms, and versions": "The following values are reserved as GREASE
 * values for extensions, named groups, signature algorithms, and versions:"
 * (0x0A0A, 0x1A1A, … 0xFAFA).
 */
function diffSignatureAlgorithms(
    profile: BrowserProfile,
    expected: readonly number[],
    capture: readonly number[],
    out: ProfileDiff[],
): void {
    const greaseSlot = profile.tls.greaseSignatureAlgorithms === true;
    const expectedWithSlot: readonly (number | undefined)[] = greaseSlot
        ? [undefined, ...expected]
        : expected;
    const n = Math.max(expectedWithSlot.length, capture.length);
    for (let i = 0; i < n; i++) {
        const path = `tls.signatureAlgorithms[${i}]`;
        const e = expectedWithSlot[i];
        const c = capture[i];
        if (e === undefined && greaseSlot) {
            if (c === undefined || !isGreaseValue(c)) {
                out.push({ path, a: "<grease>", b: c });
            }
            continue;
        }
        if (e !== c) {
            out.push({ path, a: e, b: c });
        }
    }
}

/**
 * Validate a profile against a captured ClientHello.
 *
 * Projects the profile to expected wire values (via {@link buildExpectedClientHello})
 * and compares them field-by-field against the capture. Returns `ok: true` when
 * every field matches, and the list of diffs otherwise. GREASE randomization is
 * respected for cipher suites, named groups, supported versions, signature
 * algorithms (when the profile opts in) and extension types.
 *
 * Extension types are compared element-by-element by default: extension order
 * is the primary fingerprint signal, and for clients that do not permute it a
 * wrong `extensionOrder` must surface. Real Chrome permutes its extension order
 * per connection (`tls_permute_extensions`; the chrome-158 capture has 39
 * distinct wire orders over the same 17-extension set), so for a Chrome capture
 * pass `{ ignoreExtensionOrder: true }` to compare the types as a multiset
 * instead — only the set is observable there.
 *
 * SNI is not compared because captures do not record the destination hostname.
 *
 * @param profile - The {@link BrowserProfile} to validate.
 * @param capture - A {@link TlsCapture} parsed from a packet capture.
 * @param options - `{ ignoreExtensionOrder: true }` compares extension types as
 *   a multiset (for permuted Chrome captures); default false compares positionally.
 * @returns A {@link ValidationResult} indicating match/mismatch.
 * @throws {ValidationError} If the profile references an unknown cipher suite,
 *   named group, signature scheme, or TLS version, or carries an invalid
 *   opaque extension.
 *
 * @example
 * ```ts
 * const result = validateProfileAgainstCapture(chrome140, capture);
 * if (!result.ok) {
 *     for (const d of result.diffs) {
 *         console.log(`${d.path}: expected ${d.a}, got ${d.b}`);
 *     }
 * }
 * ```
 *
 * @see buildExpectedClientHello for the projection step.
 * @since 0.1.0
 */
export function validateProfileAgainstCapture(
    profile: BrowserProfile,
    capture: TlsCapture,
    options?: { readonly ignoreExtensionOrder?: boolean },
): ValidationResult {
    const expected = buildExpectedClientHello(profile, "");
    const diffs: ProfileDiff[] = [];

    diffCipherSuites(profile, expected.cipherSuites, capture.cipherSuites, diffs);
    diffExtensionTypes(
        profile.tls.grease,
        expected.extensionTypes,
        capture.extensionTypes,
        diffs,
        options,
    );
    diffGreaseAwareArray(
        "tls.supportedVersions",
        profile.tls.grease,
        expected.supportedVersions,
        capture.supportedVersions,
        diffs,
    );
    diffGreaseAwareArray(
        "tls.keyShareGroups",
        profile.tls.grease,
        expected.keyShareGroups,
        capture.keyShareGroups,
        diffs,
    );
    diffSignatureAlgorithms(profile, expected.signatureAlgorithms, capture.signatureAlgorithms, diffs);

    // Advertised (supported_groups) list: only diff when both the profile
    // splits it from the shared list and the capture records it. Captures that
    // predate the split fall back to the keyShareGroups comparison above.
    if (
        expected.keyShareAdvertisedGroups !== undefined &&
        capture.keyShareAdvertisedGroups !== undefined
    ) {
        diffGreaseAwareArray(
            "tls.keyShareAdvertisedGroups",
            profile.tls.grease,
            expected.keyShareAdvertisedGroups,
            capture.keyShareAdvertisedGroups,
            diffs,
        );
    }

    // Optional impersonation fields: only diff when both the profile and the
    // capture record them. Older captures may not include ecPointFormats or
    // compressCertificateAlgorithms, so absence from the capture is not a mismatch.
    if (expected.ecPointFormats !== undefined && capture.ecPointFormats !== undefined) {
        diffNumberArray("tls.ecPointFormats", expected.ecPointFormats, capture.ecPointFormats, diffs);
    }
    if (
        expected.compressCertificateAlgorithms !== undefined &&
        capture.compressCertificateAlgorithms !== undefined
    ) {
        diffNumberArray(
            "tls.compressCertificateAlgorithms",
            expected.compressCertificateAlgorithms,
            capture.compressCertificateAlgorithms,
            diffs,
        );
    }

    // Opaque extension bodies: only diff when the capture records bodies. The
    // profile's opaque body is already wire bytes (lowercase hex), so it is
    // compared verbatim. Absence from the capture is not a mismatch.
    for (const extension of profile.tls.opaqueExtensions ?? []) {
        const capturedBody = capture.extensionBodies?.[extension.type];
        if (capturedBody === undefined) {
            continue;
        }
        if (capturedBody !== extension.body) {
            diffs.push({
                path: `tls.opaqueExtensions[${extension.type}].body`,
                a: extension.body,
                b: capturedBody,
            });
        }
    }

    if (expected.grease !== capture.grease) {
        diffs.push({ path: "tls.grease", a: expected.grease, b: capture.grease });
    }

    return { ok: diffs.length === 0, diffs };
}
