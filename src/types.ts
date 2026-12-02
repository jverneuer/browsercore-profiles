/**
 * Domain types for @browsercore/profiles.
 *
 * Pure data: this package defines WHAT a browser fingerprint looks like, never
 * HOW to emit it on the wire. Protocol implementations (tls, http1, http2) read
 * these definitions and translate them into bytes / header order / settings frames.
 */

// ---------------------------------------------------------------------------
// Canonical ProfileId — re-exported from @browsercore/contracts.
//
// contracts 0.2.6 (src/models.ts) is the canonical home of the profile-id
// vocabulary (config-type-home unification, replaceability audit 2026-11-16,
// item #3 groundwork): ProfileId = RegisteredProfileId |
// (string & Record<never, never>) — the closed set of registry-shipped ids
// widened so runtime-registered custom ids (registerProfile) stay assignable
// while known ids keep literal autocomplete and typo-flagging.
//
// contracts exports ProfileId and — since contracts 0.2.7 (src/index.ts) —
// RegisteredProfileId from its package root. The closed set is still
// declared below — identical to contracts' union, which is itself derived
// from this package's registry (the registry is the source; contracts
// mirrors it for its own BrowserProfile.id). Re-exporting contracts'
// RegisteredProfileId beside ProfileId instead of the local declaration is
// a one-line change (tests/canonical-id.test.ts already pins set equality
// with the registry); until that switch is made deliberately, the local
// declaration stays this package's single source.
//
// The branded local definition (`string & { __brand: "ProfileId" }`) that
// used to live here is removed: consumers (fetch, tls, browsersmith) pass
// string literals, so the brand was never load-bearing for them, and the
// registry validates ids at RUNTIME regardless of the static type —
// UnknownProfileError is the typo guard, not the brand. Same name, wider
// (contracts-compatible) shape: public API unchanged for every caller that
// compiled against the brand.
// ---------------------------------------------------------------------------

import type { ProfileId } from "@browsercore/contracts";

export type { ProfileId };

/**
 * The closed set of registry-shipped profile ids — exactly the ids
 * src/registry.ts indexes at module evaluation.
 *
 * Literal autocomplete + typo-flagging; the canonical {@link ProfileId}
 * (contracts) widens it with the registerProfile extension point. Keep in
 * lockstep with contracts' RegisteredProfileId (src/models.ts) — the union
 * below is a verbatim mirror, and tests/canonical-id.test.ts fails if it
 * drifts from the registry data.
 */
export type RegisteredProfileId =
    | "chrome-120"
    | "chrome-128"
    | "chrome-140"
    | "chrome-158"
    | "edge-120"
    | "edge-128"
    | "firefox-120"
    | "firefox-128"
    | "firefox-135"
    | "safari-17"
    | "safari-18";

/** Known browser families. Discriminated-union literal set. */
export type ProfileName =
    | "chrome"
    | "firefox"
    | "safari"
    | "edge";

/**
 * TLS-layer fingerprint: everything a ClientHello reveals about the client.
 *
 * Stored as human-readable strings (cipher names, group names) and integer
 * arrays (extension order). Translation to wire bytes happens in the protocol
 * layers via {@link cipherSuiteToWire} and the IANA code tables in {@link codes.ts}.
 */
export interface TlsProfile {
    /** Ordered list of offered cipher suites (IANA names). Order matters for fingerprinting. */
    readonly cipherSuites: readonly string[];
    /** Order of TLS extensions in the ClientHello. */
    readonly extensionOrder: readonly number[];
    /** Supported TLS versions, highest first. */
    readonly supportedVersions: readonly string[];
    /**
     * Named groups actually shared in the TLS 1.3 key_share extension, in wire
     * order. A strict subset (or equal) of {@link keyShareAdvertisedGroups}.
     *
     * Real browsers share fewer groups than they advertise: Chrome 131+ shares
     * only X25519MLKEM768 + x25519 while advertising P-256/P-384 as well.
     * GREASE key-share slots are NOT listed here — the `grease` flag drives
     * them (values are randomized per connection, RFC 8701).
     */
    readonly keyShareGroups: readonly string[];
    /**
     * Named groups advertised in the supported_groups extension, in wire order
     * — the superset the browser claims to support. Distinct from
     * {@link keyShareGroups} (the groups actually shared in key_share).
     *
     * Cross-repo contract field: the name `keyShareAdvertisedGroups` is fixed.
     * Optional for backwards compatibility: when absent, consumers derive the
     * advertised list from `keyShareGroups` (the pre-0.2.4 behavior).
     * GREASE slots are not listed — the `grease` flag drives them.
     */
    readonly keyShareAdvertisedGroups?: readonly string[];
    /** Signature algorithms offered. */
    readonly signatureAlgorithms: readonly string[];
    /**
     * Extensions this stack does not interpret, sent verbatim on the wire.
     *
     * Each entry's `type` is the ExtensionType code and `body` is the extension
     * data as lowercase hex (an empty string is a valid empty body). The wire
     * position is the entry's position in {@link extensionOrder}: every `type`
     * listed here must also appear there. The stack encodes the types it knows
     * from the other fields, so an opaque `type` must not collide with one of
     * those (see validate.ts for the enforced set).
     *
     * Cross-repo contract field: the name `opaqueExtensions` is fixed, and the
     * body is hex here (the tls layer takes `Uint8Array`). Consumed by
     * `@browsercore/tls` through `@browsercore/fetch`. Optional: absent means
     * the profile sends no opaque extensions.
     */
    readonly opaqueExtensions?: readonly {
        readonly type: number;
        readonly body: string;
    }[];
    /**
     * Whether to prepend a GREASE value to the signature_algorithms extension
     * (RFC 8701). The value is randomized per connection and drawn
     * independently of the other GREASE slots, so it is not listed in
     * {@link signatureAlgorithms}.
     *
     * Cross-repo contract field: the name `greaseSignatureAlgorithms` is fixed.
     * Default false. Consumed by `@browsercore/tls` through
     * `@browsercore/fetch`.
     */
    readonly greaseSignatureAlgorithms?: boolean;
    /** record_size_limit extension value, if advertised. Absent when not sent. */
    readonly recordSizeLimit?: number;
    /** EC point formats offered. Chrome: [0x00 (uncompressed)]. */
    readonly ecPointFormats?: readonly number[];
    /** compress_certificate algorithms. Chrome: [0x02 (brotli)]. */
    readonly compressCertificateAlgorithms?: readonly number[];
    /** Record padding target in bytes. Chrome: 512. */
    readonly recordPadding?: number;
    /** Whether this browser randomizes with GREASE values (RFC 8701). */
    readonly grease: boolean;
}

/**
 * HTTP/2 SETTINGS + tuning parameters.
 *
 * Captures the values a client advertises in its initial SETTINGS frame and
 * the defaults it applies to stream priority / window sizing.
 */
export interface Http2Profile {
    /** HTTP/2 settings the client sends in its first SETTINGS frame. */
    readonly settings: Partial<Http2Settings>;
    /** Initial TCP-level / stream window size in bytes. */
    readonly initialWindowSize: number;
    /** SETTINGS_MAX_FRAME_SIZE advertised by the client. */
    readonly maxFrameSize: number;
    /** SETTINGS_HEADER_TABLE_SIZE advertised by the client. */
    readonly headerTableSize: number;
    /** Default stream weight (1-256). */
    readonly weight: number;
    /** Default priority dependency / exclusive flag, if any. */
    readonly priority?: Http2Priority;
    /** Wire order of SETTINGS ids (fingerprint signal). Chrome: [1, 2, 4, 6]. */
    readonly settingsOrder?: readonly number[];
    /** Whether to inject GREASE settings. Chrome: true. */
    readonly grease?: boolean;
    /** Connection-level WINDOW_UPDATE value in preface. Chrome: 15663105. */
    readonly connectionWindowUpdate?: number;
    /** Pseudo-header order. Chrome: ["method", "authority", "scheme", "path"]. */
    readonly pseudoHeaderOrder?: readonly string[];
    /**
     * Headers real browsers add to every HTTP/2 request but not to HTTP/1.1
     * (h2-only defaults, absent from {@link Http1Profile.defaultHeaders}).
     * Key order mirrors the browser's wire order.
     *
     * Cross-repo contract field: the name `http2DefaultHeaders` is fixed.
     * Optional: absent → consumers fall back to the HTTP/1.1 defaults.
     * Chrome 131+: { "priority": "u=0, i" }; Firefox 133+: additionally
     * { "te": "trailers" } (priority on Firefox landed in 133).
     */
    readonly http2DefaultHeaders?: Readonly<Record<string, string>>;
    /**
     * Priority block this profile sends on every request HEADERS frame:
     * HEADERS flags 0x20 (PRIORITY) plus the 5-byte block
     * ({@link Http2HeadersPriority}). Chrome sends one on every request
     * HEADERS — HEADERS flags 0x25 (END_STREAM | END_HEADERS | PRIORITY),
     * block `80 00 00 00 ff` — so its capture-backed profiles carry
     * `{ exclusive: true, streamDependency: 0, weight: 0xff }`.
     *
     * Cross-repo contract field: the name `headersPriority` is fixed, and
     * `weight` follows @browsercore/http2's `PriorityFields.weight`
     * convention (the on-wire byte 0–255, not the logical 1–256 of the
     * legacy {@link Http2Priority}). Optional: absent → consumers send no
     * priority block — the field is set only where a capture at the
     * profile's version backs it (edge-120/128 and firefox-120/128 have no
     * capture at their versions), and browsers that dropped h2 priorities
     * (Safari 26-era captures send HEADERS flags 0x05) stay absent.
     */
    readonly headersPriority?: Http2HeadersPriority;
}

/**
 * HTTP/2 numeric settings (RFC 9113 §6.5.1).
 *
 * These are the settings a client advertises in its SETTINGS frame; not every
 * browser sends all of them, so the type is used as `Partial<Http2Settings>`
 * in {@link Http2Profile}.
 */
export interface Http2Settings {
    readonly headerTableSize: number;
    readonly enablePush: boolean;
    readonly maxConcurrentStreams: number;
    readonly initialWindowSize: number;
    readonly maxFrameSize: number;
    readonly maxHeaderListSize: number;
    /**
     * SETTINGS_ENABLE_CONNECT_PROTOCOL (id 8), RFC 8441 §3 — value 1 advertises
     * the Extended CONNECT protocol (WebSocket-over-h2). Optional: only
     * browsers that send id 8 carry it (Safari 18.0–18.3 per the
     * curl-impersonate Safari 18.0 macOS capture). Value 0 = absent from the
     * wire (consumers must not serialize a 0).
     */
    readonly enableConnectProtocol?: number;
    /**
     * SETTINGS_NO_RFC7540_PRIORITIES (id 9), RFC 9113 §5.3 — value 1 tells the
     * peer the client does not use RFC 7540 priority frames/fields. Optional:
     * only browsers that send id 9 carry it (Safari 18+ per the curl-impersonate
     * Safari 18.0 macOS capture; Firefox 132+ similarly). Value 0 = absent from
     * the wire (consumers must not serialize a 0).
     */
    readonly noRfc7540Priorities?: number;
}

/** HTTP/2 stream priority descriptor. */
export interface Http2Priority {
    readonly streamDependency: number;
    readonly exclusive: boolean;
    readonly weight: number;
}

/**
 * The priority block a profile sends inside request HEADERS frames — the
 * HEADERS PRIORITY flag (0x20) plus its 5-byte payload: the exclusive bit,
 * the 31-bit stream dependency, and the 8-bit weight (RFC 7540 §6.2).
 *
 * `weight` is the on-wire byte 0–255, matching @browsercore/http2's
 * `PriorityFields.weight` convention (RFC 7540 §5.3.2: logical weight 1..256
 * encodes as wire value + 1, so Chrome's logical weight 256 is 0xff here).
 * This is deliberately distinct from {@link Http2Priority} and the top-level
 * `weight` tuning field, which use the 1–256 logical convention.
 */
export interface Http2HeadersPriority {
    /** Whether the stream dependency is exclusive (wire bit 0x80000000). */
    readonly exclusive: boolean;
    /** 31-bit id of the stream this HEADERS stream depends on (0 = no parent). */
    readonly streamDependency: number;
    /** On-wire weight byte (0–255; logical weight = value + 1, RFC 7540 §5.3.2). */
    readonly weight: number;
}

/**
 * HTTP/1.1-layer fingerprint: header defaults and ordering.
 *
 * Models the headers a browser sends on every request and the order in which
 * it serializes them — both are fingerprint signals.
 */
export interface Http1Profile {
    /** Default headers sent on every request, in order. */
    readonly defaultHeaders: Readonly<Record<string, string>>;
    /** Order in which headers are serialized (client-enforced). */
    readonly headerOrder: readonly string[];
    /** Connection header value. */
    readonly connection: "keep-alive" | "close";
    /** Accept-Encoding value sent by default. */
    readonly acceptEncoding: string;
}

/**
 * A complete browser fingerprint across all layers.
 *
 * Pure data — no protocol logic, no Node imports. The `id` uniquely identifies
 * this profile in the registry. Higher layers read these definitions and
 * translate them into wire bytes / header order / settings frames.
 */
export interface BrowserProfile {
    readonly id: ProfileId;
    /** Human-readable browser name. */
    readonly name: string;
    /** Browser version string (e.g. "140.0.7339.18"). */
    readonly version: string;
    readonly tls: TlsProfile;
    readonly http2: Http2Profile;
    readonly http1: Http1Profile;
}
