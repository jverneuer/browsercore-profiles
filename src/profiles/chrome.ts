/**
 * Chrome fingerprint definitions.
 *
 * Where each profile's values come from:
 *
 *   - chrome-120 / chrome-128 / chrome-140 come from the lwthiker/curl-impersonate
 *     wire captures (testing-worktree/captures/_probe/output/chrome*.json) and
 *     their reported ja3 / ja4 / peetprint fingerprints. chrome-140 is generated
 *     from the chrome-136 capture (chrome-120: ja3 698f6d684588ddc1217dfb4454916129,
 *     peetprint 8ad9325e12f531d2983b78860de7b0ec; chrome-131+: groups
 *     GREASE-4588-29-23-24, app_settings 17613). That curl-impersonate fingerprint
 *     is the one Cloudflare challenges even with a valid clearance
 *     (jverneuer/browsercore-profiles#70, jverneuer/browsersmith#88) — chrome-140's
 *     values are kept unchanged as the historical capture, warts and all.
 *   - chrome-158 comes from ONE real capture of Google Chrome 158.0.8127.91 on
 *     macOS arm64 (2026-12-02): 39 headless ClientHellos + HTTP/2 + HTTP/1.1,
 *     plus a headful run for the windowed user-agent / sec-ch-ua. It is not a
 *     curl-impersonate capture. What that capture cannot show (recordPadding,
 *     the meaning of the trust_anchors entries, the ECH GREASE prefix) is
 *     documented at the chrome158 definition below and in the README.
 *
 * HTTP/2 SETTINGS shape, the key_share split (shared vs advertised groups),
 * the h2-only `priority` header, and the request-HEADERS priority block are
 * verified against the chrome-131 oracle capture
 * (browsercore-testing/captures/chrome-131/
 * oracle_capture.reference.json, akamai h2 `1:65536;2:0;4:6291456;6:262144
 * |15663105|0|m,a,s,p`) and re-verified against the chrome-158 capture.
 *
 * Chrome permutes its extension order at runtime (tls_permute_extensions), so
 * `extensionOrder` stores the canonical pre-permutation seed that
 * curl-impersonate configures (the chrome-158 capture shows 39 distinct wire
 * orders over the same 17-extension set). The order was verified via a
 * curl_cffi capture against tls.peet.ws, which reports the normalized extension
 * sequence. GREASE slots are tracked separately via the `grease` flag; the
 * runtime randomizes the actual 0x?a?a values per RFC 8701.
 */

import type { BrowserProfile } from "../types.js";

/** TLS 1.3 GREASE placeholder cipher (0x?a?a) Chrome inserts at the top of the list. */
const GREASE = "TLS_GREASE_RESERVED_0";

/**
 * Canonical Chrome extension order (wire order, GREASE slots excluded).
 *
 * Captured via curl_cffi (curl-impersonate) against tls.peet.ws, which reports
 * the normalized order Chrome's BoringSSL emits before runtime extension
 * permutation (tls_permute_extensions). Notable: signature_algorithms (13)
 * leads, server_name (0) sits mid-list, and supported_groups (10) / ALPN (16)
 * trail near the end. The only version-dependent slot is application_settings:
 * 17513 (application_settings_old) through chrome ~131, then 17613
 * (application_settings) from chrome ~132 onward.
 *
 * Shared by Edge (Chromium-based) — see {@link ../profiles/edge.ts}.
 */
export const chromeExtensionOrder = (appSettings: number): readonly number[] => [
    13, 65037, appSettings, 45, 18, 35, 27, 0, 5, 11, 23, 51, 43, 65281, 10, 16,
];

/**
 * chrome-158 extension order — the chrome-140 seed (chromeExtensionOrder(17613))
 * with trust_anchors (0xca34 = 51764) inserted immediately after
 * signature_algorithms (13).
 *
 * Real Chrome permutes the wire order per connection (the capture shows 39
 * distinct orders over the same 17-extension set), so ONLY THE SET is
 * observable; any single position is consistent with the capture. This seed
 * keeps the canonical leading signature_algorithms slot and places the new
 * extension right after it.
 */
const chrome158ExtensionOrder: readonly number[] = (() => {
    const seed = chromeExtensionOrder(17613);
    const afterSignatureAlgorithms = seed.indexOf(13) + 1;
    return [
        ...seed.slice(0, afterSignatureAlgorithms),
        51764,
        ...seed.slice(afterSignatureAlgorithms),
    ];
})();

/** trust_anchors (0xca34) body captured from Chrome 158.0.8127.91 (186 bytes). */
const CHROME158_TRUST_ANCHORS_BODY =
    "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f";

const chromeTlsBase = {
    supportedVersions: ["TLS 1.3", "TLS 1.2"],
    signatureAlgorithms: [
        "ecdsa_secp256r1_sha256",
        "rsa_pss_rsae_sha256",
        "rsa_pkcs1_sha256",
        "ecdsa_secp384r1_sha384",
        "rsa_pss_rsae_sha384",
        "rsa_pkcs1_sha384",
        "rsa_pss_rsae_sha512",
        "rsa_pkcs1_sha512",
    ],
    grease: true,
    ecPointFormats: [0x00],
    compressCertificateAlgorithms: [0x02],
    recordPadding: 512,
} as const;

const chromeHttp2Base = {
    initialWindowSize: 6291456,
    maxFrameSize: 16384,
    headerTableSize: 65536,
    weight: 256,
    settingsOrder: [1, 2, 4, 6],
    // Real Chrome (131/140, per the tls.peet.ws oracle captures in
    // browsercore-testing) sends exactly SETTINGS ids [1, 2, 4, 6] — no
    // GREASE setting. A greased id made strict h2 servers (peet.ws) drop the
    // connection and diverged from the golden akamai h2 fingerprint.
    grease: false,
    connectionWindowUpdate: 15663105,
    pseudoHeaderOrder: ["method", "authority", "scheme", "path"],
    // Request-HEADERS priority block, byte-identical in every Chrome capture:
    // HEADERS flags 0x25 (END_STREAM | END_HEADERS | PRIORITY) and block
    // `80 00 00 00 ff` (exclusive, dependency 0, weight byte 0xff).
    //   - chrome-120: captures/_probe/output/chrome120.json sent_frames[2].
    //   - chrome-128: bracketed by chrome-124 (_probe/output/chrome124.json
    //     sent_frames[2]) and the chrome-131 oracle — all identical.
    //   - chrome-140: chrome-131 oracle (captures/chrome-131/
    //     oracle_capture.reference.json sent_frames[2]) and chrome-136
    //     (_probe/output/chrome136.json sent_frames[2]). Chromium makes the
    //     behaviour version-independent: net/spdy/spdy_session.cc
    //     `SpdySession::CreateHeaders` hardcodes `has_priority = true`,
    //     net/spdy/http2_priority_dependencies.cc pins dependency 0 +
    //     exclusive, and quiche `Spdy3PriorityToHttp2Weight` maps Chrome's
    //     top SPDY priority to logical weight 256 = wire byte 0xff.
    // `weight` is the on-wire byte (0–255), matching @browsercore/http2's
    // `PriorityFields.weight` — logical weight 256 is 0xff here.
    headersPriority: { exclusive: true, streamDependency: 0, weight: 0xff },
} as const;

/**
 * Chrome's actual SETTINGS frame payload. Real Chrome 131/140 sends exactly
 * four settings (akamai fingerprint `1:65536;2:0;4:6291456;6:262144` — see the
 * chrome-131 oracle capture in browsercore-testing). MAX_CONCURRENT_STREAMS (3)
 * and MAX_FRAME_SIZE (5) are NOT sent: 16384 is the RFC 9113 default, so
 * advertising it would diverge from the real SETTINGS frame. The top-level
 * `maxFrameSize` tuning value stays 16384 — Chrome still frames at that size,
 * it just omits the redundant setting.
 */
export const chromeHttp2Settings = {
    headerTableSize: 65536,
    enablePush: false,
    initialWindowSize: 6291456,
    maxHeaderListSize: 262144,
} as const;

const chromeHttp1Base = {
    connection: "keep-alive",
    acceptEncoding: "gzip, deflate, br",
    headerOrder: [
        "host",
        "connection",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "upgrade-insecure-requests",
        "user-agent",
        "accept",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "accept-encoding",
        "accept-language",
    ],
} as const;

const chromeCipherSuites: readonly string[] = [
    GREASE,
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
];

export const chrome120: BrowserProfile = {
    id: "chrome-120",
    name: "chrome",
    version: "120.0.6099.71",
    tls: {
        ...chromeTlsBase,
        extensionOrder: chromeExtensionOrder(17513),
        keyShareGroups: ["x25519", "secp256r1", "secp384r1"],
        cipherSuites: chromeCipherSuites,
    },
    http2: {
        ...chromeHttp2Base,
        settings: chromeHttp2Settings,
    },
    http1: {
        ...chromeHttp1Base,
        defaultHeaders: {
            "sec-ch-ua": '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
            "upgrade-insecure-requests": "1",
            "user-agent":
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "accept-language": "en-US,en;q=0.9",
        },
    },
};

export const chrome128: BrowserProfile = {
    id: "chrome-128",
    name: "chrome",
    version: "128.0.6613.137",
    tls: {
        ...chromeTlsBase,
        extensionOrder: chromeExtensionOrder(17513),
        // Deliberate deviation from the capture: real Chrome 124-130 offers the
        // draft X25519Kyber768 group (0x6399) with a 1216-byte hybrid share.
        // This stack has no Kyber backend, and it must not offer the group
        // without one — a classical-only share under the hybrid group id makes
        // strict peers (BoringSSL) reject the ClientHello with decode_error,
        // and advertising the group without a share makes servers that prefer
        // it send a HelloRetryRequest for it (both observed,
        // jverneuer/browsercore-tls#127). The profile therefore offers the
        // final X25519MLKEM768 (0x11ec) exactly as chrome-140 does: the same
        // share shape, only the two group ids differ from real Chrome 128.
        keyShareGroups: ["X25519MLKEM768", "x25519"],
        keyShareAdvertisedGroups: ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
        cipherSuites: chromeCipherSuites,
    },
    http2: {
        ...chromeHttp2Base,
        settings: chromeHttp2Settings,
    },
    http1: {
        ...chromeHttp1Base,
        defaultHeaders: {
            "sec-ch-ua": '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
            "upgrade-insecure-requests": "1",
            "user-agent":
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "accept-language": "en-US,en;q=0.9",
        },
    },
};

export const chrome140: BrowserProfile = {
    id: "chrome-140",
    name: "chrome",
    version: "140.0.7339.18",
    tls: {
        ...chromeTlsBase,
        extensionOrder: chromeExtensionOrder(17613),
        // Chrome 131+ shares exactly these in key_share (chrome-131 oracle:
        // GREASE 1-byte "00", X25519MLKEM768 1216B, x25519 32B). P-256/P-384
        // are advertised but never shared. The GREASE slot is injected at
        // runtime via the `grease` flag (randomized per RFC 8701).
        keyShareGroups: ["X25519MLKEM768", "x25519"],
        // supported_groups advertisement (chrome-131 oracle): GREASE, 4588,
        // 29, 23, 24 — the shared list plus secp256r1/secp384r1.
        keyShareAdvertisedGroups: ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
        cipherSuites: chromeCipherSuites,
    },
    http2: {
        ...chromeHttp2Base,
        settings: chromeHttp2Settings,
        // Chrome 131+ closes navigations with the extensible-priority header
        // (chrome-131 oracle HEADERS: `priority: u=0, i`). Not an h1 default.
        http2DefaultHeaders: { "priority": "u=0, i" },
    },
    http1: {
        ...chromeHttp1Base,
        defaultHeaders: {
            "sec-ch-ua": '"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
            "upgrade-insecure-requests": "1",
            "user-agent":
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "accept-language": "en-US,en;q=0.9",
        },
    },
};

/**
 * chrome-158 — generated from ONE real capture of Google Chrome 158.0.8127.91
 * on macOS arm64 (2026-12-02), not from curl-impersonate. See the file header
 * and the README for what the capture can and cannot show.
 */
export const chrome158: BrowserProfile = {
    id: "chrome-158",
    name: "chrome",
    version: "158.0.8127.91",
    tls: {
        ...chromeTlsBase,
        extensionOrder: chrome158ExtensionOrder,
        // Chrome 158 advertises the ML-DSA schemes (FIPS 204) first, after a
        // GREASE value, then the eight schemes the older profiles carry. The
        // capture's wire order is `GREASE, 0904, 0905, 0906, 0403, 0804, 0401,
        // 0503, 0805, 0501, 0806, 0601`; the GREASE slot is driven by
        // `greaseSignatureAlgorithms`. The stack advertises mldsa44/65/87 for
        // parity with Chrome 158 but cannot verify an ML-DSA signature yet —
        // that is @browsercore/tls's documented gap, not a profile matter.
        signatureAlgorithms: [
            "mldsa44",
            "mldsa65",
            "mldsa87",
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
        ],
        // The capture sends a GREASE value at the head of signature_algorithms,
        // drawn independently of the other GREASE slots (RFC 8701). The value
        // is randomized per connection, so it is a flag, not a list entry.
        greaseSignatureAlgorithms: true,
        // trust_anchors (0xca34) is not interpreted by the stack: the captured
        // body is sent verbatim. Byte-identical in all 39 headless connections
        // (and the headful run). What the entries mean is not derivable from
        // the bytes — see the README.
        opaqueExtensions: [{ type: 51764, body: CHROME158_TRUST_ANCHORS_BODY }],
        keyShareGroups: ["X25519MLKEM768", "x25519"],
        keyShareAdvertisedGroups: ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
        cipherSuites: chromeCipherSuites,
        // recordPadding is carried over from the other Chrome profiles: it is a
        // record-layer transmit behavior, so a ClientHello capture cannot show
        // it. Everything else in TLS is captured.
        recordPadding: 512,
    },
    http2: {
        ...chromeHttp2Base,
        settings: chromeHttp2Settings,
        http2DefaultHeaders: { "priority": "u=0, i" },
    },
    http1: {
        ...chromeHttp1Base,
        // The capture sends `gzip, deflate, br, zstd`. @browsercore/fetch
        // already intersects this list with what the platform can decompress,
        // so `zstd` is only sent once @browsercore/compression supports it
        // (jverneuer/browsercore-compression#33) — the profile stays browser-true.
        acceptEncoding: "gzip, deflate, br, zstd",
        defaultHeaders: {
            // user-agent and sec-ch-ua are the HEADFUL (windowed) values from
            // the capture's section 10.2 — the profile models the windowed
            // browser, not HeadlessChrome.
            "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
            "upgrade-insecure-requests": "1",
            "user-agent":
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "accept-language": "en-US,en;q=0.9",
        },
    },
};

export const ChromeProfiles = {
    chrome120,
    chrome128,
    chrome140,
    chrome158,
} as const;
