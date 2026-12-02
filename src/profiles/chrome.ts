/**
 * Chrome fingerprint definitions.
 *
 * TLS values are byte-accurate against real curl-impersonate ClientHello
 * captures. The authoritative ground truth is the lwthiker/curl-impersonate
 * wire captures (testing-worktree/captures/_probe/output/chrome*.json) together
 * with their reported ja3 / ja4 / peetprint fingerprints. Every value here is
 * verified against those captures:
 *
 *   - chrome-120: ja3 698f6d684588ddc1217dfb4454916129, peetprint
 *     8ad9325e12f531d2983b78860de7b0ec (no post-quantum group).
 *   - chrome-124..130: X25519Kyber768 (0x6399) added to supported_groups.
 *     Not offered by chrome-128 here: there is no Kyber backend, so the
 *     profile offers X25519MLKEM768 in its place (see the note on chrome128).
 *   - chrome-131+: X25519MLKEM768 (0x11ec) replaces Kyber768; the
 *     application_settings extension moves from 17513 to 17613.
 *
 * HTTP/2 SETTINGS shape, the key_share split (shared vs advertised groups),
 * the h2-only `priority` header, and the request-HEADERS priority block are
 * additionally verified against the chrome-131 oracle capture
 * (browsercore-testing/captures/chrome-131/
 * oracle_capture.reference.json, akamai h2 `1:65536;2:0;4:6291456;6:262144
 * |15663105|0|m,a,s,p`).
 *
 * Chrome permutes its extension order at runtime (tls_permute_extensions), so
 * `extensionOrder` stores the canonical pre-permutation seed that
 * curl-impersonate configures. The order was verified via a curl_cffi capture
 * against tls.peet.ws, which reports the normalized extension sequence.
 * GREASE slots are tracked separately via the `grease` flag; the runtime
 * randomizes the actual 0x?a?a values per RFC 8701.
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

export const ChromeProfiles = {
    chrome120,
    chrome128,
    chrome140,
} as const;
