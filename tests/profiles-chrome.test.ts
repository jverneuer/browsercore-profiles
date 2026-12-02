/**
 * Chrome profile verification against curl-impersonate ground truth.
 *
 * Every value projected from these profiles is checked against the wire values
 * reported by real curl-impersonate ClientHello captures
 * (testing-worktree/captures/_probe/output/chrome*.json): ja3 / ja4 / peetprint
 * strings and the decoded cipher-suite / extension / group / signature lists.
 *
 * Ground-truth anchors used below:
 *   - chrome-120: ja3 698f6d684588ddc1217dfb4454916129
 *     `771,4866...47-53,43-13-11-18-0-65037-27-23-10-45-17513-16-5-35-51-65281,29-23-24,0`
 *     peetprint `...|13-65037-17513-45-18-35-27-0-5-11-23-51-43-65281-10-16-GREASE-GREASE`.
 *   - chrome-124 (proxy for chrome-128): groups `GREASE-25497-29-23-24`
 *     (X25519Kyber768), app_settings 17513. chrome-128 deliberately offers
 *     X25519MLKEM768 instead of the draft group (no Kyber backend,
 *     jverneuer/browsercore-tls#127); everything else follows the capture.
 *   - chrome-131 / chrome-133a / chrome-136 (proxies for chrome-140):
 *     groups `GREASE-4588-29-23-24` (X25519MLKEM768), app_settings 17613.
 *   - chrome-131 oracle capture (browsercore-testing/captures/chrome-131/
 *     oracle_capture.reference.json): SETTINGS `1:65536;2:0;4:6291456;6:262144`,
 *     key_share GREASE(1B)+4588(1216B)+29(32B), HEADERS close with
 *     `priority: u=0, i`.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ChromeProfiles } from "../src/profiles/chrome.js";
import {
    CIPHER_GREASE_PLACEHOLDER,
    NAMED_GROUP_CODES,
    SIGNATURE_SCHEME_CODES,
} from "../src/codes.js";
import { buildExpectedClientHello, validateProfileAgainstCapture } from "../src/validate.js";
import type { TlsCapture } from "../src/validate.js";
import type { BrowserProfile } from "../src/types.js";

const chrome = {
    chrome120: ChromeProfiles.chrome120,
    chrome128: ChromeProfiles.chrome128,
    chrome140: ChromeProfiles.chrome140,
} as const;

const chrome158 = ChromeProfiles.chrome158;

/** Map a profile's TLS fields to the wire codes a ClientHello would carry. */
function expectedWire(profile: BrowserProfile) {
    return buildExpectedClientHello(profile, "tls.peet.ws");
}

describe("chrome profiles — cipher suites", () => {
    it("chrome-120 cipher list matches the ja3 capture exactly", () => {
        // ja3 cipher field: 4866...47-53 (GREASE stripped). Wire order from the
        // capture, translated back to suite names.
        const expected = [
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
        const suites = chrome.chrome120.tls.cipherSuites;
        expect(suites[0]).toBe(CIPHER_GREASE_PLACEHOLDER);
        expect(suites.slice(1)).toEqual(expected);
    });

    it("every cipher suite projects to its correct IANA wire code", () => {
        const wire = expectedWire(chrome.chrome120).cipherSuites;
        // Drop the randomized GREASE slot, then compare the deterministic codes.
        const codes = wire.slice(1);
        const expected = [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        expect(codes).toEqual(expected);
    });

    it("cipher list has no duplicates once the GREASE slot is removed", () => {
        for (const p of Object.values(chrome)) {
            const suites = p.tls.cipherSuites.filter((s) => s !== CIPHER_GREASE_PLACEHOLDER);
            expect(new Set(suites).size).toBe(suites.length);
        }
    });
});

describe("chrome profiles — extension order", () => {
    it("chrome-120 extension order matches the curl_cffi tls.peet.ws capture", () => {
        // Full wire order (GREASE excluded), captured via curl_cffi against
        // tls.peet.ws. This is the byte-level ground truth that JA3/peetprint
        // fingerprint servers on.
        expect([...chrome.chrome120.tls.extensionOrder]).toEqual([
            13, 65037, 17513, 45, 18, 35, 27, 0, 5, 11, 23, 51, 43, 65281, 10, 16,
        ]);
    });

    it("uses the canonical pre-permutation order matching the peetprint", () => {
        // The curl_cffi capture order is
        // 13-65037-APP_SETTINGS-45-18-35-27-0-5-11-23-51-43-65281-10-16.
        // pre_shared_key (41) must never appear; ECH (65037) must be present.
        for (const p of Object.values(chrome)) {
            expect(p.tls.extensionOrder).not.toContain(41);
            expect(p.tls.extensionOrder).toContain(65037);
        }
    });

    it("orders extensions identically except for the app_settings slot", () => {
        // Every version shares the same shape; only the application_settings
        // extension code differs (17513 vs 17613). The app_settings slot sits
        // at index 2 in the curl_cffi capture order.
        const base = [13, 65037, 45, 18, 35, 27, 0, 5, 11, 23, 51, 43, 65281, 10, 16];
        for (const p of Object.values(chrome)) {
            const order = [...p.tls.extensionOrder];
            // Remove the version-dependent slot before comparing the rest.
            const idx = order.indexOf(17513) >= 0 ? order.indexOf(17513) : order.indexOf(17613);
            expect(idx).toBe(2);
            order.splice(idx, 1);
            expect(order).toEqual(base);
        }
    });

    it("chrome-120 and chrome-128 use application_settings_old (17513)", () => {
        expect(chrome.chrome120.tls.extensionOrder).toContain(17513);
        expect(chrome.chrome128.tls.extensionOrder).toContain(17513);
        expect(chrome.chrome120.tls.extensionOrder).not.toContain(17613);
        expect(chrome.chrome128.tls.extensionOrder).not.toContain(17613);
    });

    it("chrome-140 uses application_settings (17613)", () => {
        expect(chrome.chrome140.tls.extensionOrder).toContain(17613);
        expect(chrome.chrome140.tls.extensionOrder).not.toContain(17513);
    });
});

describe("chrome profiles — signature algorithms", () => {
    it("advertises all 8 schemes from the ja4_r capture", () => {
        // ja4_r sig field: 0403,0804,0401,0503,0805,0501,0806,0601.
        const expected = [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
        ];
        for (const p of Object.values(chrome)) {
            expect(p.tls.signatureAlgorithms).toEqual(expected);
        }
    });

    it("the two previously-missing schemes project to correct IANA codes", () => {
        expect(SIGNATURE_SCHEME_CODES["rsa_pss_rsae_sha512"]).toBe(0x0806);
        expect(SIGNATURE_SCHEME_CODES["rsa_pkcs1_sha512"]).toBe(0x0601);
        const wire = expectedWire(chrome.chrome120).signatureAlgorithms;
        expect(wire.slice(-2)).toEqual([0x0806, 0x0601]);
    });

    it("has no duplicate signature schemes", () => {
        for (const p of Object.values(chrome)) {
            expect(new Set(p.tls.signatureAlgorithms).size).toBe(p.tls.signatureAlgorithms.length);
        }
    });
});

describe("chrome profiles — supported groups", () => {
    it("chrome-120 groups match the ja3 capture (29-23-24)", () => {
        // ja3 groups field excludes GREASE; the capture's supported_groups
        // extension is [GREASE, X25519, P-256, P-384].
        expect(chrome.chrome120.tls.keyShareGroups).toEqual(["x25519", "secp256r1", "secp384r1"]);
    });

    it("chrome-128 offers X25519MLKEM768 in place of the draft X25519Kyber768 group", () => {
        // Real chrome-124..130 advertise AND share X25519Kyber768 (0x6399, a
        // 1216-byte hybrid share). There is no Kyber backend here, and the
        // group must not be offered without one (jverneuer/browsercore-tls#127):
        // a classical-only share under the hybrid id is rejected with
        // decode_error, and advertising the group without a share makes servers
        // that prefer it send a HelloRetryRequest for it. The final ML-KEM
        // hybrid takes its place: the same share shape, two other group ids.
        expect(chrome.chrome128.tls.keyShareGroups).toEqual(["X25519MLKEM768", "x25519"]);
        expect(chrome.chrome128.tls.keyShareAdvertisedGroups).toEqual([
            "X25519MLKEM768",
            "x25519",
            "secp256r1",
            "secp384r1",
        ]);
    });

    it("chrome-140 adds the X25519MLKEM768 hybrid group (chrome-131+)", () => {
        // chrome-131 oracle key_share: GREASE(1B) + 4588(1216B) + 29(32B) —
        // exactly three entries. The GREASE slot comes from the `grease` flag
        // (randomized per connection), so the deterministic list is two names.
        expect(chrome.chrome140.tls.keyShareGroups).toEqual(["X25519MLKEM768", "x25519"]);
    });

    it("chrome-140 advertises the shared groups plus P-256/P-384 in supported_groups", () => {
        // chrome-131 oracle supported_groups: GREASE, 4588, 29, 23, 24. Chrome
        // advertises secp256r1/secp384r1 but never shares them.
        expect(chrome.chrome140.tls.keyShareAdvertisedGroups).toEqual([
            "X25519MLKEM768",
            "x25519",
            "secp256r1",
            "secp384r1",
        ]);
    });

    it("chrome-140 advertised groups project to wire codes 0x11ec, 0x1d, 0x17, 0x18", () => {
        const wire = expectedWire(chrome.chrome140).keyShareAdvertisedGroups;
        expect(wire).toEqual([0x11ec, 0x001d, 0x0017, 0x0018]);
    });

    it("the new hybrid groups project to correct IANA codes", () => {
        expect(NAMED_GROUP_CODES["X25519Kyber768"]).toBe(0x6399);
        expect(NAMED_GROUP_CODES["X25519MLKEM768"]).toBe(0x11ec);
        // chrome-128 deliberately does not carry the draft group (see above).
        expect(expectedWire(chrome.chrome128).keyShareGroups[0]).toBe(0x11ec);
        expect(expectedWire(chrome.chrome128).keyShareAdvertisedGroups).not.toContain(0x6399);
        expect(expectedWire(chrome.chrome140).keyShareGroups[0]).toBe(0x11ec);
    });

    it("has no duplicate groups", () => {
        for (const p of Object.values(chrome)) {
            expect(new Set(p.tls.keyShareGroups).size).toBe(p.tls.keyShareGroups.length);
        }
    });
});

describe("chrome profiles — HTTP/2 settings", () => {
    it("advertises MAX_HEADER_LIST_SIZE = 262144 from the SETTINGS frame", () => {
        // Reported SETTINGS: HEADER_TABLE_SIZE=65536; ENABLE_PUSH=0;
        // INITIAL_WINDOW_SIZE=6291456; MAX_HEADER_LIST_SIZE=262144.
        // akamai fingerprint: 1:65536;2:0;4:6291456;6:262144|...
        for (const p of Object.values(chrome)) {
            expect(p.http2.settings.maxHeaderListSize).toBe(262144);
        }
    });

    it("matches Chrome's known SETTINGS frame values", () => {
        // Real Chrome sends exactly four settings (ids 1, 2, 4, 6). It does NOT
        // send MAX_CONCURRENT_STREAMS (3) or MAX_FRAME_SIZE (5) — 16384 is the
        // RFC 9113 default, so advertising it would diverge from the real frame.
        for (const p of Object.values(chrome)) {
            expect(p.http2.settings.headerTableSize).toBe(65536);
            expect(p.http2.settings.enablePush).toBe(false);
            expect(p.http2.settings.initialWindowSize).toBe(6291456);
            expect(p.http2.settings.maxHeaderListSize).toBe(262144);
            expect(p.http2.settings.maxConcurrentStreams).toBeUndefined();
            expect(p.http2.settings.maxFrameSize).toBeUndefined();
        }
    });

    it("keeps settings in sync with their top-level twins when the setting is sent", () => {
        // Chrome omits maxFrameSize from SETTINGS (default value), so the twin
        // only applies to settings the profile actually carries.
        for (const p of Object.values(chrome)) {
            expect(p.http2.settings.initialWindowSize).toBe(p.http2.initialWindowSize);
            if (p.http2.settings.maxFrameSize !== undefined) {
                expect(p.http2.settings.maxFrameSize).toBe(p.http2.maxFrameSize);
            }
            expect(p.http2.settings.headerTableSize).toBe(p.http2.headerTableSize);
        }
    });

    it("sends exactly the four SETTINGS ids in settingsOrder", () => {
        for (const p of Object.values(chrome)) {
            expect(p.http2.settingsOrder).toEqual([1, 2, 4, 6]);
            expect(Object.keys(p.http2.settings)).toHaveLength(4);
        }
    });
});

describe("chrome profiles — HTTP/2 default headers", () => {
    it("chrome-140 closes h2 requests with the extensible priority header", () => {
        // chrome-131 oracle HEADERS frame ends with `priority: u=0, i`. This is
        // an h2-only header — it must not leak into the HTTP/1.1 defaults.
        expect(chrome.chrome140.http2.http2DefaultHeaders).toEqual({ "priority": "u=0, i" });
        expect(chrome.chrome140.http1.defaultHeaders["priority"]).toBeUndefined();
    });

    it("chrome-120 and chrome-128 carry no h2 default headers data (no oracle)", () => {
        expect(chrome.chrome120.http2.http2DefaultHeaders).toBeUndefined();
        expect(chrome.chrome128.http2.http2DefaultHeaders).toBeUndefined();
    });
});

describe("chrome profiles — HTTP/2 HEADERS priority block", () => {
    it("chrome-140 pins the capture-backed priority block exactly", () => {
        // chrome-131 oracle (browsercore-testing/captures/chrome-131/
        // oracle_capture.reference.json sent_frames[2]) and chrome-136
        // (captures/_probe/output/chrome136.json sent_frames[2]): HEADERS
        // flags 0x25 (END_STREAM | END_HEADERS | PRIORITY), priority
        // { weight: 256 logical, depends_on: 0, exclusive: 1 }. The oracle's
        // logical weight 256 encodes as the on-wire byte 0xff (RFC 7540
        // §5.3.2), matching @browsercore/http2's PriorityFields.weight.
        // Chromium's SpdySession::CreateHeaders hardcodes has_priority =
        // true, so the block is version-independent across 120-140.
        expect(chrome.chrome140.http2.headersPriority).toEqual({
            exclusive: true,
            streamDependency: 0,
            weight: 0xff,
        });
    });

    it("chrome-120 and chrome-128 send the identical block", () => {
        // chrome-120 direct (captures/_probe/output/chrome120.json
        // sent_frames[2]); chrome-128 bracketed by chrome-124
        // (captures/_probe/output/chrome124.json sent_frames[2]) and the
        // chrome-131 oracle — every Chrome capture 99-136 is byte-identical.
        expect(chrome.chrome120.http2.headersPriority).toEqual({
            exclusive: true,
            streamDependency: 0,
            weight: 0xff,
        });
        expect(chrome.chrome128.http2.headersPriority).toEqual({
            exclusive: true,
            streamDependency: 0,
            weight: 0xff,
        });
    });
});

describe("chrome profiles — GREASE and identity", () => {
    it("sets the GREASE cipher placeholder at position 0", () => {
        for (const p of Object.values(chrome)) {
            expect(p.tls.grease).toBe(true);
            expect(p.tls.cipherSuites[0]).toBe(CIPHER_GREASE_PLACEHOLDER);
        }
    });

    it("advertises TLS 1.3 before TLS 1.2", () => {
        for (const p of Object.values(chrome)) {
            expect(p.tls.supportedVersions).toEqual(["TLS 1.3", "TLS 1.2"]);
        }
    });

    it("version and user-agent agree for each profile", () => {
        expect(chrome.chrome120.version).toBe("120.0.6099.71");
        expect(chrome.chrome120.http1.defaultHeaders["user-agent"]).toContain("Chrome/120");
        expect(chrome.chrome128.version).toBe("128.0.6613.137");
        expect(chrome.chrome128.http1.defaultHeaders["user-agent"]).toContain("Chrome/128");
        expect(chrome.chrome140.version).toBe("140.0.7339.18");
        expect(chrome.chrome140.http1.defaultHeaders["user-agent"]).toContain("Chrome/140");
    });
});

describe("chrome-140 — values unchanged by the chrome-158 work", () => {
    it("pins chrome-140's signatureAlgorithms list", () => {
        expect(chrome.chrome140.tls.signatureAlgorithms).toEqual([
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
        ]);
    });

    it("pins chrome-140's extensionOrder", () => {
        expect([...chrome.chrome140.tls.extensionOrder]).toEqual([
            13, 65037, 17613, 45, 18, 35, 27, 0, 5, 11, 23, 51, 43, 65281, 10, 16,
        ]);
    });

    it("pins chrome-140's user-agent, sec-ch-ua and accept", () => {
        expect(chrome.chrome140.http1.defaultHeaders["user-agent"]).toBe(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
        );
        expect(chrome.chrome140.http1.defaultHeaders["sec-ch-ua"]).toBe(
            '"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"',
        );
        expect(chrome.chrome140.http1.defaultHeaders["accept"]).toBe(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        );
        expect(chrome.chrome140.http1.acceptEncoding).toBe("gzip, deflate, br");
    });
});

// ---------------------------------------------------------------------------
// chrome-158 — generated from ONE real Chrome 158.0.8127.91 capture.
//
// Fixtures under tests/fixtures/chrome-158 are copied from the read-only
// capture; tests never read ~/.zcode. The captured server ports were replaced
// with the fixed port 8443 (see the fixtures' notes).
// ---------------------------------------------------------------------------

const here = dirname(fileURLToPath(import.meta.url));
const chrome158FixtureDir = join(here, "fixtures", "chrome-158");

interface FixtureExtension {
    readonly type: number;
    readonly grease: boolean;
    readonly bodyHex: string;
    readonly parsed?: {
        readonly versions?: readonly { readonly code: number }[];
        readonly groups?: readonly { readonly code: number }[];
        readonly keyShares?: readonly { readonly groupCode: number }[];
        readonly signatureAlgorithms?: readonly { readonly code: number }[];
        readonly pointFormats?: readonly number[];
        readonly algorithms?: readonly string[];
    };
}

interface FixtureClientHello {
    readonly cipherSuites: readonly { readonly code: number }[];
    readonly extensions: readonly FixtureExtension[];
}

interface ClientHelloFixture {
    readonly meta: unknown;
    readonly conn: string;
    readonly ts: string;
    readonly clientHello: FixtureClientHello;
}

const clientHelloFixture = JSON.parse(
    readFileSync(join(chrome158FixtureDir, "tls", "client_hello.json"), "utf8"),
) as ClientHelloFixture;

function fixtureExtension(ch: FixtureClientHello, type: number): FixtureExtension | undefined {
    return ch.extensions.find((e) => e.type === type);
}

function fixtureCodes(list: readonly { readonly code: number }[] | undefined): number[] {
    return (list ?? []).map((e) => e.code);
}

/** Project one captured connection's clientHello onto a {@link TlsCapture}. */
function captureFromFixture(fixture: ClientHelloFixture): TlsCapture {
    const ch = fixture.clientHello;
    const pointFormats = fixtureExtension(ch, 11)?.parsed?.pointFormats;
    const compress = fixtureExtension(ch, 27)?.parsed?.algorithms;
    const trustAnchors = fixtureExtension(ch, 51764);
    return {
        cipherSuites: ch.cipherSuites.map((c) => c.code),
        extensionTypes: ch.extensions.map((e) => e.type),
        supportedVersions: fixtureCodes(fixtureExtension(ch, 43)?.parsed?.versions),
        keyShareGroups: (fixtureExtension(ch, 51)?.parsed?.keyShares ?? []).map((k) => k.groupCode),
        keyShareAdvertisedGroups: fixtureCodes(fixtureExtension(ch, 10)?.parsed?.groups),
        signatureAlgorithms: fixtureCodes(
            fixtureExtension(ch, 13)?.parsed?.signatureAlgorithms,
        ),
        ...(pointFormats !== undefined ? { ecPointFormats: pointFormats } : {}),
        ...(compress !== undefined
            ? { compressCertificateAlgorithms: compress.map((a) => Number(a)) }
            : {}),
        grease: true,
        ...(trustAnchors !== undefined
            ? { extensionBodies: { 51764: trustAnchors.bodyHex } }
            : {}),
    };
}

const chrome158Capture = captureFromFixture(clientHelloFixture);

interface FixtureHeader {
    readonly name: string;
    readonly value: string;
}

function parseRequestHead(text: string): { readonly requestLine: string; readonly headers: readonly FixtureHeader[] } {
    const lines = text.split("\r\n");
    const requestLine = lines[0] ?? "";
    const headers: FixtureHeader[] = [];
    for (const line of lines.slice(1)) {
        if (line === "") {
            continue;
        }
        const separator = line.indexOf(": ");
        if (separator === -1) {
            throw new Error(`captured request head has a malformed header line: ${line}`);
        }
        headers.push({ name: line.slice(0, separator), value: line.slice(separator + 2) });
    }
    return { requestLine, headers };
}

const headfulRequestHead = parseRequestHead(
    readFileSync(join(chrome158FixtureDir, "http1", "head.txt"), "utf8"),
);

interface FixtureH2Frame {
    readonly typeName: string;
    readonly flagsHex: string;
    readonly parsed?: {
        readonly settings?: readonly { readonly id: number; readonly value: number }[];
        readonly increment?: number;
        readonly priority?: {
            readonly exclusive: boolean;
            readonly streamDependency: number;
            readonly weight: number;
            readonly priorityBlockHex: string;
        };
        readonly decodedHeaders?: readonly { readonly name: string; readonly value: string }[];
    };
}

interface Http2Fixture {
    readonly conn: string;
    readonly preface: { readonly ascii: string };
    readonly frames: readonly FixtureH2Frame[];
}

const http2Fixture = JSON.parse(
    readFileSync(join(chrome158FixtureDir, "http2.json"), "utf8"),
) as Http2Fixture;

/** A 2-byte value matches the GREASE pattern 0x?a?a (RFC 8701). */
function isGreaseValue(v: number): boolean {
    return v >= 0x0a0a && (v >> 8) === (v & 0xff);
}

describe("chrome-158 — real Chrome 158.0.8127.91 capture", () => {
    it("carries the captured id, name and version", () => {
        expect(chrome158.id).toBe("chrome-158");
        expect(chrome158.name).toBe("chrome");
        expect(chrome158.version).toBe("158.0.8127.91");
    });

    it("offers the 11 captured signature algorithms in wire order, GREASE aside", () => {
        // mldsa44/65/87 are ML-DSA (FIPS 204), per draft-ietf-tls-mldsa-06 §3.
        expect(chrome158.tls.signatureAlgorithms).toEqual([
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
        ]);
        expect(chrome158.tls.greaseSignatureAlgorithms).toBe(true);
    });

    it("projects the 11 signature algorithms to the captured wire codes", () => {
        expect(expectedWire(chrome158).signatureAlgorithms).toEqual([
            0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501,
            0x0806, 0x0601,
        ]);
    });

    it("adds trust_anchors (51764) right after signature_algorithms (13)", () => {
        const order = [...chrome158.tls.extensionOrder];
        expect(order).toHaveLength(17);
        expect(order.indexOf(51764)).toBe(order.indexOf(13) + 1);
        const withoutTrustAnchors = order.filter((t) => t !== 51764);
        expect(withoutTrustAnchors).toEqual([...chrome.chrome140.tls.extensionOrder]);
    });

    it("carries the captured trust_anchors body verbatim (186 bytes)", () => {
        const opaque = chrome158.tls.opaqueExtensions;
        expect(opaque).toHaveLength(1);
        const extension = opaque?.[0];
        if (extension === undefined) {
            throw new Error("chrome-158 must carry a trust_anchors opaque extension");
        }
        expect(extension.type).toBe(51764);
        expect(extension.body).toHaveLength(372);
        const capturedBody = chrome158Capture.extensionBodies?.[51764];
        if (capturedBody === undefined) {
            throw new Error("the fixture must carry the trust_anchors body");
        }
        expect(extension.body).toBe(capturedBody);
    });

    it("keeps chrome-140's cipher list, groups and impersonation fields", () => {
        expect(chrome158.tls.cipherSuites).toEqual(chrome.chrome140.tls.cipherSuites);
        expect(chrome158.tls.keyShareGroups).toEqual(chrome.chrome140.tls.keyShareGroups);
        expect(chrome158.tls.keyShareAdvertisedGroups).toEqual(
            chrome.chrome140.tls.keyShareAdvertisedGroups,
        );
        expect(chrome158.tls.ecPointFormats).toEqual([0x00]);
        expect(chrome158.tls.compressCertificateAlgorithms).toEqual([0x02]);
        expect(chrome158.tls.recordPadding).toBe(512);
        expect(chrome158.tls.grease).toBe(true);
    });

    it("validates against the captured ClientHello with no diffs", () => {
        // `ignoreExtensionOrder` because real Chrome permutes its extension
        // order per connection (tls_permute_extensions; 39 distinct wire orders
        // in the 39 captured connections), so only the SET is observable here.
        const result = validateProfileAgainstCapture(chrome158, chrome158Capture, {
            ignoreExtensionOrder: true,
        });
        expect(result.diffs).toEqual([]);
        expect(result.ok).toBe(true);
    });

    it("the captured extension SET equals the profile's extensionOrder (wire order is permuted)", () => {
        // The capture shows 39 distinct wire orders over the same 17-extension
        // set; only the set is observable. GREASE extension types are random.
        const capturedSet = new Set(
            chrome158Capture.extensionTypes.filter((t) => !isGreaseValue(t)),
        );
        const profileSet = new Set(chrome158.tls.extensionOrder);
        expect(capturedSet).toEqual(profileSet);
    });

    it("the captured trust_anchors body is byte-identical to the profile's", () => {
        expect(chrome158Capture.extensionBodies?.[51764]).toBe(
            chrome158.tls.opaqueExtensions?.[0]?.body,
        );
    });
});

describe("chrome-158 — HTTP/1.1 headful request head", () => {
    it("headerOrder and defaultHeaders equal the captured head, name for name, value for value", () => {
        expect(headfulRequestHead.requestLine).toBe("GET / HTTP/1.1");
        const order = chrome158.http1.headerOrder;
        expect(headfulRequestHead.headers).toHaveLength(order.length);

        const valueFor = (wireName: string): string => {
            const key = wireName.toLowerCase();
            if (key === "host") {
                // The captured server port 50473 was replaced with 8443.
                return "localhost:8443";
            }
            if (key === "connection") {
                return chrome158.http1.connection;
            }
            if (key === "accept-encoding") {
                return chrome158.http1.acceptEncoding;
            }
            const value = chrome158.http1.defaultHeaders[key];
            if (value === undefined) {
                throw new Error(`no chrome-158 default for header ${wireName}`);
            }
            return value;
        };

        headfulRequestHead.headers.forEach((header, i) => {
            const key = order[i];
            if (key === undefined) {
                throw new Error("chrome-158 headerOrder is shorter than the captured head");
            }
            expect(header.name.toLowerCase(), `header ${i} name`).toBe(key);
            expect(header.value, `header ${i} (${header.name}) value`).toBe(
                valueFor(header.name),
            );
        });

        for (const key of Object.keys(chrome158.http1.defaultHeaders)) {
            expect(
                headfulRequestHead.headers.some((h) => h.name.toLowerCase() === key),
                `captured head carries ${key}`,
            ).toBe(true);
        }
    });

    it("carries the headful user-agent and sec-ch-ua (never a Headless substitution)", () => {
        const ua = chrome158.http1.defaultHeaders["user-agent"];
        const secChUa = chrome158.http1.defaultHeaders["sec-ch-ua"];
        if (ua === undefined || secChUa === undefined) {
            throw new Error("chrome-158 must carry user-agent and sec-ch-ua");
        }
        expect(ua).toBe(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
        );
        expect(ua).not.toContain("Headless");
        expect(secChUa).toBe(
            '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        );
        // The captured headful head carries exactly these values.
        const captured = new Map(
            headfulRequestHead.headers.map((h) => [h.name.toLowerCase(), h.value]),
        );
        expect(captured.get("user-agent")).toBe(ua);
        expect(captured.get("sec-ch-ua")).toBe(secChUa);
    });

    it("accepts the captured Accept (jxl/apng/signed-exchange) and zstd encoding", () => {
        expect(chrome158.http1.defaultHeaders["accept"]).toBe(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        );
        expect(chrome158.http1.acceptEncoding).toBe("gzip, deflate, br, zstd");
    });
});

describe("chrome-158 — HTTP/2 captured frames", () => {
    it("sends the exact 24-byte connection preface", () => {
        expect(http2Fixture.preface.ascii).toBe("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    });

    it("SETTINGS ids, order and values equal the captured frame", () => {
        const frame = http2Fixture.frames[0];
        if (frame === undefined) {
            throw new Error("the http2 fixture must carry a SETTINGS frame");
        }
        expect(frame.typeName).toBe("SETTINGS");
        const settings = frame.parsed?.settings ?? [];
        const ids = settings.map((s) => s.id);
        expect(ids).toEqual([...(chrome158.http2.settingsOrder ?? [])]);
        const byId = new Map(settings.map((s) => [s.id, s.value]));
        expect(byId.size).toBe(4);
        expect(byId.get(1)).toBe(chrome158.http2.settings.headerTableSize);
        expect(byId.get(2)).toBe(chrome158.http2.settings.enablePush ? 1 : 0);
        expect(byId.get(4)).toBe(chrome158.http2.settings.initialWindowSize);
        expect(byId.get(6)).toBe(chrome158.http2.settings.maxHeaderListSize);
    });

    it("connection WINDOW_UPDATE equals the captured increment", () => {
        const frame = http2Fixture.frames[1];
        if (frame === undefined) {
            throw new Error("the http2 fixture must carry a WINDOW_UPDATE frame");
        }
        expect(frame.typeName).toBe("WINDOW_UPDATE");
        expect(frame.parsed?.increment).toBe(chrome158.http2.connectionWindowUpdate);
    });

    it("request HEADERS flags and priority block equal the captured frame", () => {
        const frame = http2Fixture.frames[2];
        if (frame === undefined) {
            throw new Error("the http2 fixture must carry a HEADERS frame");
        }
        expect(frame.typeName).toBe("HEADERS");
        expect(frame.flagsHex).toBe("0x25");
        const priority = frame.parsed?.priority;
        expect(priority?.exclusive).toBe(chrome158.http2.headersPriority?.exclusive);
        expect(priority?.streamDependency).toBe(
            chrome158.http2.headersPriority?.streamDependency,
        );
        expect(priority?.weight).toBe(chrome158.http2.headersPriority?.weight);
        expect(priority?.priorityBlockHex).toBe("80000000ff");
    });

    it("pseudo-header and request header order equal the captured HEADERS", () => {
        const decoded = http2Fixture.frames[2]?.parsed?.decodedHeaders ?? [];
        const pseudo = decoded
            .filter((h) => h.name.startsWith(":"))
            .map((h) => h.name.slice(1));
        expect(pseudo).toEqual(chrome158.http2.pseudoHeaderOrder);

        const expectedRequestOrder = [
            ...chrome158.http1.headerOrder.filter((n) => n !== "host" && n !== "connection"),
            ...Object.keys(chrome158.http2.http2DefaultHeaders ?? {}),
        ];
        const requestNames = decoded
            .filter((h) => !h.name.startsWith(":"))
            .map((h) => h.name);
        expect(requestNames).toEqual(expectedRequestOrder);
    });

    it("request header values equal the captured HEADERS (UA token normalized)", () => {
        const decoded = new Map(
            (http2Fixture.frames[2]?.parsed?.decodedHeaders ?? []).map((h) => [
                h.name,
                h.value,
            ]),
        );
        for (const [name, value] of Object.entries(chrome158.http1.defaultHeaders)) {
            // user-agent is the one value that differs between the headless
            // fixture and the headful profile; it is checked below.
            if (name === "user-agent") {
                continue;
            }
            expect(decoded.get(name), name).toBe(value);
        }
        expect(decoded.get("priority")).toBe(
            chrome158.http2.http2DefaultHeaders?.["priority"],
        );
        const capturedUa = decoded.get("user-agent");
        if (capturedUa === undefined) {
            throw new Error("the captured HEADERS must carry user-agent");
        }
        const profileUa = chrome158.http1.defaultHeaders["user-agent"];
        if (profileUa === undefined) {
            throw new Error("chrome-158 must carry user-agent");
        }
        // The fixture is the headless connection (HeadlessChrome); the profile
        // carries the headful value. Only that token differs (capture §10.3).
        expect(capturedUa.replace("HeadlessChrome/", "Chrome/")).toBe(profileUa);
    });
});
