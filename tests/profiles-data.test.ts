import { describe, expect, expectTypeOf, it } from "vitest";
import {
    ChromeProfiles,
    EdgeProfiles,
    FirefoxProfiles,
    SafariProfiles,
    getProfile,
    listProfiles,
    registerProfile,
} from "../src/index.js";
import type { Http2HeadersPriority } from "../src/index.js";
import type {
    BrowserProfile,
    Http2Profile,
} from "../src/types.js";
import {
    CIPHER_GREASE_PLACEHOLDER,
    CIPHER_SUITE_CODES,
    NAMED_GROUP_CODES,
    SIGNATURE_SCHEME_CODES,
    VERSION_CODES,
} from "../src/codes.js";

/**
 * Cross-cutting invariants over every shipped profile. These tests catch data
 * drift (a typo'd cipher name, a duplicated extension code, an http2 settings
 * field that disagrees with its top-level twin) regardless of which profile a
 * future edit touches.
 */

const profileMaps = { ChromeProfiles, FirefoxProfiles, SafariProfiles, EdgeProfiles };

/** Every shipped profile, flattened to [mapKey, profile] pairs. */
const allProfiles: BrowserProfile[] = [
    ...Object.values(ChromeProfiles),
    ...Object.values(FirefoxProfiles),
    ...Object.values(SafariProfiles),
    ...Object.values(EdgeProfiles),
];

describe("shipped profiles — identity & registry", () => {
    it("every exported profile is the exact reference returned by getProfile", () => {
        // The registry indexes built-ins at module load; it must hold the same
        // object reference the per-browser maps export, so callers can compare
        // by identity if they choose.
        for (const profile of allProfiles) {
            expect(getProfile(profile.id)).toBe(profile);
        }
    });

    it("profile ids are unique across all families", () => {
        const ids = allProfiles.map((p) => p.id);
        expect(new Set(ids).size).toBe(ids.length);
    });

    it("each profile map keys its profiles by a matching short id", () => {
        // e.g. ChromeProfiles.chrome120 has id "chrome-120".
        expect(ChromeProfiles.chrome120.id).toBe("chrome-120");
        expect(ChromeProfiles.chrome128.id).toBe("chrome-128");
        expect(ChromeProfiles.chrome140.id).toBe("chrome-140");
        expect(ChromeProfiles.chrome158.id).toBe("chrome-158");
        expect(FirefoxProfiles.firefox120.id).toBe("firefox-120");
        expect(FirefoxProfiles.firefox128.id).toBe("firefox-128");
        expect(FirefoxProfiles.firefox135.id).toBe("firefox-135");
        expect(SafariProfiles.safari17.id).toBe("safari-17");
        expect(SafariProfiles.safari18.id).toBe("safari-18");
        expect(EdgeProfiles.edge120.id).toBe("edge-120");
        expect(EdgeProfiles.edge128.id).toBe("edge-128");
    });

    it("the profile name matches the family the profile is exported from", () => {
        for (const p of Object.values(ChromeProfiles)) expect(p.name).toBe("chrome");
        for (const p of Object.values(FirefoxProfiles)) expect(p.name).toBe("firefox");
        for (const p of Object.values(SafariProfiles)) expect(p.name).toBe("safari");
        for (const p of Object.values(EdgeProfiles)) expect(p.name).toBe("edge");
    });

    it("id and version are non-empty strings", () => {
        for (const p of allProfiles) {
            expect(p.id.length).toBeGreaterThan(0);
            expect(p.version.length).toBeGreaterThan(0);
        }
    });
});

describe("shipped profiles — TLS invariants", () => {
    it("cipher suite lists have no duplicates", () => {
        // A duplicated cipher would skew JA3 length and is always a data bug.
        for (const p of allProfiles) {
            const suites = p.tls.cipherSuites;
            expect(new Set(suites).size, `${p.id}: cipherSuites must be unique`).toBe(suites.length);
        }
    });

    it("extension order has no duplicate type codes", () => {
        for (const p of allProfiles) {
            const order = p.tls.extensionOrder;
            expect(new Set(order).size, `${p.id}: extensionOrder must be unique`).toBe(order.length);
        }
    });

    it("supported versions are advertised highest-first (TLS 1.3 before 1.2)", () => {
        for (const p of allProfiles) {
            expect(p.tls.supportedVersions[0]).toBe("TLS 1.3");
            expect(p.tls.supportedVersions[1]).toBe("TLS 1.2");
        }
    });

    it("key-share groups have no duplicates", () => {
        for (const p of allProfiles) {
            expect(new Set(p.tls.keyShareGroups).size).toBe(p.tls.keyShareGroups.length);
        }
    });

    it("advertised key-share groups (when split) are unique and a superset of the shared groups", () => {
        // A browser cannot share a group it does not advertise; chrome-140 is
        // the split reference (shares MLKEM+x25519, advertises +P-256/P-384).
        for (const p of allProfiles) {
            const advertised = p.tls.keyShareAdvertisedGroups;
            if (advertised === undefined) {
                continue;
            }
            expect(new Set(advertised).size, `${p.id}`).toBe(advertised.length);
            const advertisedSet = new Set(advertised);
            for (const g of p.tls.keyShareGroups) {
                expect(advertisedSet.has(g), `${p.id}: shared group ${g} must be advertised`).toBe(true);
            }
        }
    });

    it("group lists never carry GREASE placeholders — the grease flag drives those slots", () => {
        // GREASE values are randomized per connection (RFC 8701), so group
        // lists carry deterministic names only; see profiles/chrome.ts.
        for (const p of allProfiles) {
            const groups = [...p.tls.keyShareGroups, ...(p.tls.keyShareAdvertisedGroups ?? [])];
            for (const g of groups) {
                expect(g.includes("GREASE"), `${p.id}: GREASE placeholder in group list`).toBe(false);
            }
        }
    });

    it("signature algorithms have no duplicates, except Safari's intentional rsa_pss_rsae_sha384 twin", () => {
        // curl-impersonate's ground-truth Safari signature intentionally duplicates
        // rsa_pss_rsae_sha384 (0x0805) — a real WebKit quirk preserved by patching
        // out BoringSSL's uniqueness check. See boringssl-old-ciphers.patch in
        // curl-impersonate. No other profile duplicates a signature algorithm.
        for (const p of allProfiles) {
            const sigAlgs = p.tls.signatureAlgorithms;
            const uniqueCount = new Set(sigAlgs).size;
            if (p.name === "safari") {
                expect(uniqueCount).toBe(sigAlgs.length - 1);
                const deduped = Array.from(new Set(sigAlgs));
                expect(deduped).toContain("rsa_pss_rsae_sha384");
            } else {
                expect(uniqueCount, `${p.id}: signatureAlgorithms must be unique`).toBe(sigAlgs.length);
            }
        }
    });

    it("every TLS name a profile references resolves in the codes allow-list", () => {
        // A name that fails to resolve would throw ValidationError at projection
        // time; this surfaces the offending name directly per-profile.
        for (const p of allProfiles) {
            for (const c of p.tls.cipherSuites) {
                expect(CIPHER_SUITE_CODES[c], `${p.id}: unknown cipher ${c}`).toBeDefined();
            }
            for (const g of p.tls.keyShareGroups) {
                expect(NAMED_GROUP_CODES[g], `${p.id}: unknown group ${g}`).toBeDefined();
            }
            for (const g of p.tls.keyShareAdvertisedGroups ?? []) {
                expect(NAMED_GROUP_CODES[g], `${p.id}: unknown advertised group ${g}`).toBeDefined();
            }
            for (const s of p.tls.signatureAlgorithms) {
                expect(SIGNATURE_SCHEME_CODES[s], `${p.id}: unknown sig scheme ${s}`).toBeDefined();
            }
            for (const v of p.tls.supportedVersions) {
                expect(VERSION_CODES[v], `${p.id}: unknown version ${v}`).toBeDefined();
            }
        }
    });

    it("GREASE-bearing browsers (Chrome, Edge, Safari) lead with the GREASE cipher placeholder", () => {
        // curl-impersonate ground truth: Chrome, Edge, and Safari all insert a
        // GREASE cipher slot at the top of their cipher list. Firefox does not.
        for (const p of Object.values(ChromeProfiles)) {
            expect(p.tls.cipherSuites[0]).toBe(CIPHER_GREASE_PLACEHOLDER);
        }
        for (const p of Object.values(EdgeProfiles)) {
            expect(p.tls.cipherSuites[0]).toBe(CIPHER_GREASE_PLACEHOLDER);
        }
        for (const p of Object.values(SafariProfiles)) {
            expect(p.tls.cipherSuites[0]).toBe(CIPHER_GREASE_PLACEHOLDER);
        }
        for (const p of Object.values(FirefoxProfiles)) {
            expect(p.tls.cipherSuites).not.toContain(CIPHER_GREASE_PLACEHOLDER);
        }
    });
});

describe("shipped profiles — HTTP/2 invariants", () => {
    it("settings fields agree with their top-level twins", () => {
        // http2 exposes both `settings.{initialWindowSize,maxFrameSize,headerTableSize}`
        // and top-level aliases; they must match or downstream tuning logic splits
        // on which value it reads. The maxFrameSize/headerTableSize twins only
        // apply when the browser actually sends those settings — real Chrome
        // omits MAX_FRAME_SIZE (16384 is the RFC 9113 default) and real Safari
        // omits both (its captured SETTINGS frames carry only ids 2/3/4 + 8/9),
        // so those settings are absent while the top-level tuning values stay.
        for (const p of allProfiles) {
            expect(p.http2.settings.initialWindowSize, `${p.id}: initialWindowSize`).toBe(p.http2.initialWindowSize);
            if (p.http2.settings.maxFrameSize !== undefined) {
                expect(p.http2.settings.maxFrameSize, `${p.id}: maxFrameSize`).toBe(p.http2.maxFrameSize);
            }
            if (p.http2.settings.headerTableSize !== undefined) {
                expect(p.http2.settings.headerTableSize, `${p.id}: headerTableSize`).toBe(p.http2.headerTableSize);
            }
        }
    });

    it("settings entries are exactly the ids listed in settingsOrder (when ordered)", () => {
        // A settings entry whose wire id is missing from settingsOrder would
        // never be serialized — or worse, silently reordered — so the two must
        // stay in lockstep. All four families are oracle-aligned as of 0.2.5
        // (Safari per the curl-impersonate Safari 17.0/18.0 macOS captures).
        const settingWireIds: Readonly<Record<string, number>> = {
            headerTableSize: 1,
            enablePush: 2,
            maxConcurrentStreams: 3,
            initialWindowSize: 4,
            maxFrameSize: 5,
            maxHeaderListSize: 6,
            enableConnectProtocol: 8,
            noRfc7540Priorities: 9,
        };
        const oracleAligned = [
            ...Object.values(ChromeProfiles),
            ...Object.values(FirefoxProfiles),
            ...Object.values(SafariProfiles),
            ...Object.values(EdgeProfiles),
        ];
        for (const p of oracleAligned) {
            const order = p.http2.settingsOrder;
            if (order === undefined) {
                continue;
            }
            const sentIds = Object.keys(p.http2.settings)
                .map((name) => {
                    const wireId = settingWireIds[name];
                    if (wireId === undefined) {
                        throw new Error(`${p.id}: settings key ${name} has no wire id`);
                    }
                    return wireId;
                })
                .sort((a, b) => a - b);
            expect(sentIds, `${p.id}: settings keys vs settingsOrder`).toEqual([...order].sort((a, b) => a - b));
        }
    });

    it("advertises sane numeric ranges", () => {
        for (const p of allProfiles) {
            expect(p.http2.initialWindowSize).toBeGreaterThan(0);
            expect(p.http2.maxFrameSize).toBeGreaterThanOrEqual(16384); // RFC 9113 minimum
            expect(p.http2.headerTableSize).toBeGreaterThanOrEqual(0);
            expect(p.http2.weight).toBeGreaterThanOrEqual(1);
            expect(p.http2.weight).toBeLessThanOrEqual(256); // 1..256 per RFC 7540
            expect(p.http2.settings.enablePush).toBe(false); // every shipped browser disables push
        }
    });

    it("Chrome and Edge share the same HTTP/2 tuning", () => {
        // Edge is Chromium-based; its window/frame/table sizes mirror Chrome.
        const chrome = ChromeProfiles.chrome140;
        const edge = EdgeProfiles.edge128;
        expect(edge.http2.initialWindowSize).toBe(chrome.http2.initialWindowSize);
        expect(edge.http2.maxFrameSize).toBe(chrome.http2.maxFrameSize);
        expect(edge.http2.headerTableSize).toBe(chrome.http2.headerTableSize);
    });

    it("h2 default headers (when present) are non-empty, lowercase-named, and no h1 overlap", () => {
        // The field exists precisely for h2-only headers (`priority`, `te`);
        // an overlap with the HTTP/1.1 defaults would let the same header be
        // applied twice or fight over precedence.
        for (const p of allProfiles) {
            const headers = p.http2.http2DefaultHeaders;
            if (headers === undefined) {
                continue;
            }
            for (const [name, value] of Object.entries(headers)) {
                expect(name, `${p.id}: h2 header name must be lowercase`).toBe(name.toLowerCase());
                expect(value.length, `${p.id}: h2 header ${name} must be non-empty`).toBeGreaterThan(0);
                expect(
                    p.http1.defaultHeaders[name],
                    `${p.id}: h2 default ${name} duplicates an h1 default`,
                ).toBeUndefined();
            }
        }
    });
});

describe("shipped profiles — HTTP/1 invariants", () => {
    it("connection is keep-alive and accept-encoding advertises br", () => {
        for (const p of allProfiles) {
            expect(p.http1.connection).toBe("keep-alive");
            expect(p.http1.acceptEncoding).toContain("br");
        }
    });

    it("header order is non-empty and duplicate-free", () => {
        for (const p of allProfiles) {
            expect(p.http1.headerOrder.length).toBeGreaterThan(0);
            expect(new Set(p.http1.headerOrder).size).toBe(p.http1.headerOrder.length);
        }
    });

    it("every profile advertises a non-empty user-agent matching its family", () => {
        const uaByFamily: Record<string, RegExp> = {
            chrome: /Chrome\//,
            firefox: /Firefox\//,
            safari: /Version\//,
            edge: /Edg\//,
        };
        for (const p of allProfiles) {
            const ua = p.http1.defaultHeaders["user-agent"];
            if (typeof ua !== "string") {
                throw new Error(`${p.id}: defaultHeaders must carry a string user-agent`);
            }
            const familyPattern = uaByFamily[p.name];
            if (familyPattern === undefined) {
                throw new Error(`no user-agent pattern registered for family ${p.name}`);
            }
            expect(ua.length).toBeGreaterThan(0);
            expect(ua).toMatch(familyPattern);
        }
    });
});

describe("shipped profiles — TLS impersonation fields", () => {
    it("Chrome and Edge advertise uncompressed EC point format (0x00)", () => {
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.tls.ecPointFormats, `${p.id}`).toEqual([0x00]);
        }
    });

    it("Chrome and Edge advertise brotli-only compress_certificate (0x02)", () => {
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.tls.compressCertificateAlgorithms, `${p.id}`).toEqual([0x02]);
        }
    });

    it("Chrome and Edge set record padding to 512 bytes", () => {
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.tls.recordPadding, `${p.id}`).toBe(512);
        }
    });

    it("Firefox 128+ advertises uncompressed EC point format (0x00)", () => {
        expect(FirefoxProfiles.firefox128.tls.ecPointFormats).toEqual([0x00]);
        expect(FirefoxProfiles.firefox135.tls.ecPointFormats).toEqual([0x00]);
    });

    it("Firefox 128+ advertises brotli + zlib compress_certificate (0x02, 0x01)", () => {
        // Firefox differs from Chrome: it also offers zlib (0x01) after brotli.
        expect(FirefoxProfiles.firefox128.tls.compressCertificateAlgorithms).toEqual([0x02, 0x01]);
        expect(FirefoxProfiles.firefox135.tls.compressCertificateAlgorithms).toEqual([0x02, 0x01]);
    });

    it("Firefox does not set record padding (undefined)", () => {
        expect(FirefoxProfiles.firefox128.tls.recordPadding).toBeUndefined();
        expect(FirefoxProfiles.firefox135.tls.recordPadding).toBeUndefined();
        expect(FirefoxProfiles.firefox120.tls.recordPadding).toBeUndefined();
    });

    it("firefox-120 does not carry impersonation fields (predates the data)", () => {
        expect(FirefoxProfiles.firefox120.tls.ecPointFormats).toBeUndefined();
        expect(FirefoxProfiles.firefox120.tls.compressCertificateAlgorithms).toBeUndefined();
    });

    it("Safari advertises uncompressed EC point format and brotli compress_certificate", () => {
        for (const p of Object.values(SafariProfiles)) {
            expect(p.tls.ecPointFormats, `${p.id}`).toEqual([0x00]);
            expect(p.tls.compressCertificateAlgorithms, `${p.id}`).toEqual([0x02]);
        }
    });

    it("Safari does not set record padding (undefined)", () => {
        for (const p of Object.values(SafariProfiles)) {
            expect(p.tls.recordPadding, `${p.id}`).toBeUndefined();
        }
    });
});

describe("shipped profiles — HTTP/2 impersonation fields", () => {
    it("Chrome and Edge share the same SETTINGS id wire order [1, 2, 4, 6]", () => {
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.http2.settingsOrder, `${p.id}`).toEqual([1, 2, 4, 6]);
        }
    });

    it("Chrome and Edge do NOT grease the HTTP/2 SETTINGS frame", () => {
        // Real Chrome 131/140 SETTINGS carry exactly ids [1, 2, 4, 6] (see the
        // tls.peet.ws oracle captures) — no GREASE setting entry.
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.http2.grease, `${p.id}`).toBe(false);
        }
    });

    it("Chrome and Edge send connection WINDOW_UPDATE 15663105 in preface", () => {
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.http2.connectionWindowUpdate, `${p.id}`).toBe(15663105);
        }
    });

    it("Chrome and Edge use the standard pseudo-header order", () => {
        const order = ["method", "authority", "scheme", "path"];
        for (const p of [...Object.values(ChromeProfiles), ...Object.values(EdgeProfiles)]) {
            expect(p.http2.pseudoHeaderOrder, `${p.id}`).toEqual(order);
        }
    });

    it("Firefox 128+ uses SETTINGS id wire order [1, 2, 4, 5] (firefox-133 oracle)", () => {
        // Firefox ends its SETTINGS with MAX_FRAME_SIZE (5), where Chrome sends
        // MAX_HEADER_LIST_SIZE (6) — akamai `1:65536;2:0;4:131072;5:16384|...|m,p,a,s`.
        expect(FirefoxProfiles.firefox128.http2.settingsOrder).toEqual([1, 2, 4, 5]);
        expect(FirefoxProfiles.firefox135.http2.settingsOrder).toEqual([1, 2, 4, 5]);
    });

    it("Firefox 128+ uses Firefox's pseudo-header order (distinct from Chrome)", () => {
        // firefox-133 oracle HEADERS: :method, :path, :authority, :scheme.
        const order = ["method", "path", "authority", "scheme"];
        expect(FirefoxProfiles.firefox128.http2.pseudoHeaderOrder).toEqual(order);
        expect(FirefoxProfiles.firefox135.http2.pseudoHeaderOrder).toEqual(order);
    });

    it("Firefox 128+ does NOT inject GREASE in HTTP/2", () => {
        expect(FirefoxProfiles.firefox128.http2.grease).toBe(false);
        expect(FirefoxProfiles.firefox135.http2.grease).toBe(false);
    });

    it("Firefox 128+ sends connection WINDOW_UPDATE 12517377 (distinct from Chrome)", () => {
        expect(FirefoxProfiles.firefox128.http2.connectionWindowUpdate).toBe(12517377);
        expect(FirefoxProfiles.firefox135.http2.connectionWindowUpdate).toBe(12517377);
    });

    it("Safari does NOT inject GREASE and sends the captured connection WINDOW_UPDATE", () => {
        // curl-impersonate Safari 17.0 macOS capture: WINDOW_UPDATE stream 0
        // increment 10485760 after the SETTINGS frame; Safari 18.0 macOS
        // capture: 10420225 (10420225 + the 65535 RFC default = 10 MiB total).
        // The pre-0.2.5 0 value made the engine emit a WINDOW_UPDATE with a
        // 0 increment — a PROTOCOL_ERROR (RFC 9113 §6.9) and the direct cause
        // of the nginx GOAWAY in #55.
        for (const p of Object.values(SafariProfiles)) {
            expect(p.http2.grease, `${p.id}`).toBe(false);
        }
        expect(SafariProfiles.safari17.http2.connectionWindowUpdate).toBe(10485760);
        expect(SafariProfiles.safari18.http2.connectionWindowUpdate).toBe(10420225);
    });

    it("Safari uses WebKit's pseudo-header order (distinct from Chrome)", () => {
        // Safari 17.0 macOS capture: :method,:scheme,:path,:authority.
        // Safari 18.0 macOS capture: :method,:scheme,:authority,:path (18-era
        // reshuffle) — confirmed by the iOS 18.3 browserleaks capture
        // (lexiforest/curl_cffi#530) and tls-client's Safari 27.2 desktop
        // capture. NOT Chrome's m,a,s,p.
        expect(SafariProfiles.safari17.http2.pseudoHeaderOrder).toEqual([
            "method", "scheme", "path", "authority",
        ]);
        expect(SafariProfiles.safari18.http2.pseudoHeaderOrder).toEqual([
            "method", "scheme", "authority", "path",
        ]);
    });

    it("safari-17 SETTINGS match the Safari 17.0 macOS capture (2:0;4:4194304;3:100)", () => {
        // Ground truth: lexiforest/curl-impersonate tests/signatures/
        // safari_17.0_macOS.yaml — SETTINGS frame ids [2, 4, 3] in that order,
        // akamai `2:0;4:4194304;3:100|10485760|0|m,s,p,a`. Real Safari 17.x
        // sends no HEADER_TABLE_SIZE (1), no MAX_FRAME_SIZE (5), no
        // MAX_HEADER_LIST_SIZE (6), and no h2 GREASE.
        const h2 = SafariProfiles.safari17.http2;
        expect(h2.settingsOrder).toEqual([2, 4, 3]);
        expect(h2.settings).toEqual({
            enablePush: false,
            maxConcurrentStreams: 100,
            initialWindowSize: 4194304,
        });
        expect(h2.http2DefaultHeaders).toBeUndefined();
    });

    it("safari-18 SETTINGS match the Safari 18.0 macOS capture (2:0;3:100;4:2097152;8:1;9:1)", () => {
        // Ground truth: lexiforest/curl-impersonate tests/signatures/
        // safari_18.0_macOS.yaml — SETTINGS frame ids [2, 3, 4, 8, 9] in that
        // order, akamai `2:0;3:100;4:2097152;8:1;9:1|10420225|0|m,s,a,p` (same
        // akamai hash as the iOS 18.3 browserleaks capture in
        // lexiforest/curl_cffi#530). Safari 18 navigations add the
        // extensible-priority header on h2 (18.0/18.4 captures).
        const h2 = SafariProfiles.safari18.http2;
        expect(h2.settingsOrder).toEqual([2, 3, 4, 8, 9]);
        expect(h2.settings).toEqual({
            enablePush: false,
            maxConcurrentStreams: 100,
            initialWindowSize: 2097152,
            enableConnectProtocol: 1,
            noRfc7540Priorities: 1,
        });
        expect(h2.http2DefaultHeaders).toEqual({ "priority": "u=0, i" });
    });

    it("firefox-120 does not carry HTTP/2 impersonation fields (predates the data)", () => {
        expect(FirefoxProfiles.firefox120.http2.settingsOrder).toBeUndefined();
        expect(FirefoxProfiles.firefox120.http2.grease).toBeUndefined();
        expect(FirefoxProfiles.firefox120.http2.connectionWindowUpdate).toBeUndefined();
        expect(FirefoxProfiles.firefox120.http2.pseudoHeaderOrder).toBeUndefined();
    });
});

describe("shipped profiles — HTTP/2 HEADERS priority block", () => {
    /**
     * The request-HEADERS priority block per profile id — capture-backed
     * values only (weight is the on-wire byte; raw block per family:
     * Chrome `80 00 00 00 ff`, Firefox-135 `00 00 00 00 ff`, Safari 17
     * `00 00 00 00 fe`, Safari 18 `00 00 00 00 ff`). An entry of
     * `undefined` asserts the profile leaves the field absent: profiles
     * without a capture at their version (edge-120/128, firefox-120/128)
     * must not guess, and priority-deprecating browsers (Safari 26-era
     * captures send HEADERS flags 0x05 with no block) stay absent.
     */
    const expectedHeadersPriority: Readonly<Record<string, Http2HeadersPriority | undefined>> = {
        "chrome-120": { exclusive: true, streamDependency: 0, weight: 0xff },
        "chrome-128": { exclusive: true, streamDependency: 0, weight: 0xff },
        "chrome-140": { exclusive: true, streamDependency: 0, weight: 0xff },
        "chrome-158": { exclusive: true, streamDependency: 0, weight: 0xff },
        "edge-120": undefined,
        "edge-128": undefined,
        "firefox-120": undefined,
        "firefox-128": undefined,
        "firefox-135": { exclusive: false, streamDependency: 0, weight: 0xff },
        "safari-17": { exclusive: false, streamDependency: 0, weight: 0xfe },
        "safari-18": { exclusive: false, streamDependency: 0, weight: 0xff },
    };

    it("the table covers every shipped profile id", () => {
        // A newly shipped profile must decide: capture-backed block or
        // explicit absence — it cannot silently skip the table.
        expect(Object.keys(expectedHeadersPriority).sort()).toEqual(
            allProfiles.map((p) => p.id).sort(),
        );
    });

    it("each profile carries its capture-backed block or has the field absent", () => {
        for (const p of allProfiles) {
            expect(p.http2.headersPriority, `${p.id}: headersPriority`).toEqual(
                expectedHeadersPriority[p.id],
            );
        }
    });

    it("headersPriority is optional at the type level", () => {
        // Under exactOptionalPropertyTypes, `headersPriority?` means
        // absent-or-present — never present-as-undefined.
        expectTypeOf<Http2Profile["headersPriority"]>().toEqualTypeOf<Http2HeadersPriority | undefined>();

        // @ts-expect-error — assigning undefined to the optional field is a
        // compile error (TS2379); the field must be omitted instead.
        const asUndefined: Http2Profile = {
            ...ChromeProfiles.chrome140.http2,
            headersPriority: undefined,
        };
        expect(asUndefined.initialWindowSize).toBe(6291456);
    });
});

describe("registry — overwrite and ordering", () => {
    it("registerProfile overwrites a built-in id with a new reference", () => {
        // The registry contract: "Overwrites any existing profile with the same id."
        const original = getProfile("chrome-140");
        const replacement: BrowserProfile = {
            ...original,
            version: "140.0.0.0-fake",
        };

        registerProfile(replacement);
        try {
            expect(getProfile("chrome-140")).toBe(replacement);
            expect(getProfile("chrome-140")).not.toBe(original);
            expect(getProfile("chrome-140").version).toBe("140.0.0.0-fake");
        } finally {
            // Restore the built-in so other test files / tests see the original.
            registerProfile(original);
        }
        expect(getProfile("chrome-140")).toBe(original);
    });

    it("listProfiles returns a fresh array each call — the registry cannot be mutated through it", () => {
        // The return type is readonly ProfileId[] (pushing is a compile error
        // by contract); the teeth here are that no caller-held reference
        // aliases the registry's storage: every call hands back a fresh array.
        const first = listProfiles();
        const second = listProfiles();
        expect(first).not.toBe(second);
        expect(first).toEqual(second);
        expect(listProfiles()).toEqual(first);
    });

    it("built-ins are listed in family insertion order (chrome, firefox, safari, edge)", () => {
        const ids = listProfiles();
        const chromeIdx = ids.indexOf("chrome-120");
        const firefoxIdx = ids.indexOf("firefox-120");
        const safariIdx = ids.indexOf("safari-17");
        const edgeIdx = ids.indexOf("edge-120");

        expect(chromeIdx).toBeGreaterThanOrEqual(0);
        expect(chromeIdx).toBeLessThan(firefoxIdx);
        expect(firefoxIdx).toBeLessThan(safariIdx);
        expect(safariIdx).toBeLessThan(edgeIdx);
    });

    it("profileMaps export exactly the expected families", () => {
        expect(Object.keys(profileMaps).sort()).toEqual([
            "ChromeProfiles",
            "EdgeProfiles",
            "FirefoxProfiles",
            "SafariProfiles",
        ]);
    });
});
