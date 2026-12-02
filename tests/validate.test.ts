import { describe, expect, it } from "vitest";
import { getProfile, listProfiles } from "../src/index.js";
import {
    buildExpectedClientHello,
    validateProfileAgainstCapture,
    ValidationError,
} from "../src/validate.js";
import type { TlsCapture } from "../src/validate.js";

describe("buildExpectedClientHello", () => {
    it("projects chrome-140 cipher suites and extensions to known wire codes", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        // GREASE placeholder → canonical first GREASE code 0x0a0a.
        expect(expected.cipherSuites[0]).toBe(0x0a0a);
        // TLS 1.3 suites per IANA registry.
        expect(expected.cipherSuites[1]).toBe(0x1301); // TLS_AES_128_GCM_SHA256
        expect(expected.cipherSuites[2]).toBe(0x1302); // TLS_AES_256_GCM_SHA384
        expect(expected.cipherSuites[3]).toBe(0x1303); // TLS_CHACHA20_POLY1305_SHA256

        // Extension type codes from the IANA TLS ExtensionType registry.
        expect(expected.extensionTypes).toContain(0); // SNI
        expect(expected.extensionTypes).toContain(43); // supported_versions
        expect(expected.extensionTypes).toContain(51); // key_share
        expect(expected.extensionTypes).toContain(13); // signature_algorithms
        expect(expected.extensionTypes).toContain(16); // ALPN
        expect(expected.extensionTypes).toContain(10); // supported_groups

        // Named groups: chrome-140 shares only MLKEM768 + x25519 (secp256r1 is
        // advertised, not shared).
        expect(expected.keyShareGroups).toEqual([0x11ec, 0x001d]);
        expect(expected.keyShareGroups).not.toContain(0x0017); // secp256r1
        // Advertised (supported_groups) list: the shared list plus P-256/P-384.
        expect(expected.keyShareAdvertisedGroups).toEqual([0x11ec, 0x001d, 0x0017, 0x0018]);

        // Signature schemes (first entry: ecdsa_secp256r1_sha256).
        expect(expected.signatureAlgorithms[0]).toBe(0x0403);

        // Supported versions: TLS 1.3 then TLS 1.2.
        expect(expected.supportedVersions[0]).toBe(0x0304);
        expect(expected.supportedVersions[1]).toBe(0x0303);

        expect(expected.grease).toBe(true);
        expect(expected.sni).toBe("example.com");
    });
});

describe("validateProfileAgainstCapture", () => {
    it("reports ok for a matching fake capture", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("accepts a different GREASE-pattern value in a GREASE cipher slot", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        // Replace the canonical GREASE code with another valid GREASE value.
        const ciphers = [...expected.cipherSuites];
        ciphers[0] = 0x1a1a;

        const capture: TlsCapture = {
            cipherSuites: ciphers,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("reports not ok with diffs for a mismatched capture", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        const firstCipher = expected.cipherSuites[0];
        if (firstCipher === undefined) {
            throw new Error("chrome-140 must advertise at least one cipher suite");
        }
        const capture: TlsCapture = {
            // First real cipher suite flipped to a wrong value.
            cipherSuites: [firstCipher, 0xdead, ...expected.cipherSuites.slice(2)],
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            // GREASE flag also flipped.
            grease: false,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.grease")).toBe(true);
        expect(result.diffs.some((d) => d.path === "tls.cipherSuites[1]")).toBe(true);
    });

    it("reports a positional diff when an extension type mismatches (default)", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        // Extension order is the primary fingerprint signal, so the default
        // comparison is element-by-element: a wrong type at index 0 is a
        // positional diff, not a set-membership diff.
        const extensionTypes = [...expected.extensionTypes];
        extensionTypes[0] = 9999;

        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.extensionTypes[0]")).toBe(true);
    });

    it("reports a permuted extensionOrder by default and accepts it with ignoreExtensionOrder", () => {
        // Regression: real Chrome permutes its extension order per connection
        // (39 distinct orders in the chrome-158 capture), so a permuted capture
        // needs the explicit opt-in; the default must still catch a wrong order
        // for clients that do not permute (curl-impersonate, Firefox, Safari).
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: [...expected.extensionTypes].reverse(),
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const byPosition = validateProfileAgainstCapture(profile, capture);
        expect(byPosition.ok).toBe(false);
        expect(byPosition.diffs.some((d) => d.path === "tls.extensionTypes[0]")).toBe(true);

        const asSet = validateProfileAgainstCapture(profile, capture, {
            ignoreExtensionOrder: true,
        });
        expect(asSet.ok).toBe(true);
        expect(asSet.diffs).toEqual([]);
    });

    it("with ignoreExtensionOrder, reports set membership (missing/extra), not position", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        // Drop signature_algorithms (13) and add an unknown type 9999. In set
        // mode the diffs are membership diffs, not tls.extensionTypes[0].
        const extensionTypes = [...expected.extensionTypes];
        extensionTypes[0] = 9999;

        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture, {
            ignoreExtensionOrder: true,
        });

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.extensionTypes.missing(0xd)")).toBe(true);
        expect(result.diffs.some((d) => d.path === "tls.extensionTypes.extra(0x270f)")).toBe(true);
    });

    it("skips GREASE extension types in a greasing profile's capture", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: [0xeaea, ...expected.extensionTypes, 0xcaca],
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("builds an expected ClientHello for every registered profile", () => {
        // The cipher/signature lookup tables must cover every value the shipped
        // profiles use; a missing entry is a latent bug (throws ValidationError).
        for (const id of listProfiles()) {
            const profile = getProfile(id);
            expect(() => buildExpectedClientHello(profile, "example.com")).not.toThrow();
        }
    });

    it("maps Firefox cipher suites and signature schemes to IANA codes", () => {
        const profile = getProfile("firefox-135");
        const expected = buildExpectedClientHello(profile, "example.com");

        // Firefox leads with TLS_AES_128_GCM_SHA256. Its signature scheme set
        // mirrors curl-impersonate's nss.c signatures[]: ECDSA across the three
        // NIST curves, RSA-PSS across the three lengths, PKCS#1 across the
        // three lengths, plus the legacy ecdsa_sha1 and rsa_pkcs1_sha1. Note:
        // Firefox does NOT advertise ed25519 (unlike Chrome) — verified against
        // the curl-impersonate firefox-133 capture.
        expect(expected.cipherSuites[0]).toBe(0x1301);
        expect(expected.signatureAlgorithms).toContain(0x0603); // ecdsa_secp521r1_sha512
        expect(expected.signatureAlgorithms).toContain(0x0806); // rsa_pss_rsae_sha512
        expect(expected.signatureAlgorithms).toContain(0x0601); // rsa_pkcs1_sha512
        expect(expected.signatureAlgorithms).toContain(0x0203); // ecdsa_sha1
        expect(expected.signatureAlgorithms).toContain(0x0201); // rsa_pkcs1_sha1
        expect(expected.signatureAlgorithms).not.toContain(0x0807); // no ed25519
    });

    it("maps Safari cipher suites (SHA-CBC + 3DES tail) to IANA codes", () => {
        const profile = getProfile("safari-18");
        const expected = buildExpectedClientHello(profile, "example.com");

        // Per curl-impersonate ground truth, Safari's legacy tail uses SHA-CBC
        // (not SHA-256/SHA-384 CBC) variants followed by a 3DES tail — BoringSSL
        // dropped these, but curl-impersonate restores them.
        expect(expected.cipherSuites).toContain(0xc00a); // ECDSA AES-256-CBC-SHA
        expect(expected.cipherSuites).toContain(0xc009); // ECDSA AES-128-CBC-SHA
        expect(expected.cipherSuites).toContain(0x0035); // RSA AES-256-CBC-SHA
        expect(expected.cipherSuites).toContain(0x002f); // RSA AES-128-CBC-SHA
        expect(expected.cipherSuites).toContain(0xc008); // ECDSA 3DES-EDE-CBC-SHA
        expect(expected.cipherSuites).toContain(0xc012); // ECDHE-RSA 3DES-EDE-CBC-SHA
        expect(expected.cipherSuites).toContain(0x000a); // RSA 3DES-EDE-CBC-SHA
    });

    it("throws ValidationError when a profile references an unknown cipher suite", () => {
        const profile = getProfile("chrome-140");
        const bad: typeof profile = {
            ...profile,
            tls: { ...profile.tls, cipherSuites: ["NOT_A_REAL_CIPHER"] },
        };

        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
    });

    it("reports a mismatch when a GREASE cipher slot holds a non-GREASE value", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");

        // Index 0 is a GREASE slot; a non-GREASE value there must be flagged.
        const ciphers = [...expected.cipherSuites];
        ciphers[0] = 0xdead;

        const capture: TlsCapture = {
            cipherSuites: ciphers,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.cipherSuites[0]")).toBe(true);
    });
});

describe("buildExpectedClientHello — projection error paths", () => {
    // The codes tables double as an allow-list: an unknown name in a profile is a
    // bug, and projection surfaces it as a ValidationError naming the field.
    const base = getProfile("chrome-140");

    it("throws ValidationError naming the cipher suite field on an unknown cipher", () => {
        const bad = { ...base, tls: { ...base.tls, cipherSuites: ["NOPE"] } } as typeof base;
        try {
            buildExpectedClientHello(bad, "example.com");
            expect.unreachable("expected throw");
        } catch (e) {
            expect(e).toBeInstanceOf(ValidationError);
            expect((e as Error).message).toContain("cipher suite");
            expect((e as Error).message).toContain("NOPE");
        }
    });

    it("throws ValidationError on an unknown named group", () => {
        const bad = { ...base, tls: { ...base.tls, keyShareGroups: ["no-group"] } } as typeof base;
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/named group/);
    });

    it("throws ValidationError on an unknown advertised named group", () => {
        const bad = {
            ...base,
            tls: { ...base.tls, keyShareAdvertisedGroups: ["no-group"] },
        } as typeof base;
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/named group/);
    });

    it("throws ValidationError on an unknown signature scheme", () => {
        const bad = {
            ...base,
            tls: { ...base.tls, signatureAlgorithms: ["no-sig"] },
        } as typeof base;
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/signature scheme/);
    });

    it("throws ValidationError on an unknown TLS version", () => {
        const bad = {
            ...base,
            tls: { ...base.tls, supportedVersions: ["TLS 9.9"] },
        } as typeof base;
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/TLS version/);
    });

    it("throws on the first bad value only (stops at the offending suite)", () => {
        // mapCipherSuite throws eagerly, so a bad entry surfaces before later ones.
        const bad = {
            ...base,
            tls: {
                ...base.tls,
                cipherSuites: ["TLS_AES_128_GCM_SHA256", "BAD_CIPHER"],
            },
        } as typeof base;
        try {
            buildExpectedClientHello(bad, "example.com");
            expect.unreachable("expected throw");
        } catch (e) {
            expect((e as Error).message).toContain("BAD_CIPHER");
        }
    });
});

describe("ValidationError", () => {
    it("has kind 'ValidationError', a descriptive name, and a ProfileError chain", () => {
        // ValidationError extends ProfileError; confirm its discriminant + name so
        // callers matching on `kind` / `name` keep working.
        const cause = new Error("boom");
        const err = new ValidationError("bad", { cause });
        expect(err.kind).toBe("ValidationError");
        expect(err.name).toBe("ValidationError");
        expect(err.message).toBe("bad");
        expect(err.cause).toBe(cause);
        // Falls back to undefined cause when not provided.
        expect(new ValidationError("bad").cause).toBeUndefined();
    });
});

describe("validateProfileAgainstCapture — remaining mismatch paths", () => {
    it("reports diffs when supportedVersions mismatch", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const [newest, older] = expected.supportedVersions;
        if (newest === undefined || older === undefined) {
            throw new Error("chrome-140 must advertise exactly the two expected versions");
        }
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: [older, newest],
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.supportedVersions[0]")).toBe(true);
        expect(result.diffs.some((d) => d.path === "tls.supportedVersions[1]")).toBe(true);
    });

    it("reports diffs when keyShareGroups mismatch", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const groups = [...expected.keyShareGroups];
        groups[0] = 0x0018; // secp384r1 instead of X25519MLKEM768
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: groups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.keyShareGroups[0]")).toBe(true);
    });

    it("skips GREASE-pattern entries in a greasing profile's group capture lists", () => {
        // Real captures carry randomized GREASE group ids (e.g. 0x2a2a from the
        // chrome-131 oracle) that the profile cannot predict — the `grease`
        // flag drives those slots, so they must not count as mismatches.
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: [0x2a2a, ...expected.keyShareGroups],
            keyShareAdvertisedGroups: [0x2a2a, ...(expected.keyShareAdvertisedGroups ?? [])],
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("reports a diff when a non-greasing profile's capture carries a GREASE-pattern group", () => {
        // Firefox does not grease; a GREASE-pattern id in its capture is a real
        // divergence, not a slot to skip.
        const profile = getProfile("firefox-135");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: [0x1a1a, ...expected.keyShareGroups],
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: false,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.keyShareGroups[6]")).toBe(true);
    });

    it("reports diffs when keyShareAdvertisedGroups mismatch", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const advertised = [...(expected.keyShareAdvertisedGroups ?? [])];
        advertised[2] = 0x0019; // secp521r1 instead of secp256r1
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            keyShareAdvertisedGroups: advertised,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.keyShareAdvertisedGroups[2]")).toBe(true);
    });

    it("does not diff keyShareAdvertisedGroups when the capture omits them", () => {
        // Older captures predate the advertised/shared split; absence from the
        // capture is not a mismatch (same rule as ecPointFormats).
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("reports diffs when signatureAlgorithms mismatch", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const sigs = [...expected.signatureAlgorithms];
        sigs[0] = 0x0201; // rsa_pkcs1_sha1 instead of ecdsa_secp256r1_sha256
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: sigs,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.signatureAlgorithms[0]")).toBe(true);
    });

    it("reports a per-index diff when the capture cipher list is shorter than expected", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            // Drop the trailing two suites — those indices must show as diffs.
            cipherSuites: expected.cipherSuites.slice(0, -2),
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        const last = expected.cipherSuites.length - 1;
        expect(result.diffs.some((d) => d.path === `tls.cipherSuites[${last}]`)).toBe(true);
    });

    it("reports diffs when the capture cipher list is longer than expected", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: [...expected.cipherSuites, 0x1304], // extra TLS_AES_128_CCM_SHA256
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(
            result.diffs.some((d) => d.path === `tls.cipherSuites[${expected.cipherSuites.length}]`),
        ).toBe(true);
    });

    it("accepts a non-GREASE profile (Firefox) against a matching capture", () => {
        // Firefox has grease:false and no GREASE cipher slot — its happy path must
        // not depend on GREASE-aware comparison.
        const profile = getProfile("firefox-135");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: false,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("accepts the maximum GREASE value 0xfafa in a GREASE cipher slot", () => {
        // The GREASE range is 0x0a0a..0xfafa in steps of 0x1010; the top end must
        // be accepted just like the canonical 0x0a0a.
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const ciphers = [...expected.cipherSuites];
        ciphers[0] = 0xfafa;
        const capture: TlsCapture = {
            cipherSuites: ciphers,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
    });

    it("rejects 0x0000 at a GREASE cipher slot (not a real GREASE value)", () => {
        // RFC 8701 reserves 0x0a0a..0xfafa in steps of 0x1010; 0x0000 shares the
        // high===low byte shape but is NOT a GREASE value, so it must be flagged.
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const ciphers = [...expected.cipherSuites];
        ciphers[0] = 0x0000; // GREASE slot carrying 0x0000

        const capture: TlsCapture = {
            cipherSuites: ciphers,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.cipherSuites[0]")).toBe(true);
    });
});

describe("buildExpectedClientHello — ecPointFormats and compressCertificateAlgorithms", () => {
    it("projects ecPointFormats and compressCertificateAlgorithms for Chrome", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        expect(expected.ecPointFormats).toEqual([0x00]);
        expect(expected.compressCertificateAlgorithms).toEqual([0x02]);
    });

    it("projects Firefox compress_certificate with brotli + zlib order", () => {
        const profile = getProfile("firefox-135");
        const expected = buildExpectedClientHello(profile, "example.com");
        expect(expected.ecPointFormats).toEqual([0x00]);
        // Firefox offers both brotli (0x02) and zlib (0x01) — distinct from Chrome.
        expect(expected.compressCertificateAlgorithms).toEqual([0x02, 0x01]);
    });

    it("returns undefined for these fields when the profile doesn't define them", () => {
        // firefox-120 predates the impersonation data and lacks these fields.
        const profile = getProfile("firefox-120");
        const expected = buildExpectedClientHello(profile, "example.com");
        expect(expected.ecPointFormats).toBeUndefined();
        expect(expected.compressCertificateAlgorithms).toBeUndefined();
    });
});

describe("validateProfileAgainstCapture — ecPointFormats and compressCertificateAlgorithms", () => {
    it("reports ok when ecPointFormats and compressCertificateAlgorithms match", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        // Conditional spreads keep absent optionals genuinely absent under
        // exactOptionalPropertyTypes (an explicit `undefined` is rejected).
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
            ...(expected.ecPointFormats === undefined
                ? {}
                : { ecPointFormats: expected.ecPointFormats }),
            ...(expected.compressCertificateAlgorithms === undefined
                ? {}
                : { compressCertificateAlgorithms: expected.compressCertificateAlgorithms }),
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("reports diffs when ecPointFormats mismatch", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
            ecPointFormats: [0x01], // ANSI X9.62 instead of uncompressed (0x00)
            ...(expected.compressCertificateAlgorithms === undefined
                ? {}
                : { compressCertificateAlgorithms: expected.compressCertificateAlgorithms }),
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.ecPointFormats[0]")).toBe(true);
    });

    it("reports diffs when compressCertificateAlgorithms mismatch", () => {
        const profile = getProfile("firefox-135");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: false,
            ecPointFormats: [0x00], // firefox-135 projects uncompressed — literal keeps eOTP happy (expected.ecPointFormats is `| undefined`)
            compressCertificateAlgorithms: [0x02], // missing zlib (0x01)
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.compressCertificateAlgorithms[1]")).toBe(true);
    });

    it("does not diff when the capture omits these fields (backward compatible)", () => {
        // Older captures lack ecPointFormats / compressCertificateAlgorithms.
        // Their absence must not produce false-positive diffs.
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
            // ecPointFormats and compressCertificateAlgorithms intentionally omitted
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("does not diff when the profile omits these fields", () => {
        // firefox-120 has no impersonation fields; a capture that includes them
        // should not cause false-positive diffs.
        const profile = getProfile("firefox-120");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: false,
            ecPointFormats: [0x00],
            compressCertificateAlgorithms: [0x02],
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });
});

describe("buildExpectedClientHello — opaqueExtensions validation", () => {
    const base = getProfile("chrome-158");

    function withOpaque(opaque: readonly { readonly type: number; readonly body: string }[]) {
        return { ...base, tls: { ...base.tls, opaqueExtensions: opaque } };
    }

    it("accepts chrome-158's trust_anchors opaque extension", () => {
        expect(() => buildExpectedClientHello(base, "example.com")).not.toThrow();
    });

    it("throws when the opaque type is not in extensionOrder", () => {
        const bad = withOpaque([{ type: 0x1234, body: "" }]);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(
            /not in tls\.extensionOrder/,
        );
    });

    it("throws when the opaque type is one the stack encodes from other fields", () => {
        // server_name (0) IS in chrome-158's extensionOrder, so this exercises
        // the encoded-type rule rather than the not-in-order rule.
        const bad = withOpaque([{ type: 0, body: "" }]);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/encoded by the stack/);
    });

    it("throws when the same opaque type is listed twice", () => {
        const bad = withOpaque([
            { type: 51764, body: "" },
            { type: 51764, body: "" },
        ]);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/more than once/);
    });

    it("throws when the body is odd-length", () => {
        const bad = withOpaque([{ type: 51764, body: "0" }]);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/lowercase hex/);
    });

    it("throws when the body is not lowercase hex", () => {
        const bad = withOpaque([{ type: 51764, body: "0A" }]);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/lowercase hex/);
    });

    it("throws when the body is not hex at all", () => {
        const bad = withOpaque([{ type: 51764, body: "zz" }]);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(ValidationError);
        expect(() => buildExpectedClientHello(bad, "example.com")).toThrow(/lowercase hex/);
    });
});

describe("validateProfileAgainstCapture — greaseSignatureAlgorithms", () => {
    it("accepts a leading GREASE value in signatureAlgorithms when the profile opts in", () => {
        const profile = getProfile("chrome-158");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: [0x2a2a, ...expected.signatureAlgorithms],
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("rejects a missing leading GREASE value when the profile opts in", () => {
        const profile = getProfile("chrome-158");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: expected.signatureAlgorithms,
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.signatureAlgorithms[0]")).toBe(true);
    });

    it("rejects a non-GREASE leading value when the profile opts in", () => {
        const profile = getProfile("chrome-158");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: [0xdead, ...expected.signatureAlgorithms],
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.signatureAlgorithms[0]")).toBe(true);
    });

    it("rejects a leading GREASE value when the profile does not opt in", () => {
        const profile = getProfile("chrome-140");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: [0x2a2a, ...expected.signatureAlgorithms],
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.signatureAlgorithms[0]")).toBe(true);
    });
});

describe("validateProfileAgainstCapture — opaque extension bodies", () => {
    it("accepts the captured trust_anchors body", () => {
        const profile = getProfile("chrome-158");
        const expected = buildExpectedClientHello(profile, "example.com");
        const body = profile.tls.opaqueExtensions?.[0]?.body;
        if (body === undefined) {
            throw new Error("chrome-158 must carry a trust_anchors body");
        }
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: [0x2a2a, ...expected.signatureAlgorithms],
            grease: true,
            extensionBodies: { 51764: body },
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });

    it("reports a diff when the captured body differs", () => {
        const profile = getProfile("chrome-158");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: [0x2a2a, ...expected.signatureAlgorithms],
            grease: true,
            extensionBodies: { 51764: "00" },
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(false);
        expect(result.diffs.some((d) => d.path === "tls.opaqueExtensions[51764].body")).toBe(true);
    });

    it("does not diff when the capture omits bodies", () => {
        const profile = getProfile("chrome-158");
        const expected = buildExpectedClientHello(profile, "example.com");
        const capture: TlsCapture = {
            cipherSuites: expected.cipherSuites,
            extensionTypes: expected.extensionTypes,
            supportedVersions: expected.supportedVersions,
            keyShareGroups: expected.keyShareGroups,
            signatureAlgorithms: [0x2a2a, ...expected.signatureAlgorithms],
            grease: true,
        };

        const result = validateProfileAgainstCapture(profile, capture);

        expect(result.ok).toBe(true);
        expect(result.diffs).toEqual([]);
    });
});
