# @browsercore/profiles

[![npm version](https://img.shields.io/npm/v/@browsercore/profiles)](https://www.npmjs.com/package/@browsercore/profiles)
[![CI](https://img.shields.io/github/actions/workflow/status/jverneuer/browsercore-profiles/ci.yml?label=ci)](https://github.com/jverneuer/browsercore-profiles/actions/workflows/ci.yml)

Browser fingerprint definitions (TLS / HTTP/2 / HTTP/1.1). Pure data, no protocol implementation lives here. Higher layers read these definitions and translate them into bytes, header order, and SETTINGS frames.

## Responsibility

Define WHAT a browser fingerprint looks like: ordered cipher suites, TLS extension order, GREASE behavior, HTTP/2 SETTINGS, and HTTP/1.1 header order. Adding a new Chrome version means adding a new entry here. The protocol implementations never change.

## What it does NOT know about

- TLS handshakes or cryptography
- HTTP parsing or serialization
- Sockets or I/O
- Cookies

## Install

```bash
npm install @browsercore/profiles
```

## Quick usage

```ts
import { getProfile, listProfiles, registerProfile } from "@browsercore/profiles";

const chrome = getProfile("chrome-140"); // registry ids are bare literals, no cast
console.log(chrome.tls.cipherSuites); // ordered cipher list
console.log(chrome.http2.settings); // HTTP/2 SETTINGS frame values

const all = listProfiles(); // ["chrome-120", "chrome-128", ...] in insertion order

registerProfile(myCustomProfile); // extensibility hook
```

**Canonical id types.** `ProfileId` is declared canonically in `@browsercore/contracts` (≥ 0.2.6, `src/models.ts`) and re-exported from this package. It is the closed set of registry-shipped ids widened with `(string & Record<never, never>)`, so known ids keep literal autocomplete and typo-flagging while runtime-registered custom ids (`registerProfile`) stay assignable. `RegisteredProfileId`, the closed registry set, is declared here as a verbatim mirror of contracts' union; contracts exports the identical union at its package root (≥ 0.2.7). `tests/canonical-id.test.ts` pins the local union to the registry data so it cannot drift. String literals are assignable to `ProfileId`, with no cast required. Unknown ids are guarded at runtime: `getProfile` throws `UnknownProfileError` for any id not in the registry.

## Public API

| Export | Kind | Purpose |
| --- | --- | --- |
| `getProfile()` | function | Look up a profile by id (throws `UnknownProfileError` if absent) |
| `listProfiles()` | function | List every registered id, in insertion order |
| `registerProfile()` | function | Register or overwrite a custom profile at runtime |
| `diffProfiles()` | function | Field-by-field diff of two profiles, reporting each differing path |
| `DiffOptions` | interface | Diff tuning (e.g. order-sensitive vs. multiset array comparison) |
| `ProfileDiff` | interface | A single difference located by its dotted path |
| `buildExpectedClientHello()` | function | Project a profile's TLS fields onto expected wire codes |
| `validateProfileAgainstCapture()` | function | Validate a profile against a captured ClientHello |
| `ValidationResult` | interface | `{ ok, diffs }` outcome of validation |
| `TlsCapture` | interface | A captured ClientHello parsed out of a packet capture |
| `ClientHelloExpected` | interface | The wire values a profile's ClientHello should carry |
| `cipherSuiteToWire()` | function | Map a cipher-suite name to its 2-byte IANA wire code (throws `ProfileError` on an unknown name) |
| `CIPHER_SUITE_CODES` / `NAMED_GROUP_CODES` / `SIGNATURE_SCHEME_CODES` / `VERSION_CODES` | const maps | IANA TLS wire-code tables keyed by the names used in profiles |
| `CIPHER_GREASE_PLACEHOLDER` | const | Cipher-suite name marking a GREASE slot (RFC 8701) in a profile |
| `BrowserProfile` | interface | Complete fingerprint across TLS + HTTP/2 + HTTP/1.1 |
| `TlsProfile` | interface | Cipher order, extensions, GREASE, signature algorithms |
| `Http2Profile` | interface | SETTINGS, window sizes, priority |
| `Http2Settings` | interface | HTTP/2 numeric settings (RFC 9113 §6.5.1) |
| `Http2Priority` | interface | Stream priority descriptor |
| `Http2HeadersPriority` | interface | Request-HEADERS priority block (exclusive, stream dependency, on-wire weight byte) |
| `Http1Profile` | interface | Default headers, header order, accept-encoding |
| `ProfileId` | type alias | Canonical profile identifier re-exported from `@browsercore/contracts`: registry ids + custom registered ids (`"chrome-140"`) |
| `RegisteredProfileId` | literal union | Closed set of registry-shipped ids (mirrors `@browsercore/contracts` `src/models.ts`) |
| `ProfileName` | literal union | `"chrome" \| "firefox" \| "safari" \| "edge"` |
| `ChromeProfiles` / `FirefoxProfiles` / `SafariProfiles` / `EdgeProfiles` | const maps | Per-browser profile definitions |
| `assertNever()` | function | Exhaustiveness check for switches over unions |
| `ProfileError` | class | Base typed error (matched on `kind`) |
| `UnknownProfileError` | class | Thrown when a profile id is not found |
| `ValidationError` | class | Thrown on an unknown profile value or bad capture |

## Shipped profiles

| Browser | Profiles |
| --- | --- |
| Chrome | `chrome-120`, `chrome-128`, `chrome-140` |
| Firefox | `firefox-120`, `firefox-128`, `firefox-135` |
| Safari | `safari-17`, `safari-18` |
| Edge | `edge-120`, `edge-128` |

`chrome-128` is the one profile that knowingly deviates from its capture. Real Chrome 124–130 offers the draft X25519Kyber768 group with a 1216-byte hybrid share; this stack has no Kyber backend. Offering the group without a real share does not work either way: a classical-only share under the hybrid group id makes strict servers reject the whole ClientHello, and advertising the group without a share makes servers that prefer it ask for it (jverneuer/browsercore-tls#127). The profile therefore offers the final X25519MLKEM768 group, as `chrome-140` does: the same share shape, two other group ids. Everything else follows the chrome-124 capture.

### HTTP/2 HEADERS priority

`Http2Profile.headersPriority` is the priority block a profile sends on every request HEADERS frame: the HEADERS PRIORITY flag (0x20) plus its 5-byte payload (exclusive bit, stream dependency, and weight as the on-wire byte 0–255). That byte follows the convention `@browsercore/http2`'s `PriorityFields.weight` uses; RFC 7540 §5.3.2 maps logical weight 1–256 to wire 0–255. The Chrome profiles (`chrome-120`, `chrome-128`, `chrome-140`) set `{ exclusive: true, streamDependency: 0, weight: 0xff }`; `firefox-135` sets `{ exclusive: false, streamDependency: 0, weight: 0xff }`; `safari-17` sets `{ exclusive: false, streamDependency: 0, weight: 0xfe }` and `safari-18` `{ exclusive: false, streamDependency: 0, weight: 0xff }`. `edge-120`, `edge-128`, `firefox-120`, and `firefox-128` leave the field absent (no capture at their versions), and browsers that dropped h2 priorities (Safari 26-era captures send HEADERS flags 0x05 with no block) have no field to set, so consumers send no priority block when it is absent.

## Dependency graph

```
@browsercore/profiles
```

No other `@browsercore/*` runtime packages and no Node built-ins are imported. This is a pure data package. The single declared dependency is `@browsercore/contracts` (type-only): the canonical `ProfileId` is re-exported from it.

## Source layout

```
src/
├─ index.ts            Public API surface, re-exports from the rest of the package
├─ index.internal.ts   Barrel re-exporting the per-browser profile maps
├─ registry.ts         getProfile / listProfiles / registerProfile (Map-backed)
├─ diff.ts             diffProfiles, a field-by-field diff of two profiles
├─ validate.ts         buildExpectedClientHello / validateProfileAgainstCapture / ValidationError
├─ codes.ts            IANA TLS registry codes (cipher suites, groups, versions, sig schemes)
├─ errors.ts           ProfileError / UnknownProfileError
├─ types.ts            BrowserProfile + per-layer profile interfaces
├─ utils.ts            assertNever / createId
└─ profiles/           Per-browser profile definitions
   ├─ chrome.ts        chrome-120, chrome-128, chrome-140
   ├─ firefox.ts       firefox-120, firefox-128, firefox-135
   ├─ safari.ts        safari-17, safari-18
   └─ edge.ts          edge-120, edge-128
```

## Development

Requires **Node >= 26**. ESM only (`"type": "module"`).

```sh
npm install
npm run build    # tsc -p tsconfig.json (emit to dist/)
npm run typecheck
npm run lint     # oxlint --type-aware src/
npm test         # vitest run
```

Run a single test file:

```sh
npx vitest run tests/profiles.test.ts
```

Run tests by name pattern:

```sh
npx vitest run -t "returns a known Chrome profile by id"
```

Generate a coverage report:

```sh
npm test -- --coverage
```

## Contributing

Bug reports, reproductions, docs, and code are all welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); the full guide lives in the [browsersmith repo](https://github.com/jverneuer/browsersmith/blob/main/CONTRIBUTING.md). New contributors can look for the [`good first issue`](https://github.com/jverneuer/browsercore-profiles/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label. For security issues, see [SECURITY.md](SECURITY.md); never file a public issue.

## License

MIT
