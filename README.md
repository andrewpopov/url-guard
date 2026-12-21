# @andrewpopov/url-guard

An **SSRF guard** for server-side fetches of user-supplied URLs. One superset of
four hand-rolled copies (cairn, bewks, savoro, smarthome) — so every consumer
gets the strongest version, not whichever one they happened to write.

Blocks:
- non-`http(s)` schemes, embedded credentials, and (optionally) disallowed ports;
- `localhost` and internal-suffix hosts (`.local`, `.internal`, `.home.arpa`, …)
  before any DNS lookup;
- IP-literal hosts, and hostnames that **DNS-resolve**, to private / loopback /
  link-local / CGNAT / metadata / multicast / reserved / TEST-NET ranges — IPv4
  **and** IPv6, including hex IPv4-mapped forms (`::ffff:7f00:1`) that naive
  string-matching guards miss. IPv6 is default-deny: anything outside
  `2000::/3` global unicast is blocked, not just an enumerated list of known-bad
  ranges, so newly-reserved or unallocated space is blocked without a code change.

Zero runtime dependencies — Node `dns` + `net` (Node ≥ 20).

## Install

```
npm install github:andrewpopov/url-guard#v0.1.7
```

## Use

```ts
import { assertSafeUrl, UrlNotAllowedError } from '@andrewpopov/url-guard';

try {
  const url = await assertSafeUrl(userUrl, { label: 'Webhook URL' });
  // This is a validated preflight result, not a pinned connection.
} catch (err) {
  if (err instanceof UrlNotAllowedError) {
    // err.reason: 'protocol' | 'credentials' | 'blocked_host' | 'blocked_address' | ...
    throw new BadRequest(err.message);
  }
  throw err;
}
```

It slots straight into `@andrewpopov/webhook-kit` as the injected guard:

```ts
await deliverWebhooks(targets, body, {
  assertSafeUrl: (url) => assertSafeUrl(url, { label: 'Webhook URL' }),
});
```

## API

One entry point: `@andrewpopov/url-guard` (`dist/index.js`).

### Functions

- `assertSafeUrl(rawUrl: string, options?: AssertSafeUrlOptions): Promise<URL>`: parses `rawUrl` and returns the parsed `URL`, or throws `UrlNotAllowedError`. Checks in order: parse (`invalid_url`), protocol (`protocol`), `requireHttps` (`https_required`), credentials (`credentials`), port (`port`), empty host or blocked hostname (`blocked_host`), IP literal (`blocked_address`), then DNS lookup (`unresolvable`, or `blocked_address` if any answer is blocked).
- `isBlockedIp(address: string): boolean`: IPv4 or IPv6 literal in a blocked range. Any other string returns `true`.
- `isBlockedIPv4(address: string): boolean`: dotted quad in private, loopback, link-local, CGNAT, TEST-NET, benchmarking, multicast or reserved space (`0/8`, `10/8`, `127/8`, `100.64/10`, `169.254/16`, `172.16/12`, `192.168/16`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`). Malformed input returns `true`.
- `isBlockedIPv6(address: string): boolean`: default-deny outside `2000::/3`. Embedded-IPv4 forms (mapped, compatible, `64:ff9b::/96`, Teredo, 6to4) are judged by `isBlockedIPv4` on the embedded address. `64:ff9b:1::/48`, `2001:db8::/32`, `3fff::/20` and the rest of `2001::/23` are blocked. Unparseable input returns `true`.
- `ipv6ToBytes(address: string): number[] | null`: 16 bytes of an IPv6 literal (expands `::`, trailing dotted quad, drops a `%zone`); `null` if it cannot be parsed.
- `isBlockedHostname(hostname: string): boolean`: lowercases, drops one trailing dot, then matches `BLOCKED_HOSTNAMES` or any `BLOCKED_HOSTNAME_SUFFIXES`.

### Constants

- `BLOCKED_HOSTNAMES: ReadonlySet<string>`: `localhost`, `localhost.localdomain`.
- `BLOCKED_HOSTNAME_SUFFIXES: readonly string[]`: `.localhost`, `.local`, `.internal`, `.localdomain`, `.home`, `.home.arpa`, `.lan`.

### Classes

- `UrlNotAllowedError extends Error`: `name` is `'UrlNotAllowedError'`; `reason: UrlRejectionReason`. Constructor `(reason, message)`. Messages use the `label` option: `Invalid <label>`, `<label> must use http or https`, `<label> must use https`, `<label> must not contain credentials`, `<label> port is not allowed`, `<label> must include a hostname`, `<label> may not target an internal host`, `<label> resolves to a disallowed address`, `<label> host could not be resolved`.

### Types

- `UrlRejectionReason`: `'invalid_url' | 'protocol' | 'https_required' | 'credentials' | 'port' | 'blocked_host' | 'unresolvable' | 'blocked_address'`.
- `AssertSafeUrlOptions`: the options below.

### Options

| Option | Default | Purpose |
|---|---|---|
| `label` | `"URL"` | Names the URL in error messages. |
| `allowedProtocols` | `['http:','https:']` | Permitted schemes (with the colon). |
| `allowedPorts` | any | If set, a non-empty port must be listed (e.g. `['8080']`); the default port is always allowed. |
| `requireHttps` | `false` | Reject `http:` (require TLS). |
| `lookup` | `dns.lookup(host,{all:true,verbatim:true})` | Injectable resolver returning `{ address }[]`. |
| `lookupTimeoutMs` | `5000` | Bound on the lookup; a timeout or lookup error becomes `unresolvable`. `0` or `Infinity` disables it. |

## Security boundary: preflight only

`assertSafeUrl` validates a URL and its DNS answers **at the moment it runs**.
It does not make a later ordinary `fetch(url)` safe: that fetch resolves the
hostname again, so DNS rebinding can change the destination after validation.

For an untrusted URL, use a transport that connects to a vetted IP while
retaining the original Host/SNI identity, and either rejects redirects or
validates and pins every redirect hop. Rechecking before use and setting
`redirect: 'manual'` reduces exposure, but does not turn this preflight helper
into a complete SSRF boundary. Do not use it as the sole control for metadata,
loopback, or internal-network access.

## Verify locally

```bash
npm ci
npm run hooks
npm run verify
npm audit --omit=dev --audit-level=high
```

## Standards

See `agent_brain/knowledge/shared-package-standards.md` for the shared package standards.

## Project policies

See [Contributing](./CONTRIBUTING.md), [Support](./SUPPORT.md), and the
[Security Policy](./SECURITY.md). This package is licensed under [MIT](./LICENSE).
