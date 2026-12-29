# Google AI, Gemini, Antigravity, and DoH/DoT with FakeDNS

Nadkop ships with `"default": "direct"` and no built-in domain list for Google
AI, Gemini, or Antigravity. Routing relies on your own rules and optional
`Loyalsoldier/v2ray-rules-dat` geodata sets (`geosite.dat` / `geoip.dat`).
If any Google AI endpoint is omitted from your rules — or matches an earlier
`direct` rule — it exits through the local ISP, which triggers region errors
such as `FAILED_PRECONDITION: User location is not supported for the API use`.

## 1. Google AI / Gemini / Antigravity domains

Domain entries in Nadkop match the exact name and all subdomains
(`domain:<name>`). You can cover Google AI services in two ways:

### Broad Google coverage (recommended under `default: "direct"`)

Listing parent domains avoids missing newly introduced `*-pa.googleapis.com` or
`*.clients6.google.com` endpoints and covers auth, static assets, and model
downloads in one rule:

- `antigravity.google`
- `googleapis.com`
- `google.com`
- `gstatic.com`
- `googleusercontent.com`
- `1e100.net`

### Narrow AI + auth coverage

If you prefer not to proxy unrelated Google services (such as Search or
YouTube), include the observed AI, IDE, API, and auth endpoints explicitly:

- `antigravity.google`
- `daily-cloudcode-pa.googleapis.com`
- `cloudcode-pa.googleapis.com`
- `generativelanguage.googleapis.com`
- `aiplatform.googleapis.com`
- `gemini.google.com`
- `aistudio.google.com`
- `alkalimakersuite-pa.clients6.google.com`
- `makersuite.google.com`
- `oauth2.googleapis.com`
- `accounts.google.com`
- `play.googleapis.com`

If your client still fails asset or storage requests with the narrow list, also
add `gstatic.com`, `googleusercontent.com`, and `1e100.net`, or switch to the
broad list above.

### Using geodata sets (`geosite`)

You can combine `geosite:google-gemini` or `geosite:google` with explicit
domains in the same rule (domains, IPs, and sets within one rule are OR
alternatives). Do not rely on `geosite.dat` alone: upstream updates can lag
behind newer hostnames such as `antigravity.google` or
`daily-cloudcode-pa.googleapis.com`.

### What about `dns.google`?

`dns.google` often appears in FakeDNS traces because browsers, Android, or
desktop tools probe or use Google Public DNS over HTTPS/TLS. Do **not** blindly
add `dns.google` to a `proxy` rule unless you deliberately allow DoH (see
section 3 below). Blocking DoH/DoT resolvers — or disabling DoH/DoT on clients
— keeps DNS queries inside Nadkop's FakeDNS interception.

## 2. Rule ordering (above `direct` and `geoip:ru` IP rules)

Rules are evaluated from top to bottom; the first matching rule wins.

When **any** rule in your configuration contains `ips`, `geoip:*`, or `mixed:*`,
Nadkop compiles Xray with `"domainStrategy": "IPOnDemand"`
(`internal/core/compile.go`). To prevent `IPOnDemand` from resolving `proxy`
domains through upstream DNS or matching an earlier `direct`/`zapret` IP rule
on an edge/anycast IP, Nadkop automatically emits domain matches (up through
the last `proxy` domain rule following an IP rule) ahead of IP/`geoip:*`/
`mixed:*` matches while preserving relative order among domain matches and
among IP matches. Keeping `direct`/`zapret`/DoH IP rules below your Google AI
`proxy` rule is still recommended so your config matches the compiled order.

Recommended order (use the up/down arrows in **Services → nadkop → Rules**,
then **Save and apply**):

1. Optional DoH/DoT resolver **domain** `block` rule (so `dns.google` is
   blocked rather than matched by a broad Google `proxy` rule below, without
   putting any IP rule ahead of `proxy` domain rules).
2. Google AI / Gemini / Antigravity `proxy` rule.
3. Optional DoH/DoT resolver **IP** `block` rule (placed *below* `proxy` domain
   rules so `IPOnDemand` does not query upstream DNS for proxied domains).
4. Regional `direct` rules (such as `geoip:ru` or local CIDR bypasses) and
   `zapret` rules.
5. Default action (`direct` or `block`).

Example rule order when using geodata (all IP and `geoip:ru` rules placed
*after* the Google AI proxy rule):

```json
"rules": [
  {
    "name": "Block DoH/DoT resolver domains",
    "domains": ["dns.google", "cloudflare-dns.com", "dns.quad9.net"],
    "action": "block"
  },
  {
    "name": "Google AI and Antigravity",
    "domains": [
      "antigravity.google",
      "googleapis.com",
      "google.com",
      "gstatic.com",
      "googleusercontent.com",
      "1e100.net"
    ],
    "action": "proxy",
    "node": "local/example"
  },
  {
    "name": "Block DoH/DoT resolver IPs",
    "ips": ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"],
    "action": "block"
  },
  {
    "name": "Direct RU",
    "sets": ["geoip:ru"],
    "action": "direct"
  }
]
```

See [examples/google-ai-config.json](../examples/google-ai-config.json) for a
complete configuration that passes `nadkop validate`.

## 3. Why DoH (443) and DoT (853) bypass FakeDNS

In `internal/core/network.go`, Nadkop's `inet nadkop` `prerouting` chain
intercepts only LAN TCP and UDP port **53** (`th dport 53 tproxy to :<dnsPort>`).

Clients that use **DoH** (DNS over HTTPS/HTTP3 on TCP/UDP **443**) or
**DoT / DoQ** (DNS over TLS/QUIC on TCP/UDP **853**) bypass the port-53
interception rule completely:

- The client receives real IP addresses directly from the remote resolver
  instead of FakeDNS addresses (`198.18.0.0/15` or `fc00::/18`).
- When the client opens the real connection, Xray has no FakeDNS hostname
  mapping and must rely on protocol sniffing (`http`, `tls`, `quic`) or IP
  rules.
- Sniffing cannot recover hostnames for non-HTTP/TLS/QUIC protocols or for TLS
  connections protected by Encrypted Client Hello (**ECH**), so domain rules
  miss and traffic falls through to `"default": "direct"`.

## 4. Avoiding DoH / DoT leaks

### Recommended: disable DoH/DoT on LAN clients

Disabling encrypted DNS on devices routed through Nadkop is the cleanest
solution because clients in strict/max-protection DoH or Private DNS mode will
fail instead of falling back when DoH/DoT is blocked:

- **Chrome / Edge / Brave / Firefox**: disable *Use secure DNS* / *DNS over
  HTTPS*.
- **Android**: set **Settings → Network & internet → Private DNS** to **Off**.
- **macOS / iOS**: disable custom encrypted DNS profiles and iCloud Private
  Relay on networks where domain-based routing is required.
- **Windows**: leave DNS encryption on the adapter off (unencrypted DHCP DNS).

### Optional: block well-known DoH/DoT resolvers in Nadkop

You can add a domain-only `block` rule above your Google `proxy` rule for
well-known public DoH/DoT hostnames (`dns.google`, `cloudflare-dns.com`,
`mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`,
`dns.adguard-dns.com`, `dns.nextdns.io`) and a separate IP-only `block` rule
**below** your `proxy` domain rules for their IPs (`8.8.8.8`, `8.8.4.4`,
`1.1.1.1`, `1.0.0.1`, `9.9.9.9`, `149.112.112.112`, and the matching IPv6
addresses when IPv6 is enabled). Keeping the IP rule below `proxy` domain rules
avoids triggering `IPOnDemand` upstream DNS lookups for proxied domains.

This does **not** break normal port-53 DNS:

- LAN TCP/UDP port-53 queries (including queries to `8.8.8.8` or `1.1.1.1`) are
  caught by `th dport 53` in `prerouting` and enter Xray on `__nadkop:dns-in`,
  which matches Nadkop's first built-in rule (`__nadkop:dns-in → __nadkop:dns`)
  ahead of all user rules.
- Xray's own upstream DNS queries (`__nadkop:dns-upstream`) match Nadkop's
  second built-in rule (`__nadkop:dns-upstream → direct`) ahead of all user
  rules, even if `dnsUpstream` is set to `8.8.8.8` or `1.1.1.1`.
- DoH (443) and DoT/DoQ (853) connections to those resolvers enter Xray on
  `__nadkop:tproxy` and hit your `block` rule, prompting clients with automatic
  fallback to use intercepted port-53 DNS instead.

### Optional: block all direct DoT/DoQ (port 853) in OpenWrt firewall4

Nadkop rules match domains, IPs, and geodata sets rather than arbitrary ports.
When transparent routing is enabled, LAN TCP/UDP port-853 packets are
intercepted by `prerouting` TPROXY and delivered locally to Xray rather than
traversing the `lan → wan` forward chain; Xray then opens the upstream
connection from the router itself (using `direct` unless a rule matched).

If you want to reject **all** direct DoT/DoQ connections (including unlisted
resolvers) without modifying Nadkop's `inet nadkop` table, add standard OpenWrt
traffic rules in LuCI (**Network → Firewall → Traffic Rules**) for TCP + UDP
destination port **853** with action **reject** (faster fallback than `drop`):

- **Source zone**: `Device (output)` → **Destination zone**: `wan` (blocks
  direct port-853 connections opened by Xray or router processes).
- **Source zone**: `lan` → **Destination zone**: `wan` (covers any
  `transparent.bypass` prefixes or periods when transparent routing is off).
