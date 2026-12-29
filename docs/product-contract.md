# Product contract 0.3

This document describes supported behavior, validation rules and known
limitations. See [installation](install.md) for supported targets and
[VM testing](openwrt-vm.md) for integration checks.

## Setup and compatibility

- OpenWrt with firewall4/nftables, Xray-core, nfqws, ip-full, kmod-nft-tproxy,
  kmod-nft-queue. The package declares dependencies; the SDK must match the release and
  device architecture. APK and IPK are built with matching SDKs.
- Install keeps the user's config.json, nodes.json, hwid, and servers.json.
  A fresh install has no samples with nonexistent VPNs. SOCKS is 127.0.0.1:1080;
  subscription updates run every 6 hours; LAN interception is enabled explicitly.
- A missing `transparent` keeps compatibility with old configurations.
  `updateIntervalHours: 0` means manual updates, 1–168 is the interval in hours.
- Up to 16 sources, 1024 rules; up to 16 servers per group, 16 groups, and 64 probe IDs.
  Configurations, RPC, and subscriptions are limited to 4 MiB, a geodatabase file to 64 MiB.

## Rules

The first matching rule wins, except that when any active `proxy` domain rule
follows an active IP/CIDR, `geoip:*`, or `mixed:*` rule within the same segment
(bounded by pure-L4 barrier rules), compilation emits all domain matches from the
first IP rule through the last such `proxy` domain rule ahead of the IP matches
in that segment (preserving relative order among domain matches and among IP
matches). Pure-L4 rules (transport only, no `domains`/`ips`/`sets`) do not
trigger `IPOnDemand` and act as hoisting barriers: compilation never hoists a
domain rule across a pure-L4 barrier and instead emits an `IPOnDemandRisk`
warning explaining that the barrier prevented hoisting.

Rule matching semantics are `(domains OR ips OR sets) AND transport`. Optional
transport fields are:
- `network`: empty, `tcp`, `udp`, or `tcp,udp` (whitespace/order normalized).
- `ports`: normalized, deduplicated port/range tokens within `1..65535` with
  `start <= end` (e.g. `443`, `19294-19344`, `50000-65535`).
- `zapretL7`: allowlist `http`, `tls`, `quic`, `wireguard`, `dht`, `discord`,
  `stun`, `unknown` (active only when `action == "zapret"`, preserved inactive
  when switching action). Domain-bearing protocols (`http`, `tls`, `quic`) carry
  Host/SNI metadata; domainless raw-IP protocols (`discord`, `stun`, `wireguard`,
  `dht`, `unknown`) never carry SNI that Xray can sniff for domain matching.

A rule may omit `domains`, `ips`, and `sets` if and only if transport is active.
When splitting a rule with both `domains` and `ips` into separate Xray rules,
`network` and `port` are copied into both emitted rules. Domains are normalized
to lowercase (stripping an optional `*.`, leading `.`, `domain:`, or trailing `.`)
and match the domain itself plus all nested subdomains (`sub`, `sub.sub`, etc.)
in both Xray (`domain:`) and Zapret hostlists; ASCII/punycode supported.
IP/CIDR is normalized for IPv4/IPv6. Nested and repeated domains are allowed: a
broad early rule may intentionally shadow a later one. In LuCI, arrows reorder
rules.
During `validate` RPC (including read-only draft checks with `mode: "shadowing"`)
and configuration diagnostics (`check`), Nadkop performs a non-blocking rule
shadowing analysis (capped at 32 findings, without secrets, server IDs, or URLs)
in the effective compiled rule order (accounting for fence-based proxy-before-IP
hoisting and pure-L4 barriers):
a narrower rule above a broader rule (such as `geosite:youtube@ads` block above
`geosite:youtube` proxy) is treated as an intentional exception and emits nothing;
a broader earlier rule covering at least 80% of a later rule's targets (domain suffix,
exact `full:`, geosite set expansion when geodata is loaded, or IPv4/IPv6 prefix)
with covering L4 transport emits a `scope: "rule"` `warning` when their action or
server selection differs, or an `info` duplicate notice when they match.
In addition, individual `set`, `list`, explicit `domain`, and explicit `ip` items
inside a later rule are checked separately with the same 80% threshold (100% for
single domains, IPs, and exact list name matches), emitting `scope: "item"` warnings
when the action or proxy selection differs (suppressing duplicates of rule-level
pairs, identical-outcome items, and disjoint L4 transport scopes). Each finding
reports `ruleIndex`/`ruleName`, `shadowedBy`/`shadowedByName`, optional `item` and
`itemKind`, `overlapPct`/`overlapCount`/`totalCount`, and `safeToMove` (false for
redundant `info` findings, moves crossing pure-L4 barriers, or moves that would
newly shadow an intermediate rule). Shadowing notices never fail validation or
block save/apply.

`direct` uses a direct connection, `block` blocks, `proxy` uses
the selected server or group. `zapret` uses a separate freedom outbound with
mark `0x10000000` (including pure-L4/L7 Zapret rules, which compile into Xray
with `outboundTag: "__nadkop:zapret"`). When a `zapret` rule enables an active
domainless `zapretL7` protocol (`discord`, `stun`, `wireguard`, `dht`, or
`unknown` on TCP and/or UDP matching `network`) with no IP destination scope
(no explicit IP/CIDR and no IP-expanding set or list):
- Under `default: "direct"`, compilation emits a deduplicated trailing fallback
  rule (`network: "udp"`, `"tcp"`, or `"tcp,udp"`, plus merged `port` if
  restricted) placed after all explicit user rules, public DoH IP blocks, and
  unmapped FakeDNS blocks, right before `default: "direct"`. This fallback
  never hijacks earlier or later explicit VPN/block/direct rules and never acts
  as an `IPOnDemand` hoisting barrier. If the rule also has
  `domains`/`sets`/`lists`, those keep compiling normally at the rule's own
  position without forcing `network: "udp"`. If a pure-L4 rule also enables
  domain-bearing TCP L7 (`http` or `tls` with TCP allowed), only that TCP
  portion stays inline while domainless traffic is deferred to the trailing
  fallback.
- Under `default: "block"`, validation and compilation reject the rule rather
  than silently bypassing `default: "block"` (on either UDP or TCP); the user
  must add explicit destination IP/CIDR (or IP sets/lists) or switch `default`
  to `"direct"`.
Plain direct and proxy sockets with
Zapret present get `0x20000000` and never enter its queue. Mark `0x40000000`
excludes repeated nfqws packet processing. Custom sockopt bits are preserved;
overlap with reserved bits is rejected, including nested settings.

In `nfqws`, the first matching profile wins, so profiles are emitted in this
exact order separated by `--new`: (1) domainless and pure-L4 L7 profiles (no
`--hostlist`/`--ipset`), (2) hostlist-scoped domain-bearing L7 profiles (`http`,
`tls`, `quic` from domain/set/list-scoped rules without IPs, emitted with
`--hostlist=/var/run/nadkop/current/zapret-hosts.txt` so trailing fallbacks
cannot desync unrelated `direct` traffic), (3) `--hostlist` profile
(`zapret-hosts.txt` + `zapretArgs`), (4) `--ipset` profile (`zapret-ips.txt` +
`zapretArgs`), and (5) L4-only profiles (transport-only Zapret rules without
`zapretL7`, no `--hostlist`/`--ipset`). Optional `zapretUdpArgs` overrides the
clean default UDP desync (`--dpi-desync=fake --dpi-desync-repeats=6`) for L4/L7
UDP profiles; TCP-only flags such as `multidisorder`, `multisplit`, `badseq`,
and `md5sig` never leak into UDP profiles and are rejected in `zapretUdpArgs`.

In `inet nadkop` `postrouting`, rules always match `oifname <wan>`, use the
union of TCP/UDP ports from `zapretArgs` and all active L4/L7 Zapret profiles,
and limit queueing to `ct original packets 1-10` so only initial handshake and
L7-discovery packets enter userspace `nfqws` while established high-volume flows
stay in kernel space.
When `transparent: true`, `postrouting` matches
`meta mark & 0x70000000 == 0x10000000` so router (`0x0`), bypass (`0x20000000`),
Podkop (`0x100000`), nfqws fake packets (`0x40000000`), and tuner probes
(`0x28000000`) are isolated from `nfqws`. When `transparent: false` (SOCKS-only),
legacy hostlist/ipset ports keep `meta mark & 0x60000000 == 0`, while pure-L4/L7
profile ports strictly require `meta mark & 0x70000000 == 0x10000000`.

A group has `block` selected before the first probe and when all its servers fail.
A missing single nodeRef blocks applying; a missing group member
is skipped in selection. Priority picks the first available, ping/URL the lowest
HTTP latency with order-based tie-breaking. Once a priority group has an active server,
failing over to a lower-priority server requires two consecutive failed cycles (with a
5-second confirmation pause before the recheck); recovery to a higher-priority server
and fail-closed `block` on total failure are immediate. Probes accept HTTP 2xx without
following redirects, time out after 5 seconds, and run up to four at once; the normal
pause after a cycle is 15 seconds. There is no direct fallback outlet.

The default probe URL (`https://connectivitycheck.gstatic.com/generate_204`) checks basic
connectivity only and can return HTTP 204 from exit regions unsupported by geo-restricted
APIs (for example Google AI / Gemini). In `ping` mode, lowest-latency selection may prefer
nodes geographically closest to restricted regions. For region-sensitive rules, use
`priority` mode ordered with supported exit regions only, or `url` mode with a custom
endpoint that returns HTTP 2xx only from supported regions (non-2xx responses such as
302/400/403/451 mark a server unavailable).

To verify exit regions or test a specific URL on demand without adding background
polling overhead, write-ACL RPC `check_exit` accepts 1–4 server `refs`, `mode`
(`"exit"` default or `"url"`), and an optional `url`. It reuses the isolated
temporary Xray probe lifecycle (without disturbing active traffic). In `"exit"` mode
it fetches `https://1.1.1.1/cdn-cgi/trace` and parses `ip=` and `loc=`, returning
per-ref `{ ok, exitIP, countryCode, latencyMs, error }`. In `"url"` mode it validates
an HTTP/HTTPS URL (rejecting credentials, fragments, local/LAN hostnames, and
private/loopback/link-local/CGNAT/FakeDNS IP literals), sends a short-timeout `GET`
with a capped body read and no automatic redirects, treats HTTP `2xx`/`3xx` as
reachable (`ok: true`) and `4xx`/`5xx` as errors (`ok: false`, `error: "HTTP <code>"`),
and returns per-ref `{ ok, statusCode, finalURL, latencyMs, error }` (with
`finalURL` sanitized of control characters and capped at 512 bytes, reporting
redirect `Location` targets). Background monitoring remains untouched (`generate_204`).

Sets expand from the loaded geodatabase pair. An unsupported set, a missing
database, or regexp/keyword for Zapret blocks applying. Pair updates check
the sets in use before atomic publication; the previous generation is kept.
Each `geosite:*`, `geosite:*@attr`, and `mixed:*` catalogue item exposes
data-driven entry composition counts (`total`, `fullCount`, `domainCount`,
`regexpCount`, `keywordCount`) derived directly from `geosite.dat`.

Reusable remote plain-text lists (`lists`, referenced via `rule.lists` alongside
`domains`, `ips`, and `sets`) support up to 16 lists, 2 MiB per file, and 50,000
entries per list. List names must be unique slugs (`namePattern`, max 64 bytes),
`kind` is `domains` or `ips`, and `intervalHours` is `0` (default 24h) or
`1–168`. Downloads require HTTPS without userinfo or fragment, allow at most 5
HTTPS redirects, and reject loopback, private, link-local, unspecified,
multicast, CGNAT, documentation/reserved, and FakeDNS target IPs at fetch time
by checking all resolved addresses and dialing the validated IP directly. The
parser strips a UTF-8 BOM, rejects NUL/non-UTF-8 content, ignores empty lines and
`#`/`//` comments, normalizes IP/CIDR entries, and normalizes domain entries
(including `domain:` and `full:` prefixes) strictly to `domain:`/`full:` tokens
so domain lists remain compatible with Zapret hostlists. Validated lists are
atomically written to `/etc/nadkop/lists/<name>.txt` (`0600`) after checking
active rules, preserving the previous valid file on failure. Missing or unknown
referenced lists block apply. Auto-updating lists trigger the `updater` procd
instance via `runtime.json`'s `ruleListsAutoUpdate`. List statuses are returned
under `lists` in the existing `geodata` RPC response, and manual list updates
use `updategeo` with `action: "lists"` so the top-level RPC method list and ACL
remain unchanged.

## LAN and DNS

Sample settings (on top of sources/rules/default):

```json
{
  "transparent": {
    "enabled": true,
    "interfaces": ["br-lan"],
    "port": 12345,
    "dnsPort": 1053,
    "dnsUpstream": "127.0.0.1",
    "dnsUpstreamURL": "",
    "ipv6": true,
    "killSwitch": true,
    "blockEncryptedDNS": false,
    "bypass": []
  },
  "updateIntervalHours": 6
}
```

Only inbound TCP/UDP packets of the selected LAN devices are intercepted, no
router OUTPUT interception. DNS on TCP/UDP 53 is handled ahead of exclusions,
including requests to the router IP or an external DNS. When `killSwitch` is
enabled (default when omitted), SVCB (64) and HTTPS (65) DNS queries are dropped
so clients cannot use real address hints or ECH to bypass FakeDNS and sniffing,
and external DoT/DoQ traffic on TCP/UDP port 853 is returned from `prerouting`
and rejected in `forward_guard` (TCP reset for TCP 853, reject for UDP 853) so
clients fall back to intercepted port 53 DNS cleanly on both OpenWrt 24.10
(kernel 6.6) and 25.12 (kernel 6.12). Private/local destinations and router-local
DoT listeners stay allowed. To allow a custom external DoT/DoQ server, add its
IP or CIDR to `transparent.bypass` (compiled into named nft sets `bypass_v4` /
`bypass_v6`, omitted when empty), or set `killSwitch: false` to disable the
kill-switch guards.
FakeDNS binds IP and name for protocol routing without HTTP/SNI. Pool addresses:
198.18.0.0/15 and fc00::/18; with `killSwitch` enabled and `default: "direct"`,
unmapped FakeDNS pool addresses fall through to `block`. Plain Xray IP conditions
resolve via real DNS; `lan`, `local`, `home.arpa` resolve via the plain upstream.
The default is the router dnsmasq on 127.0.0.1:53; its UCI configuration is untouched.

Optional `transparent.dnsUpstreamURL` configures an encrypted DNS upstream for
Xray's internal DNS (`__nadkop:dns-upstream`) after `fakedns`, separate from
`dnsUpstream`. It accepts only literal-IP URLs of the form
`https+local://<ip>[:port][/path]` or `tls+local://<ip>[:port]` (no hostnames,
to avoid bootstrap loops); IPv6 addresses require `ipv6: true`, and unspecified,
multicast, zone, IPv4-mapped IPv6, and FakeDNS pool addresses are rejected.
`dnsUpstream` stays a literal IP for `.lan`/`.local`/`.home.arpa`
(`skipFallback: true`, `finalQuery: true`), the DNS `dokodemo-door` inbound, and
`nonIPQuery: "skip"`. If the configured DoH/DoT IP is blocked by the ISP, Xray
DNS fails closed rather than silently leaking to ISP DNS. In LuCI, the
`dnsUpstreamURL` control provides literal-IP DoH/DoT presets (plus `Custom URL...`
for arbitrary saved values) and a live `Test DNS` button backed by write-ACL RPC
`test_dns`. `test_dns` accepts optional `url`, `upstream`, and `ipv6` (falling
back to saved `transparent.dnsUpstream` / `127.0.0.1` and `transparent.ipv6` when
omitted), validates non-empty URLs with `core.ValidateDNSUpstreamURL` and plain
upstreams with `core.ValidateLiteralDNSAddr`, sends a standard DNS wire-format
query (DoH `POST application/dns-message`, DoT RFC 7858, or UDP port 53) with a
short timeout, and returns `{ ok, latencyMs, answersCount, error }`.

The router's own addresses, private networks, link-local, and multicast pass without Xray;
extra exclusions go in `bypass` (named sets `bypass_v4` and `bypass_v6` inside
`table inet nadkop`, omitted when empty). DNS and FakeDNS pools are checked ahead of
these exclusions. That means direct connections to private IPs do not fall
under Xray rules. IPv6 is enabled together with its own policy route; with `ipv6:false`
its TCP/UDP is blocked on the selected LAN devices to prevent bypass.
When `killSwitch` is enabled (default), a `forward_guard` chain in `inet nadkop`
(priority -10) drops any packet marked 0x10000 and any forwarded FakeDNS pool
traffic from the selected LAN devices so packets cannot leak directly out WAN if
policy routing is lost, then returns private networks and `@bypass_v4`/`@bypass_v6`
before rejecting external TCP/UDP port 853. Set `killSwitch: false` to disable
these guards.
ICMP, ARP, and IPv6 NDP are not proxied. The dedicated TPROXY/DNS ports are closed to
unmarked inbound connections outside loopback.

Clients with their own DoH/DoT get no FakeDNS from Nadkop. Their HTTP/TLS/QUIC
may match by sniffing, other connections by IP; a hidden
encrypted name without local DNS cannot be recovered. This is a mechanism boundary
that tests must not present as traffic-decryption support.

`transparent.blockEncryptedDNS` is an opt-in toggle (`false` by default; never
forced under `killSwitch`). When explicitly enabled together with transparent
routing, Xray blocks well-known public DoH resolver domains (`dns.google`,
`cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`,
`doh.opendns.com`, `dns.adguard-dns.com`, `dns.nextdns.io`, `doh.sb`) ahead of
user rules, and blocks literal public resolver IPs (`8.8.8.8`, `8.8.4.4`,
`1.1.1.1`, `1.0.0.1`, `9.9.9.9`, `149.112.112.112`, `208.67.222.222`,
`208.67.220.220`, plus their IPv6 equivalents when `ipv6` is `true`) after user
rules. Normal port-53 DNS stays unaffected (`__nadkop:dns-in` and
`__nadkop:dns-upstream` remain highest priority), `transparent.bypass` and
`default: "direct"` continue to apply, and `domainStrategy` is not forced to
`IPOnDemand`. Enabling this option may break clients configured with strict
Secure DNS without fallback to plain DNS.

Xray's internal DNS (`__nadkop:dns-upstream`) always uses `direct` to
`dnsUpstreamURL` (when set) or `dnsUpstream`
so proxy server domain names can bootstrap and `.lan`/`.local`/`.home.arpa` stay
reachable without assuming a single global VPN outbound. Whenever any active rule
uses IP/CIDR, `geoip:*`, or `mixed:*`, routing uses `IPOnDemand`. To prevent
`IPOnDemand` from resolving later `proxy` domains via `dnsUpstreamURL` or
`dnsUpstream` (default `127.0.0.1`, router dnsmasq / ISP DNS) or routing them
`direct`/`zapret` on a matching edge or anycast IP, compilation automatically
emits domain matches from the first IP rule through the last `proxy` domain
rule ahead of IP matches in that span (while preserving relative order among
domain matches and among IP matches, and not hoisting across a pure-L4 barrier
rule). Non-IP DNS queries forwarded with `nonIPQuery: "skip"` (such as `TXT`,
`SRV`, `CNAME`, `MX`, `PTR`) also go directly to `dnsUpstream` so standard LAN
and service lookups keep working. Configure `dnsUpstreamURL` (`https+local://`
or `tls+local://`), `dnsUpstream`, or router dnsmasq to use a trusted
non-ISP/encrypted resolver when ISP DNS visibility is a concern for unmatched
domains. Diagnostics emit a non-fatal warning on the `routes` check step and in
runtime diagnostics (`runtime-ipondemand`) when an active IP rule still precedes
a `proxy` domain rule (for example across a pure-L4 barrier or in older applied
`runtime.json` artifacts), a fail-closed reachability note (`ok`) when `dnsUpstreamURL` is set, a
`warning` on `routes` and `runtime-dns-upstream` when `IPOnDemand` or
domain-based routing is active with plaintext local DNS (`127.0.0.1` /
`::1` / empty) and no `dnsUpstreamURL`, and a `warning` on `routes` and
`runtime-doh-bypass` when proxy or block domain rules are active while
`transparent.blockEncryptedDNS` is disabled.

## Applying and OpenWrt interaction

Reserved: inet nadkop, NFQUEUE 200, bit 0x10000, routing table 100,
policy-rule priority 10000, internal health ports 61080/61081.
Pre-apply checks detect busy ports, a missing LAN interface,
a busy table/mark/priority, missing firewall4, enabled flow offloading,
and live Podkop interception (its `inet PodkopTable`, fwmark 0x100000 policy
route, or dnsmasq hijack to 127.0.0.42): transparent routing is refused while
Podkop intercepts LAN/DNS, because both claim the same FakeDNS ranges and
prerouting hooks. A merely installed but idle Podkop does not block.
Unsuitable settings are rejected; third-party service settings are not rewritten.
A non-fatal `coexistence` diagnostic step (and runtime check) warns when Podkop
traces are present: its sing-box upstream TLS passes Nadkop's Zapret NFQUEUE
(mark 0x100000 does not bypass the 0x60000000 mask), so list Podkop VPN
endpoints in Zapret bypass prefixes or disable Zapret rules.

Xray config, hostlist/ipset, nft, and runtime.json are published as one directory
with private files. Before procd is updated: load, compile,
Xray, nfqws, and nft checks. An error at these stages keeps the working generation.
Nft applies in a single transaction. Before the network changes, the journal of the
previous state is saved. On apply or current-publishing errors, Nadkop's own
policy routes/rules and firewall are restored; a restore failure keeps
the journal and returns an error for a later retry. Publishing current completes
the network operation: a failure to clean its journal is logged and does not interrupt process
registration while current points at this generation. No overall crash transaction for
current/procd is guaranteed. Only Nadkop's own table and the `nadkop-tproxy` exception in
fw4 input change. Include files restore the table and exception on firewall reload.
For that, firewall4 auto_includes must be enabled.

`restart` and `reload` stage first, then update procd.
Switching to new processes may briefly interrupt connections; outbound
TCP connections do not migrate between processes. `stop` removes the table, the input
exception, and its own policy routes, then drops the current pointer so firewall
does not restore disabled interception. A damaged runtime does not cancel cleanup
of Nadkop's own policies; command errors are returned, foreign conflicting rules
are not deleted. System LAN/SSH/LuCI do not depend on Xray.

Subscription updates run in a separate procd process. Requests are time-limited;
on error no new runtime is applied. Geodatabases update separately
via a LuCI button and take effect on the next apply. Real Zapret-strategy
effectiveness depends on the provider and does not follow from a syntax check.

## Storage and interface

Rules reference stable catalogue IDs, no secret copying. Renaming
and reordering servers, credential rotation on unambiguous matching keep
IDs; ambiguity never swaps a reference. Needed vanished servers stay,
unbound ones are cleaned only on successful update or save.

CLI generate/nodes and RPC synchronize config reads and catalogue changes
under a shared lock. On partial restore, unknown saved nodeRef/nodeRefs
and pins, including the inactive selection, are rejected before new IDs are created. Migration
needs the original config.json plus servers.json pair; identity is never guessed.

Saving checks the revision, rule fields, local links, and geosets.
Final config/nodes/catalogue, including the trailing newline, are each limited to
4 MiB. Overflow is checked before publishing; no overall crash-commit of several
files under fsync/SIGKILL is guaranteed by this. Source adding validates
the complete future configuration before catalogue sync and writing.
Unsaved changes stay in the editor when a source is added separately.
New controls during an operation keep the busy lock; a late draft
edit gets no saved status. A nonzero ubus code is rejected,
a validate/save error aborts the chain before restart.
The error points at the rule/field; diagnostics reflect the applied state.
Credential-bearing RPC is write-ACL only; status returns no credentials.
Test logs use synthetic sources; user subscriptions and HWID
must not end up in reports.


## Inactive rule settings

`conditions` separately enables `domains`, `ips`, `sets`, and optional
`transport` (omitted/`null` means active for upgrade compatibility). Without
the object, all legacy fields are active. Disabled values persist across
save/reload but do not affect routing or geodatabase checks; re-enabling
validates them again. An inactive VPN selection, its probe URL, inactive
`zapretL7` protocols (when `action != "zapret"`), and an inactive Zapret
strategy persist too; the runtime uses only the active action.

Before saving, LuCI validates the draft via RPC validate without writing to disk.
Stock DeviceSelects take OpenWrt Linux devices and serialize string names
for LAN/WAN. Incompatible and inverted sets are marked in the catalogue; geosite attributes
are checked against their own makeup. For an impossible action the UI explains
the reason, and the backend keeps the final boundary check.

## Diagnostics, route testing, and traffic counters

The write-ACL `trace` RPC evaluates a domain, URL, or IPv4/IPv6 target (with
optional `network`, `port`, and sniffed L7 `protocol` hint) deterministically
against the active saved config or an optional unsaved draft without making
external network calls. Evaluation follows the exact compiled Xray rule order
(including `blockEncryptedDNS`, fence-based proxy-before-IP hoisting, and
`killSwitch` FakeDNS pool blocking), simulates Zapret `nfqws` first-match
profile selection (warning when no profile or `postrouting` port rule matches),
and returns operational caveats (such as DoH bypass when `blockEncryptedDNS` is
off, or IP-only matching under `IPOnDemand`).

Key rules in `table inet nadkop` carry `counter` statements tagged with
`nadkop:*` comments (`dns_intercept`, `tproxy_tcp`, `tproxy_udp`, `dot_return`,
`dot_reject`, `forward_guard`, `nfqws_queue`). The read-ACL `status` RPC parses
`nft -j -t list table inet nadkop` order-independently, sums counters sharing a
tag, omits `counters` cleanly when `nft` or the table is unavailable, and
displays them in the LuCI Diagnostics tab alongside the **Test route** panel.
