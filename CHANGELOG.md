# Changelog

## 2026-12-31 — core 0.6.0-r1, LuCI 0.6.0-r1

### Probes, route tracing and live counters

- Add LuCI encrypted DNS presets with live `test_dns` validation for DoH, DoT, and UDP upstreams (including IPv6 and configured local DNS handling).
- Add on-demand `check_exit` probes for VPN exit IP/country and custom URL reachability with redirect-aware status reporting, SSRF validation, and sanitized URLs.
- Add a deterministic route tester (`trace` RPC and LuCI diagnostics UI) evaluating saved or draft configurations across compiled routing rules, geodata, remote lists, encrypted DNS handling, hoisting, and Zapret profile matching.
- Add tagged nftables traffic counters for transparent proxying, DNS interception, DoT/DoQ blocking, forward guards, and `nfqws` queues, exposed via status diagnostics with graceful degradation when unavailable.

### Zapret L7 routing and diagnostics

- Fix domainless Zapret L7 routing so raw IP TCP and UDP traffic uses trailing fallbacks without hijacking explicit VPN, block, or direct rules; scope domain-bearing, IP-only, and mixed domain+IP Zapret L7 profiles with `--hostlist` / `--ipset`, reject unsafe unscoped rules under a blocking default, and cap `nfqws` packet inspection for established flows.
- Upgrade rule shadowing analysis with effective-order and per-item detection, remote list expansion, live LuCI warnings, one-click rule reordering, and synchronized Zapret L7 / pure-L4 handling (`resolveInlineZapretL7`).
- Add data-driven geosite composition traits and overlap indicators, plus actionable DNS leak and encrypted DNS bypass diagnostics.

### Bug fixes and reliability

- Fix Zapret auto-tune aborting on the first strategy before `baseline_recheck`, updater skipping `nfqws` restarts on failure, and geodata updates failing when active rules reference remote lists.
- Fix self-update worker zombie reaping and serialize self-update state transitions to prevent wedged updates or status races clobbering active installs.
- Prevent unexpanded sets/lists from collapsing into pure-L4 rules in `trace` and shadowing analysis; normalize transport flags in `Config.hasTransport`, remove a dead validation branch, and catch stale profile/list references.
- Fix `profileOutbounds` misclassifying proxies when `outbounds[0]` is `blackhole`, apply `BypassZapretMark` to XHTTP `downloadSettings.sockopt`, deduplicate case-variant keys in `Node` JSON round-trips, and omit stripped separator routing rules from `CompileProbe`.
- Fix `checkListeners` UDP false positives, inconsistent diagnostics on SOCKS-only listener port conflicts, and trailing-slash handling in `nadkop generate -output`.
- Fix LuCI `picker.flag` export (`TypeError` in the Check exit modal), probe busy retry regex, `lists` handling in `isZapretUDPOnlyRule`, and refreshing rule compatibility/errors after "Update databases".

## 2026-12-29 — core 0.5.0-r1, LuCI 0.5.0-r1

### Routing, L4/L7 rules and Zapret isolation

- Add universal L4/L7 rule matching (`network`, `ports`, `zapretL7`, and `zapretUdpArgs`) with `(domains OR ips OR sets OR lists) AND transport` semantics, pure-L4 rule support, and LuCI transport controls with ping hints and probe presets.
- Hoist domain matches from the first IP rule through the last `proxy` domain rule ahead of IP/`geoip:*`/`mixed:*` matches under `IPOnDemand` while preserving relative order and never hoisting across pure-L4 barrier rules; emit an `IPOnDemandRisk` warning when a barrier prevents hoisting.
- Isolate Zapret `nfqws` traffic using `ZapretMark` (`0x10000000`), compile pure-L4/L7 Zapret rules through `__nadkop:zapret`, order `nfqws` profiles deterministically (L7 → `--hostlist` → `--ipset` → L4-only), and update `nadkop.init` to start `nfqws` whenever `@.zapret == "true"`.

### DNS leak hardening and remote rule lists

- Harden transparent DNS leak protection under the kill switch by returning external DoT/DoQ (port 853) from `prerouting` and rejecting it in `forward_guard` (after private and `bypass_v4`/`bypass_v6` named-set returns, without `reject` in `prerouting`).
- Add optional literal-IP encrypted DNS upstream URL support (`transparent.dnsUpstreamURL`, `https+local://` and `tls+local://`) with fail-closed diagnostics and a non-intrusive hint when IP rules use default `127.0.0.1` DNS.
- Add opt-in public DoH resolver blocking (`transparent.blockEncryptedDNS`, disabled by default and never forced by `killSwitch`).
- Add reusable remote rule lists (`lists` config entries and `rule.lists` matcher) with SSRF-protected direct-IP HTTPS downloads, atomic `0600` storage under `<config-dir>/lists/`, backup retention (`nadkop.keep`), manual refresh via `updategeo` (`action: "lists"`), scheduled auto-updates, and guards keeping unexpanded lists from compiling as pure-L4 wildcards or triggering Zapret UDP-only handling.

### Geodata and diagnostics

- Add non-blocking rule shadowing diagnostics in `validate` RPC, configuration check, and LuCI (reverse-label domain trie, IPv4/IPv6 CIDR containment, L4 transport awareness, partial handling for unexpanded remote lists, capped at 32 findings without secrets or URLs).
- Add geodata set previews (`geodata` RPC `set`/`query`/`offset`/`limit`), update status metadata, and scheduled geodatabase auto-updates with `updategeo` timeout raised to 75 seconds; keep `Loyalsoldier/v2ray-rules-dat` as the default geodatabase.

## 2026-12-29 — core 0.4.0-r1, LuCI 0.4.0-r1

### Self-updates and distribution

- Add verified self-updates and optional scheduled automatic updates (`nadkop update status|check|apply`, the `update` RPC/ACL method, and LuCI controls), checking SHA256 checksums before invoking `install-openwrt.sh`.
- Serve the OpenWrt installer and release packages from `realalphas.github.io` with a release manifest generated by `openwrt-downloads` so routers can install and update Nadkop when `github.com` is unreachable.
- Require HTTPS for release downloads and attempt local package installation before refreshing package repositories, allowing installation without network access when dependencies are already available. Disable network access for the first APK attempt so missing cached indexes cannot stall offline installs.

### Routing, kill switch and diagnostics

- Harden transparent routing with a default-on VPN kill switch (`transparent.killSwitch`, exposed in LuCI): add the `forward_guard` chain to drop marked and FakeDNS forward traffic if policy routing is lost, block unmapped FakeDNS pool traffic, and block SVCB/HTTPS (types 64/65) DNS queries.
- Normalize wildcard and prefix domain inputs (`*.example.com`, `.example.com`, `domain:example.com`) for nested subdomain rules across core validation and LuCI.
- Add priority failover hysteresis (requiring two consecutive failed cycles with a 5-second confirmation pause before failing over to a lower-priority server, while recovering immediately) and document exit-region probe guidance.
- Warn on IPOnDemand DNS leak and direct-routing rule-order risks during compilation and diagnostics.
- Skip no-op Xray restarts on unchanged subscription auto-updates, while requiring the `forward_guard` chain before skipping when `killSwitch` is enabled.
- Document Google AI / Antigravity routing and DoH/DoT FakeDNS bypasses with an example configuration (`docs/google-ai-and-doh.md`, `examples/google-ai-config.json`).

### Interface, reliability and build

- Collapse rule and server groups by default in LuCI while preserving expanded state across reloads, keeping single-server lists expanded, and opening newly added rules.
- Serialize direct service stop and shutdown with configuration and service operations, refusing a busy stop before removing network rules or processes.
- Validate the future server catalogue before saving an imported subscription, and save the source before publishing catalogue records so a failed config write cannot leave an orphan source namespace behind.
- Harden Zapret tuner controls and route validation (shared queue and mark for control and strategy probes, WAN route validation, improved probe ordering and diagnostics) and remove unstarted jobs and active pointers when startup fails.
- Cache prepared OpenWrt SDKs, optimize GitHub Actions worker usage, and add lifecycle/offline-install verification checks for APK and IPK.

## 2026-11-12 — core 0.3.0-r6, LuCI 0.3.0-r13

- Normalize stock IPK `-N` package revisions to the `-rN` release asset names
  expected by the installer, including the architecture-independent LuCI package.
- Verify the downloaded installer checksum before execution and use a private,
  unique download directory. Reject unsupported release architectures early.
- Require Go tests, vet, matching release tags, and release regression checks
  before building and publishing; serialize publication for the same release.
- Validate version bump input before writing, check the nfqws pin, and create
  changelog entries for UI-only releases. Match exact LuCI versions in notes.
- Remove a duplicate VPN label and correct the corresponding UI assertion.
- Document supported package ABIs, upgrades and private security reporting.
- Remove internal audit reports and obsolete audit orchestration from the
  public source tree; keep local guidance out of source release archives.

## 2026-11-12 — core 0.3.0-r6, LuCI 0.3.0-r12

- Fix automatic release tagging so the release token is used without a
  persisted checkout authorization header overriding it.
- Fix GitHub Actions expression parsing in the generated release installer.
- Update OpenWrt SDK URLs and build prerequisites for APK and IPK builds.
- Include the LuCI APK and normalize architecture names in IPK release
  assets to match the installer download names.
- Add local release workflow regression checks to CI.

## 2026-11-05 — core 0.3.0-r6, LuCI 0.3.0-r10…r11

- Add the Zapret strategy tuner and expanded runtime diagnostics.
- Preserve focus and input during background tuner polling and keep open
  diagnostic sections when their state has not changed.
- Correct local flag URLs and update the stylesheet cache version.
- Retry installer validation and apply when a concurrent package hook holds
  the configuration lock.
- Include the interrupted-save marker in sysupgrade backups.

## 2026-11-03 — core 0.3.0-r5, LuCI 0.3.0-r9

Improve configuration safety, service recovery and LuCI accessibility.

### Saving and subscriptions

- Concurrent operations from the UI and the command line no longer overwrite each other's state from a stale copy of the configuration.
- Before a subscription is added, its address, parameters, and the resulting configuration are validated. Invalid data is rejected before writing.
- The size of the configuration, local servers, and catalogue is checked before writing. An oversized result never replaces working files.
- On incomplete backup restore, the app reports missing linked data while keeping existing server IDs.

### Start and stop

- Stopping cleans up its own network rules even with a damaged working-generation file, and reports cleanup errors.
- Errors from network commands and generation publishing trigger a rollback. If the rollback does not finish, the journal is kept for a later restore.
- A journal-cleanup error after a successful generation switch no longer leaves applied network rules behind with no running services.

### Interface

- During an operation, new and redrawn controls stay locked until it completes.
- Error codes of all 13 RPCs are checked. After a save error, no restart is requested.
- When a save response is lost, the UI shows "Save not confirmed". If the save went through but applying was not confirmed — "Saved, apply not confirmed".
- Edits made after a save started are not marked as saved. The draft stays available after an error.
- When moving rules and servers with the keyboard, focus and scroll position are kept. Pinning and the pinned filter also keep focus.
- The select and pin buttons distinguish same-named servers by subscription, and on a full match — by stable number. An already added connection is marked separately.
- The reason Zapret is unavailable opens next to the action and is reachable from keyboard and touchscreen.
- Tabs support arrows, Home, and End; Tab moves focus onward from the tab list.

### Service changes

- Added `nadkop --help`, `nadkop help COMMAND`, and per-command help. Reading help does not read settings or start operations.
- Link validation in the geodatabase catalogue is tightened: unsupported generation and file links are rejected.
- The build rejects unsupported paths with spaces and control characters up front, before touching the SDK.

### Upgrade compatibility

- Preserve configuration, local servers, device identity, selected servers and
  pins during package upgrades.
- Reject unsupported build paths before changing the SDK.

Saving detects an interrupted config/nodes update; recovery steps and durability
limits are described in [Interrupted saves](docs/interrupted-save.md).
