# k2-rules

Rule bundle compiler **and** Go library for the k2 tunnel. Two responsibilities:

1. **Compiler** (`main.go`): fetches domain/IP data from open sources, compiles `.k2b` (legacy) and `.krs` (current) binary bundles, publishes alongside `manifest.json`.
2. **Library** (`krs/` sub-package): writer + reader + match APIs. k2 imports `github.com/kaitu-io/k2-rules/krs` and gets everything it needs to consume `.krs` bundles — no parallel format implementation in the k2 repo.

This repo **owns the .krs format**. k2 is a consumer. Format / writer / reader are co-located here so they cannot drift.

## Commands

```bash
go build -o k2-rules-gen .     # compile the generator
go run . -o dist/               # build all bundles (fetches upstream data, ~1 min)
go run . -o dist/ -country=ru   # build only one country (skips overseas, faster)
go test ./...                   # run unit tests (httptest-based, no network)
```

## Architecture

```
k2-rules/
├── main.go, sources.go, exec.go, preresolve.go     — compiler CLI (package main)
├── krs/                                             — public library (package krs)
│   ├── format.go      — magic, TypeID enum, layout constants
│   ├── writer.go      — WriteBundle
│   ├── reader.go      — ReadBundle, Load
│   ├── domain.go      — NamedSet.MatchDomain (reversed-suffix binary search)
│   ├── ip.go          — NamedSet.MatchIP (range binary search)
│   ├── glob.go        — single-* glob matcher for app patterns
│   └── match.go       — AppPatterns, MatchInstalled, Index
├── app-bypass/                                      — YAML compile sources
│   ├── cn.yaml, ir.yaml      — v2 schema (android/windows/darwin)
│   └── README.md
└── tools/validate-app-bypass/                       — v2-schema validator
```

YAML files in `app-bypass/` are **compile sources only** — they are read by `main.go`, compiled into `.krs`, and **not published to dist/**. Maintainers edit YAML, CI compiles, CDN serves `.krs`.

## .krs Binary Format

Magic `K2RL`. Single file format, **no version number in the filename** — forward-compat is achieved via TypeID enum extension (unknown TypeIDs are silently skipped by readers).

### Layout

All multi-byte integers are little-endian.

```
OFFSET  SIZE  CONTENT
0       4     Magic "K2RL"
4       2     Format version uint16 (=1, informational; does NOT gate parsing)
6       2     Section count uint16
8       N     Section index: count × 10 bytes
                +0  uint16  TypeID
                +2  uint32  Offset (absolute, from file start)
                +6  uint32  Length (payload bytes)
...     M     Section payloads, concatenated in any order
              (index is authoritative — file order does not matter)
```

**Version field semantics**: writer stamps the highest TypeID generation it knows. Reader logs warning on version mismatch but **does not reject**. Forward-compat lives entirely in the TypeID enum: append-only, unknown IDs skipped.

### TypeID namespace

```
Metadata          0x0000-0x000F:
  0x0001  SetTable               u16 count + [uvarint(len) + utf-8 name] × count
                                 Position in table is the set_idx referenced
                                 by per-set sections below.

Per-set routing   0x0010-0x001F:  entries prefixed with u16 set_idx
                                  sorted by (set_idx ASC, value ASC)
  0x0010  IPv4RangesBySet         entry: u16 set_idx + 4B start + 4B end
                                  IP addresses are raw bytes in network byte
                                  order (big-endian). Sort key for ranges:
                                  set_idx ASC, then byte-wise on start.
  0x0011  IPv6RangesBySet         entry: u16 set_idx + 16B start + 16B end
                                  Same encoding as IPv4 — raw network-order bytes.
  0x0012  DomainSuffixBySet       entry: u16 set_idx + uvarint(len) + reversed-lower utf-8
  0x0013  DomainExcludeBySet      entry: u16 set_idx + uvarint(len) + reversed-lower utf-8

Flat app patterns 0x0100-0x05FF:  entry: uvarint(len) + utf-8, sorted ASC
  0x0100  AndroidInstallers       exact match, case-sensitive
  0x0101  AndroidApps             glob, case-sensitive
  0x0200  WindowsApps             glob, lowercased at compile (case-insensitive match)
  0x0300  DarwinApps              glob, case-sensitive
  0x0400  IOSApps                 (reserved)
  0x0500  LinuxApps               exact process names, case-sensitive
```

**Reserved namespaces**: 0x0014-0x001F (future routing), 0x0102-0x01FF, 0x0201-0x02FF, 0x0301-0x03FF (future platform sub-categories), 0x0600+ (future platforms).

### Glob semantics (app patterns)

Single wildcard `*` matches zero or more characters. No `?`, `[...]`, brace expansion, or path-segment semantics. Empty pattern `""` is invalid (rejected at compile).

### File naming

CDN artifacts: `<region>.krs` (e.g. `cn.krs`, `ir.krs`). One file per region, all rule types unified. Aggregated bundles use any name (e.g. `overseas.krs`).

The legacy `.k2b` format continues to ship for ~6 months alongside `.krs` (separate writers, no format coupling). Both feed the same manifest.

### Standalone Bundles

Not every `.krs` is per-region or the single overseas umbrella. Some are standalone: built once per run (guarded by `if *onlyCountry == ""` in `main.go`, so `-country=<cc>` skips them for faster local iteration), referenced by the client via `match.names` regardless of region, and deliberately kept **outside** any `<region>.krs` so a region's compilation does not sweep them into that region's route.

- **`tencent-overseas.krs`** — one IP-only set, `tencent-overseas` (AS132203, Tencent's overseas PoPs). Referenced by the client with `via:reject` in cn-bypass mode only, so WeChat HTTPDNS traffic that resolves to Tencent's overseas IPs fails over to the mainland IPs the `cn-direct` route already handles. Fail-closed: `validateGames`'s sibling `validateTencentOverseas` (`main.go`) aborts the whole build if AS132203 comes back empty or stops covering 2 anchor IPs observed during the real incident (`tencentOverseasAnchors`, `sources.go`).
- **`games.krs`** — two sets: `games-sites` (domains, v2fly `category-games-!cn` — the overseas half only, see below) and `games-ip` (CIDRs, from 4 game-vendor ASNs — AS32590 Valve, AS6507 Riot, AS57976 Blizzard, AS33353 Sony/Gaikai). Split in two because game clients address login/patching/store by domain but reach match servers by bare IP with no DNS lookup — `games-sites` and `games-ip` need to be routable independently. Fail-closed: `validateGames` (`main.go`) aborts the build if `games-ip` comes back empty or stops covering the anchors in `gamesAnchors` (`sources.go`).

  **Client routing semantics**: referenced by `match.names` like the other standalone bundles — there is no implicit `via`, the client decides. `games-sites` is deliberately restricted to `category-games-!cn`: the CN half of v2fly's `category-games` (Tencent games, miHoYo's CN client, 4399, bilibili-game, etc. — ~289 domains) is already covered by `cn-sites` for direct routing, so pulling it into `games-sites` too would only create a route-order trap — whichever bundle a client evaluates first for those domains wins, and evaluating games first would silently strip domestic games off the direct route and send them overseas. Keeping `games-sites` overseas-only makes it purely additive: it can only ever add domains `cn-sites` doesn't already route, so route order can never take a CN game domain away from direct. Domestic games always stay on `cn-direct`.

  **Blast radius**: `validateGames` failing calls `log.Fatalf`, which aborts the *entire* daily build — not just games.krs. Every region (cn/ir/ru/...) skips that day's release; the CDN keeps serving the last good build. This is the same fail-closed tradeoff as `tencent-overseas` (deliberate — see "explicitly not doing" below): a single flaky game-vendor ASN feed freezes the whole fleet's rule updates for a day rather than risk silently shipping a games bundle that matches nothing.

  **`gamesAnchors` caveat (documented in full in `sources.go`)**: unlike `tencentOverseasAnchors` (real incident IPs), these are placeholders — the first advertised block from each ASN's current `ipverse/asn-ip` aggregated list, not an observed game server. The guard therefore only proves "the upstream ASN feed for this vendor is still reachable and still shaped like their block" — it does **not** prove that any specific address is still a live game server, or that the vendor still operates that block today beyond what the aggregated list currently claims. Upgrading each anchor to a packet-capture-observed IP (cross-checked at bgp.tools) would close that gap; not done yet. `gamesAnchors` must stay 1:1 with `games-ip`'s `IPURLs` (enforced by `games_test.go`) — otherwise the guard degrades from "every vendor ASN feed is alive" to "at least one is."

- **`ageverify.krs`** — two domain-only sets for sites that gate or block visitors by IP under an age-assurance law. `ageverify-adult` (v2fly `category-porn`) is jurisdiction-neutral; `ageverify-gb` (v2fly `reddit` / `discord` / `bluesky` / `twitter` / `spotify` / `steam` / `xbox` + hand-kept dating-app domains) is the set of non-adult services that demand a selfie/ID from a **UK** IP. The law is the UK Online Safety Act — a UK statute, not EU — and the EU is not one jurisdiction here (DSA covers adult platforms only; FR/IT/DE each enforce their own), so a future FR/IT set is a sibling `ageverify-<cc>`, never an "eu" set. Client semantics are the **inverse** of the country profiles: these names go to the proxy while everything else stays direct, and the exit must be outside GB (for `ageverify-adult` also outside FR/IT/DE). Roblox and YouTube are deliberately absent — their checks are global, no exit changes them. Fail-closed: `validateAgeVerify` (`main.go`) aborts the build if any anchor in `ageVerifyAnchors` (one per v2fly file) is missing, because `buildSets` only WARNs on a renamed data file. Same whole-build blast radius as games.

- **`direct-apps.krs`** — apps-only (no sets): process names a VPN client sends direct. Generated on every build from one upstream, Loyalsoldier/clash-rules `applications.txt` (`loyalsoldierApplicationsURL`), with no local additions or exclusions; `*.exe` goes to Windows, every other name to both Darwin and Linux. Fail-closed (`direct_apps.go`): fewer than 50 names, any `*`, or a missing anchor (`qbittorrent.exe`, `thunder.exe`, `aria2c.exe`, `v2ray.exe`, `aria2c`, `qbittorrent-nox`) aborts the build.

- **`ads.krs`** — one domain-only set, `ads` (~900 ad / tracking hosts: v2fly `category-ads`, plus the `@ads`-tagged rules of `category-ads-all`). Client semantics: `match.names: ["ads"]` with `via: reject`, placed **ahead of every other route** — a CN ad host is also in `cn-sites` and would otherwise win `direct` first. Inert until a client names it. Host-level only (the DNS layer answers NXDOMAIN): ads served from a content host are out of reach. Deliberately the conservative half of v2fly's ads data — `category-ads-all` also includes whole provider files (sentry, segment, adjust, …), i.e. the vendors' own sites, and only its `@ads` rules are taken.

  **Reject sets must use `V2flySelective`, never `V2flyNames`.** `category-ads` is built from selective includes (`include:google @ads` = only google's `@ads` rules). `parseV2flyRecursive` ignores the filter and takes the whole file — measured 9,979 domains including `google.com`, against 893 through `resolveV2flySelective` (`v2fly_selective.go`). Harmless for a direct/proxy set, fatal for a rejected one. `ads_test.go` pins the service shape.

  **Upstream is not trusted — two automatic gates (`ads_gate.go`), no human in the loop:**

  1. *Shape + never-block.* An entry is dropped if it is not a plausible single host (public suffix such as `co.uk` / `github.io`, bare TLD, IP literal) or if blocking it would also block a host in `ads/never-block.txt` (equal to it, or a parent suffix of it). That file is ours — hand-kept, never fetched — seeded from our own hosts, payment / store / connectivity-check hosts and the Tranco top 2000. Adding a host is always safe.
  2. *14-day quarantine.* `ads/ledger.tsv` records the date each upstream entry was first seen. A new entry is emitted only after it has stayed upstream for 14 days; withdrawn meanwhile, it is forgotten and never reached a user; re-added, the clock restarts. Removals apply at once. Rows marked `baseline` are the entries present when the ledger was created.

  The ledger is **machine-written**: the build rewrites it in the working tree and CI commits it to master (`scripts/commit-ads-ledger.sh`, every night, bundles changed or not). Its git history is the record of what upstream added and removed. A local `go run . -o dist` rewrites it too — harmless to commit, but never hand-edit a date. A lost write can only lengthen a quarantine. When the gate rejects a *new* entry the nightly publishes normally and then goes red once (`Report rejected ads entries`); if the entry is a real ad host, remove its match from `ads/never-block.txt`.

  What the gates do **not** catch: a wrong entry for a site outside `never-block.txt` that upstream leaves in place for 14 days.

  Behind the gates, a last invariant on the emitted set (`validateAds`, `main.go`): a missing anchor in `adsAnchors` (one per spec) means a source vanished; a host in `adsMustNotBlock` being covered — exactly or by a parent suffix — means a selective include degraded into a whole-file one. Same whole-build blast radius as games; with the gates in front, this only fires if upstream loses an anchor or `never-block.txt` loses a must-not-block host (`ads_gate_test.go` pins the latter).

## k2 Migration Contract

k2 imports `github.com/kaitu-io/k2-rules/krs`. API mapping from the old k2-side packages:

| Old (k2 repo) | New (k2-rules/krs) |
|---|---|
| `rule.Load(dir)`, `rule.ReadBundle(data)` | `krs.Load(dir)`, `krs.ReadBundle(data)` |
| `rule.Bundle`, `rule.BundleSet` | `krs.Bundle`, `krs.NamedSet` |
| `BundleSet.MatchDomain/MatchIP` | `NamedSet.MatchDomain/MatchIP` (same signatures) |
| `rule.Index(bundles)` | `krs.Index(bundles)` |
| `appbypass.Load`, `*Preset`, `MatchInstalled` | `bundle.Apps` field (\*AppPatterns), `krs.MatchInstalled` |
| `appbypass.AndroidPatterns.Package{Exact,Prefix}` | `AppPatterns.Android.Apps` (glob) — semantics change, see below |
| `appbypass.DesktopPatterns.Process{Exact,Prefix}` | `AppPatterns.Windows.Apps` + `AppPatterns.Darwin.Apps` (glob, platform-split) |

**Semantic change**: app matching becomes **single-`*` glob** (not prefix/exact). YAML migration handles this: `process_prefix: "WeChat"` → `windows.apps: ["wechat*"]` + `darwin.apps: ["WeChat*"]`.

## k2b Binary Format (legacy, v2)

Magic `K2RB`, 32-byte header, 36-byte index per set. Data sections: reversed-suffix domain tables, IPv4/IPv6 range pairs, exclude-domain tables. Must match the reader in the k2 engine (`rule.go`). Frozen — no new features here; new work goes into `.krs`.

## Data Sources

- **v2fly/domain-list-community** — shallow-cloned at build time, parsed recursively with `include:` resolution
- **Loyalsoldier/geoip** — per-country CIDR lists; also used for overseas IP complement
- **citizenlab/test-lists** — CSV format (URL in col 0), CC-BY-SA 4.0
- **bootmortis/iran-hosted-domains** — plaintext FQDN list (Iran)
- **runetfreedom** — RKN blocked IP + domain registry mirror (Russia)
- **ipverse/asn-ip** — per-ASN aggregated CIDR lists, CC0 1.0; used for `tencent-overseas` and `games-ip`

## CI

GitHub Actions daily at UTC 00:30. Only publishes a release (`vYYYY.MM.DD`) if bundle SHA256s differ from the previous release.

The `release` branch (what jsdelivr serves as `@release`) always holds **exactly one parentless commit**: `scripts/sync-release-branch.sh` replaces it each run with `--force-with-lease` instead of appending. Appending kept every past tarball reachable — the repo hit 1 GB after 231 nightlies. Never commit to `release` by hand or build on its history; `master` and the tags are untouched by this.

## Gotchas

- Requires `git` and `tar` on PATH (v2fly clone uses `tar xzf`)
- Unit tests cover the fetch/parse path + krs writer/reader round-trip; downstream k2 integration validates real-world matching
- `go.mod` specifies Go 1.25
- Adding a new country: add entry to `countries` slice in `sources.go`, use `citizenlabBasic()` helper for minimal setup (auto-adds ccTLD + citizenlab + geoip)
- `fetchDomainList` strips `domain:`/`full:` prefixes (v2ray ecosystem format)
- Pre-resolve adds 60–90s to build time (parallelism 8, ~50 domains × 8 resolvers × 2 qtypes). Failures are non-fatal: partial results still ship. Daily SHA may drift because GeoDNS PoP assignments vary — that's expected and not a regression.
- **Bundles are unsigned**. Both `.k2b` and `.krs` ship without detached signatures; integrity relies on CDN trust + manifest sha256. Adding signing is a future cross-repo coordination task (key generation, pubkey embed in k2 reader, CI secret).
- **Format ownership**: this repo defines `.krs`. k2 may not unilaterally introduce new TypeIDs or layout changes — coordinate via PR here first. New TypeIDs are append-only; bumping `Version` is informational; changing existing TypeID semantics is forbidden.
