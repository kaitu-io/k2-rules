package main

// service defines an upstream data source for a rule set.
type service struct {
	Name string

	// Domain sources: v2fly/domain-list-community data/{name} files.
	// include: directives are resolved recursively.
	V2flyNames []string

	// ExcludeAttr filters entries with this @ attribute into the exclude list.
	// For overseas: @cn entries (China-accessible endpoints like google.cn)
	//   become ExcludeDomainSuffixes — blocked by GFW except these.
	// For cn-direct: @!cn entries (overseas variants like hk.weibo.com)
	//   become ExcludeDomainSuffixes — Chinese except these subdomains.
	ExcludeAttr string

	// BareSuffixSource, if set, names one of V2flyNames. Every suffix with no
	// dot (a whole TLD) the set emits must also be emitted by that file, or the
	// build fails. Guards direct sets against open TLDs (.app, .dev).
	BareSuffixSource string

	// V2flySelective lists v2fly include specs ("name [@attr | @-attr]...")
	// resolved with v2fly's selective-inclusion semantics — see
	// resolveV2flySelective. Required for any set the client rejects, where
	// V2flyNames' whole-file includes would over-block.
	V2flySelective []string

	// IP sources: URLs returning one CIDR per line (plain text).
	IPURLs []string

	// ComplementIPURL, if set, fetches CIDRs and computes their complement
	// (all public IPs NOT in the fetched ranges). Used to generate "all
	// non-Chinese IPs" from geoip-cn — eliminates IP middle ground.
	ComplementIPURL string

	// CitizenLabCSVURL points at a citizenlab/test-lists CSV (one URL per row,
	// col 0 = URL, header row skipped). Entries are URL-parsed and the host
	// component is emitted as a suffix match. Used as the universal base
	// domain layer for countries with no v2fly coverage.
	//
	// License: CC-BY-SA 4.0 — attribution required in ATTRIBUTIONS.md.
	CitizenLabCSVURL string

	// DomainListURLs are plaintext domain lists (one FQDN per line, # comments
	// allowed). Used for country-specific curated lists like bootmortis/iran-hosted-domains.
	DomainListURLs []string

	// OrphanDomains are hardcoded domain suffixes to add to this set.
	// Use sparingly — for critical domestic services that upstream data misses.
	OrphanDomains []string

	// PreResolveV2flyCategory names a v2fly data file whose domain entries are
	// resolved at build time and the resulting IPs added to this service's
	// CIDR set as /32 (IPv4) / /128 (IPv6). Used for HTTPDNS server anchors
	// whose IPs cannot be reliably pinned at runtime (e.g., apps that connect
	// to HTTPDNS by hardcoded IP without going through sys DNS).
	//
	// Resolution uses multi-resolver UNION with EDNS0 Client Subnet from
	// multiple geographic perspectives — see preresolve.go.
	PreResolveV2flyCategory string
}

// country groups the services that compose a single {cc}-direct.k2b bundle.
// The bundle contains one set per service. By convention, the set names follow
// "{cc}-sites" / "geoip-{cc}" / "{cc}-blocked" patterns so client-side presets
// can reference them unambiguously.
type country struct {
	Code     string // ISO 3166-1 alpha-2 lowercased, e.g. "cn", "ir", "ru"
	Name     string // Human-readable name for logging
	Services []service
}

// overseasServices defines the "overseas" rule set (sites blocked in China).
// Uses v2fly/geolocation-!cn (972 files recursive) + orphan blocked sites.
// Emits a single-set bundle overseas.k2b.
var overseasServices = []service{
	{
		Name: "overseas",
		V2flyNames: []string{
			"geolocation-!cn",
			// Orphan files: blocked in China but not in geolocation-!cn.
			"2ch", "annas-archive", "flibusta", "hdrezka", "kinopub", "meduza",
		},
		ExcludeAttr: "cn", // exclude China-accessible endpoints (google.cn, gstatic.cn)
		// Complement of geoip-cn: all non-Chinese, non-private IPs.
		// This ensures every public IP is classified as either cn or overseas.
		ComplementIPURL: "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt",
	},
}

// countries defines the per-country direct-bundle pipeline. Each entry produces
// {code}-direct.k2b with one set per service.
//
// The default recipe per country is:
//   - "geoip-{cc}"  — Loyalsoldier geoip CIDRs (universal base IP layer)
//   - "{cc}-sites"  — v2fly (if available) + citizenlab CSV + curated lists
//
// RU and IR additionally get a "{cc}-blocked" set reserved for a future
// privacy/force-proxy mode. The set is populated now so bundle delivery is
// zero-latency when the consumer feature ships.
var countries = []country{
	// China — unchanged from original cn-direct.k2b schema.
	{
		Code: "cn", Name: "China",
		Services: []service{
			{
				// "geoip-cn" — the canonical IP layer of the CN bundle. Despite the
				// name, this set actually carries TWO logically distinct groups of
				// IPs, merged into a single set so they ship together to every
				// existing k2 client without requiring a binary release to update
				// the cn-access preset map:
				//
				//   1. Loyalsoldier cn.txt — mainland China geographic allocation.
				//      The traditional "geoip-cn" data; what users expect from the
				//      name. ~5,600 CIDRs, daily refresh from upstream.
				//
				//   2. HTTPDNS server anchor IPs — build-time multi-resolver UNION
				//      of v2fly category-httpdns-cn. These are the PoP IPs (often
				//      Tencent HK / overseas, e.g. 43.129.138.0/24) at which
				//      mainland HTTPDNS services answer. Pinning them as direct
				//      breaks the cascade that causes apps like WeChat — which
				//      sometimes connect to HTTPDNS via hardcoded IPs and bypass
				//      sys DNS — to route AU→CN→HK for what should be a local
				//      connection. With these IPs direct, the HTTPDNS server sees
				//      the real CN source and returns mainland-PoP business IPs
				//      that cn.txt already covers (the cascade self-corrects).
				//
				// Why one set, not two: the cn-access preset on existing client
				// binaries expands to [cn-sites, geoip-cn]. If anchor IPs lived in
				// a separate set, no current binary would reference it and the
				// fix would only ship with the next k2 release. Merging into
				// geoip-cn makes every k2 client pick it up on the next daily
				// bundle refresh, with zero client-side change. The blended
				// semantics (HK Tencent PoPs in "geoip-cn") are accepted here
				// in exchange for the deployment-velocity win — see the doc
				// comment in preresolve.go for the full cascade rationale.
				Name:                    "geoip-cn",
				IPURLs:                  []string{"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"},
				PreResolveV2flyCategory: "category-httpdns-cn",
			},
			{
				Name: "cn-sites",
				V2flyNames: []string{
					"geolocation-cn", "tld-cn",
					// Orphan files: Chinese services not in geolocation-cn.
					"cnb", "coding", "discuz", "dnspod", "duowan", "mocha",
					// Orphan files: global infrastructure accessible from China.
					"amp", "apple-intelligence", "cloudns", "connectivity-check",
					// Not google-registry-tld: it lists open TLDs (.app, .dev), and
					// those hosts time out direct from China (2026-12-03).
					"dynu", "electron", "jquery", "kernel",
					"linux", "nodejs", "noip", "ookla-speedtest", "openjsfoundation",
					"openspeedtest",
					// Orphan files: brands and services accessible from China.
					// Not archive (web archives such as archive.org, archive.today):
					// they time out direct from China (2026-12-03).
					"2kgames", "adjust", "aerogard", "airwick", "aparat",
					"asobo", "aviasales", "bethesda", "calgoncarbon", "clearasil",
					"clearbit", "dettol", "divar", "durex", "enfa", "filimo",
					"finish", "forza", "idg", "illusion", "kodik", "lumion",
					"lysol", "meadjohnson", "mihoyo", "mojang", "mortein",
					"mosmetro", "movefree", "mucinex", "newegg", "nurofen",
					"ogury", "openx",
				},
				// Foreign sites that serve nothing to datacenter IPs but work
				// direct from China. Measure both before adding one.
				OrphanDomains: []string{
					"ppomppu.co.kr", // KR forum: empty 200 via every node (2026-12-22)
				},
				ExcludeAttr:      "!cn", // exclude overseas variants (hk.weibo.com, jd.hk)
				BareSuffixSource: "tld-cn",
			},
		},
	},

	// Iran — v2fly has 16 category-ir files + tld-ir. bootmortis iran-hosted-domains
	// is a curated list of Iranian-hosted services (banks, government, telecom).
	{
		Code: "ir", Name: "Iran",
		Services: []service{
			{
				Name:   "geoip-ir",
				IPURLs: []string{"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ir.txt"},
			},
			{
				Name: "ir-sites",
				V2flyNames: []string{
					"category-ir", // v2fly has category-ir but no tld-ir
				},
				DomainListURLs: []string{
					// bootmortis iran-hosted-domains: ~130k curated Iranian-hosted domains.
					// Ships via GitHub releases (daily-ish), not raw. The /latest/download/
					// redirect resolves to the current release asset.
					"https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/domains.txt",
				},
				CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/ir.csv",
			},
			{
				// Reserved for a future privacy/force-proxy mode. Currently unused by engine.
				Name:             "ir-blocked",
				CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/ir.csv",
			},
		},
	},

	// Russia — v2fly has tld-ru + category-ru + 9 sub-categories. runetfreedom
	// mirrors the RKN official registry every 6h (88k+ CIDRs) and is fed into ru-blocked.
	{
		Code: "ru", Name: "Russia",
		Services: []service{
			{
				Name:   "geoip-ru",
				IPURLs: []string{"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt"},
			},
			{
				Name: "ru-sites",
				V2flyNames: []string{
					"tld-ru",
					"category-ru",
				},
				CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/ru.csv",
			},
			{
				// Reserved for future privacy/force-proxy mode. RU-blocked has the
				// strongest data of any country: runetfreedom + RKN registry.
				Name:             "ru-blocked",
				CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/ru.csv",
				DomainListURLs: []string{
					// runetfreedom/russia-blocked-geosite: ~75k curated blocked domains
					// from the RKN registry, updated every 6 hours. Uses domain: prefix
					// format (stripped by fetchDomainList).
					"https://github.com/runetfreedom/russia-blocked-geosite/releases/latest/download/ru-blocked.txt",
				},
				IPURLs: []string{
					"https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/text/ru-blocked.txt",
				},
			},
		},
	},

	// Turkey — no v2fly coverage, citizenlab + geoip only.
	{Code: "tr", Name: "Turkey", Services: citizenlabBasic("tr")},

	// Pakistan
	{Code: "pk", Name: "Pakistan", Services: citizenlabBasic("pk")},

	// Vietnam
	{Code: "vn", Name: "Vietnam", Services: citizenlabBasic("vn")},

	// Myanmar — v2fly has category-bank-mm for Myanmar banks (rare but useful).
	{
		Code: "mm", Name: "Myanmar",
		Services: []service{
			{
				Name:   "geoip-mm",
				IPURLs: []string{"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/mm.txt"},
			},
			{
				Name:             "mm-sites",
				V2flyNames:       []string{"category-bank-mm"},
				CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/mm.csv",
				OrphanDomains:    []string{"mm"},
			},
		},
	},

	// Egypt
	{Code: "eg", Name: "Egypt", Services: citizenlabBasic("eg")},

	// Indonesia
	{Code: "id", Name: "Indonesia", Services: citizenlabBasic("id")},

	// Saudi Arabia
	{Code: "sa", Name: "Saudi Arabia", Services: citizenlabBasic("sa")},

	// United Arab Emirates
	{Code: "ae", Name: "United Arab Emirates", Services: citizenlabBasic("ae")},

	// Thailand
	{Code: "th", Name: "Thailand", Services: citizenlabBasic("th")},

	// Bangladesh
	{Code: "bd", Name: "Bangladesh", Services: citizenlabBasic("bd")},

	// Belarus
	{Code: "by", Name: "Belarus", Services: citizenlabBasic("by")},

	// Turkmenistan — world's 2nd most censored country with internet access
	// (Freedom House 8/100). Single state ISP, VPN use criminalized.
	{Code: "tm", Name: "Turkmenistan", Services: citizenlabBasic("tm")},

	// Kazakhstan — DPI censorship, attempted state CA MITM in 2019/2020.
	{Code: "kz", Name: "Kazakhstan", Services: citizenlabBasic("kz")},

	// Uzbekistan — significant censorship of political/media content.
	{Code: "uz", Name: "Uzbekistan", Services: citizenlabBasic("uz")},

	// United Kingdom — not a censorship market: this bundle exists so a UK
	// user's split tunnel keeps domestic traffic (banking, iPlayer, gov.uk)
	// on the local line. Not citizenlabBasic: the ccTLD is ".uk", not ".gb",
	// so the generic `OrphanDomains: {cc}` would match nothing.
	{
		Code: "gb", Name: "United Kingdom",
		Services: []service{
			{
				Name:   "geoip-gb",
				IPURLs: []string{"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/gb.txt"},
			},
			{
				Name:             "gb-sites",
				V2flyNames:       []string{"bbc", "sky", "category-scholar-uk"},
				CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/gb.csv",
				OrphanDomains:    []string{"uk"},
			},
		},
	},
}

// tencentOverseasServices builds the tencent-overseas.krs standalone bundle:
// the full AS132203 (TENCENT-NET-AP-CN) CIDR list — Tencent's overseas PoPs
// (Singapore/HK/JP). Pure data, no action: the client references this set by
// name (match.names) and assigns `reject` ONLY in cn-bypass mode, so the app
// fails over to mainland Tencent IPs (which the cn-direct route routes direct).
// Standalone (not a set inside cn.krs) so region:'cn' expansion does NOT sweep
// it into the direct route. Ships unfiltered; route order does the mainland
// carve-out (geoip-cn wins direct first). See docs/superpowers/plans for the
// full rationale (WeChat HTTPDNS cross-border routing fix).
var tencentOverseasServices = []service{
	{
		Name:   "tencent-overseas",
		IPURLs: []string{"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/132203/ipv4-aggregated.txt"},
	},
}

// tencentOverseasAnchors are the observed overseas-Tencent business IPs that
// triggered the WeChat HTTPDNS cross-border routing problem. The daily build
// asserts AS132203 still covers them (validateTencentOverseas) so an upstream
// format change or ASN re-allocation fails CI loudly instead of shipping a
// reject set that silently no longer matches the IPs we care about.
var tencentOverseasAnchors = []string{"43.159.235.61", "43.153.236.237"}

// gamesServices builds the games.krs standalone bundle: game-vendor domains
// (v2fly category-games) plus the vendor ASN CIDR ranges that carry the
// matchmaking and gameplay UDP traffic.
//
// Two sets rather than one because game clients split their traffic: login,
// patching and the store are domain-addressed (games-sites catches those),
// while match servers are reached by bare IP with no DNS lookup at all
// (games-ip is the only thing that can classify those). A single blended set
// would work too, but keeping them apart lets the client route them
// differently — the domain half is safe to treat like any other web traffic,
// the IP half is where the latency-sensitive UDP lives.
//
// ASN list is deliberately short: each entry was individually confirmed to
// resolve to the named vendor (WHOIS org name), not inferred from a
// third-party "gaming ASN" list. Two candidates from the initial brief were
// dropped after verification — AS394699 is ZenFi Networks (not Epic Games)
// and AS11282 is SERVERYOU (not Nintendo) — do not re-add them without
// re-verifying WHOIS ownership first.
//
// Standalone bundle (not a set inside cn.krs) so region expansion does NOT
// sweep games into the direct route.
var gamesServices = []service{
	{
		// "category-games" itself is just "include:category-games-cn" +
		// "include:category-games-!cn" — pulling the whole category also pulls
		// the CN half (Tencent games, miHoYo CN client, 4399, bilibili-game,
		// etc.), and those ~289 domains are already covered by cn-sites for
		// direct routing. If a client applies games routing before cn-direct,
		// that overlap silently strips domestic games away from the direct
		// route and sends them overseas — a real regression for CN users, not
		// a hypothetical one (verified: all 289 CN-half domains already exist
		// in cn-sites). Restricting to the overseas half keeps games-sites
		// purely additive: it only ever adds domains cn-sites doesn't already
		// route, so route ordering can never take a CN domain away from direct.
		Name:       "games-sites",
		V2flyNames: []string{"category-games-!cn"},
	},
	{
		Name: "games-ip",
		IPURLs: []string{
			"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/32590/ipv4-aggregated.txt", // AS32590 Valve Corporation
			"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/6507/ipv4-aggregated.txt",  // AS6507 Riot Games Inc (RIOT-NA1)
			"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/57976/ipv4-aggregated.txt", // AS57976 Blizzard Entertainment Inc
			"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/33353/ipv4-aggregated.txt", // AS33353 Sony Interactive Entertainment LLC (AS-GAIKAI)
		},
	},
}

// gamesAnchors are IPs that games-ip must cover. The daily build fails closed
// if an upstream format change or ASN re-allocation makes the set stop
// matching them — same guard as tencentOverseasAnchors.
//
// INVARIANT — 1:1 with games-ip's IPURLs, one anchor per ASN feed, in the
// same order. validateGames (main.go) only checks that every anchor is
// covered by the union of all CIDRs, not that any specific feed produced any
// specific anchor. If a future ASN is added to IPURLs without a matching
// anchor here, the guard silently degrades from "every vendor ASN feed is
// still alive" to "at least one vendor ASN feed is still alive" — losing 3
// of 4 feeds would no longer fail closed. games_test.go's
// TestGamesServicesShape enforces len(gamesAnchors) == len(IPURLs); keep them
// in lockstep when editing either slice.
//
// IMPORTANT — these are NOT observed game-server IPs (unlike
// tencentOverseasAnchors, which came from a real incident). They are
// placeholders: the first advertised /24 (or narrower) block from each
// ASN's current ipverse/asn-ip aggregated list, as of 2026-08-04, with the
// .1 host picked as a stand-in address. What this anchor set actually
// verifies is narrower than it looks:
//
//   - It DOES verify: "the upstream ipverse/asn-ip feed for this ASN is
//     still reachable and still returns a non-empty range that includes
//     this address" — i.e. the data pipeline for that ASN hasn't silently
//     gone empty or been re-pointed to a different owner.
//   - It does NOT verify: that any of these specific addresses is still a
//     reachable/live game server, or even that the vendor still operates
//     that /24 today beyond what the aggregated list currently states.
//
// Replace each entry with a real, observed game-client-to-server IP (captured
// via `lsof -i UDP` / packet capture during actual gameplay, cross-checked
// against the vendor at https://bgp.tools/) as soon as one is available —
// that upgrades the guard from "feed still shaped like the vendor's block"
// to "the traffic we actually care about is still covered."
var gamesAnchors = []string{
	"45.121.184.1", // AS32590 Valve — placeholder, from 45.121.184.0/24 (asn-ip, 2026-08-04)
	"43.229.64.1",  // AS6507 Riot Games — placeholder, from 43.229.64.0/22 (asn-ip, 2026-08-04)
	"5.42.160.1",   // AS57976 Blizzard — placeholder, from 5.42.160.0/20 (asn-ip, 2026-08-04)
	"69.36.129.1",  // AS33353 Sony/Gaikai — placeholder, from 69.36.129.0/24 (asn-ip, 2026-08-04)
}

// ageVerifyServices builds the ageverify.krs standalone bundle: the sites that
// gate or block visitors by IP geolocation under an age-assurance law.
//
// The motivating jurisdiction is GB — the UK Online Safety Act 2023 (enforced
// by Ofcom since 2025-07-25) is a UK statute, independent of EU law, and is
// the only regime that reaches beyond adult sites into social, music, gaming
// and dating services. The EU is NOT one jurisdiction here: the DSA layer
// covers adult platforms only and FR / IT / DE each enforce their own rules.
// Hence two sets rather than one "eu" set:
//
//   - ageverify-adult — adult sites. Jurisdiction-neutral: the same list is
//     what a future FR or IT profile would need, so it carries no country tag.
//   - ageverify-gb    — the non-adult services that demand a selfie/ID from a
//     UK IP specifically. A future FR/IT set would be a sibling
//     (ageverify-fr), not an edit to this one.
//
// Client routing semantics: referenced by match.names with a proxy `via`, in
// a profile where everything else stays direct — the inverse of the
// "{cc}-access → direct" country profiles. The exit must be outside GB (and,
// for ageverify-adult, outside FR / IT / DE and the US states with equivalent
// laws); choosing the exit is the client's job, this bundle is pure data.
//
// Deliberately left out — global checks that no exit changes, so routing them
// would cost bandwidth and fix nothing: roblox, youtube.
//
// Standalone bundle (not a set inside any <cc>.krs) so region expansion does
// NOT sweep it into a direct route.
var ageVerifyServices = []service{
	{
		Name:       "ageverify-adult",
		V2flyNames: []string{"category-porn"},
		// redgifs / civitai block UK visitors outright rather than verify.
		OrphanDomains: []string{"civitai.com"},
	},
	{
		Name: "ageverify-gb",
		V2flyNames: []string{
			"reddit",
			"discord",
			"bluesky",
			"twitter",
			"spotify",
			"steam",
			"xbox",
		},
		// Dating apps have no v2fly data file (checked 2026-10-01: tinder,
		// grindr, bumble, hinge, feeld all 404). Primary domains only — the
		// age gate lives on the API/web origin, not on their CDNs.
		OrphanDomains: []string{
			"tinder.com",
			"gotinder.com",
			"hinge.co",
			"grindr.com",
			"grindr.mobi",
			"feeld.co",
			"bumble.com",
		},
	},
}

// ageVerifyAnchors are domains each set must contain, one per upstream source.
// buildSets WARN-continues when a v2fly data file is renamed or removed, which
// would silently drop that whole service from the bundle; the anchor turns
// that into a build failure. Keep one anchor per V2flyNames entry
// (ageverify_test.go enforces the count).
var ageVerifyAnchors = map[string][]string{
	"ageverify-adult": {"pornhub.com"},
	"ageverify-gb": {
		"reddit.com",
		"discord.com",
		"bsky.app",
		"x.com",
		"spotify.com",
		"steampowered.com",
		"xbox.com",
	},
}

// adsServices builds the ads.krs standalone bundle: one domain-only set, `ads`,
// of hosts that exist to serve advertising or tracking.
//
// Client routing semantics: referenced by match.names with via:reject, placed
// ahead of every other route (a CN ad host is also in cn-sites and would
// otherwise win `direct` first). The DNS layer answers NXDOMAIN, so this is
// host-level blocking only — ads served from a content host (YouTube, an
// app's own API) are out of reach by construction. Whether and when to emit
// the route is the client's decision; this bundle is pure data and is inert
// until a client names it.
//
// Because the action is reject, over-inclusion is the dangerous failure, not
// under-inclusion. Two consequences:
//
//   - V2flySelective, not V2flyNames: category-ads is built from
//     `include:google @ads`-style selective includes, and resolving those as
//     whole-file includes would put google / apple / alibaba in the set.
//   - The source is the conservative half of v2fly's ads data. category-ads
//     is "domains clearly serving ads or tracking"; category-ads-all also
//     includes whole provider files (sentry, segment, adjust, ...), i.e. the
//     vendors' own sites and dashboards. Only its @ads-tagged rules are
//     taken, which adds the large ad exchanges it lists inline without
//     blocking sentry.io for the people who work in it.
//
// Standalone bundle (not a set inside any <cc>.krs) so region expansion does
// NOT sweep it into a direct route.
var adsServices = []service{
	{
		Name: "ads",
		V2flySelective: []string{
			"category-ads",
			"category-ads-all @ads",
		},
	},
}

// adsAnchors are domains the `ads` set must contain, one per V2flySelective
// spec (ads_test.go enforces the count), so a renamed or emptied v2fly file
// fails the build instead of shipping a no-op reject route.
var adsAnchors = map[string][]string{
	"ads": {
		"doubleclick.net", // category-ads, via `include:google @ads`
		"adnxs.com",       // category-ads-all, inline @ads rule
	},
}

// adsMustNotBlock are hosts the `ads` set must never cover, by exact match or
// by a parent suffix. Each is the content host of a vendor whose data file
// category-ads selectively includes, so any of them being covered means the
// selective include degraded into a whole-file include — the build must fail
// rather than ship a set that blocks the vendor outright.
var adsMustNotBlock = []string{
	"www.google.com",
	"www.youtube.com",
	"www.apple.com",
	"www.microsoft.com",
	"www.amazon.com",
	"www.facebook.com",
	"www.baidu.com",
	"www.taobao.com",
	"www.jd.com",
	"www.qq.com",
	"sentry.io",
}

// citizenlabBasic returns the default two-service recipe for a country with
// no v2fly coverage: geoip + citizenlab CSV. Used for the long tail of
// Tier 1/2 countries where curated open-source data is sparse.
func citizenlabBasic(cc string) []service {
	return []service{
		{
			Name:   "geoip-" + cc,
			IPURLs: []string{"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/" + cc + ".txt"},
		},
		{
			Name:             cc + "-sites",
			CitizenLabCSVURL: "https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/" + cc + ".csv",
			OrphanDomains:    []string{cc}, // ccTLD suffix → all .{cc} domains go direct
		},
	}
}
