package main

import "testing"

// A suffix with no dot matches a whole TLD. google-registry-tld in cn-sites
// sent every .app / .dev host direct (2026-04-04 to 2026-12-03), and those
// time out direct from China. Brand TLDs (.sohu, .baidu) are fine: they are
// listed in v2fly tld-cn.
func TestCheckBareSuffixes(t *testing.T) {
	allowed := []string{"cn", "sohu", "baidu"}
	cases := []struct {
		domains []string
		wantErr bool
	}{
		{[]string{"baidu.com", "app", "dev"}, true},
		{[]string{"baidu.com", "sohu", "cn"}, false},
		{[]string{"qq.com"}, false},
		{nil, false},
	}
	for _, c := range cases {
		err := checkBareSuffixes(c.domains, allowed)
		if (err != nil) != c.wantErr {
			t.Errorf("checkBareSuffixes(%v) err = %v, want error %v", c.domains, err, c.wantErr)
		}
	}
}

func cnSites(t *testing.T) service {
	for _, c := range countries {
		for _, svc := range c.Services {
			if svc.Name == "cn-sites" {
				return svc
			}
		}
	}
	t.Fatal("no cn-sites service")
	return service{}
}

// cn-sites is routed direct in Smart mode, so its whole-TLD entries are
// checked against tld-cn, which it must also read.
func TestCNSites_BareSuffixesCheckedAgainstTLDCN(t *testing.T) {
	svc := cnSites(t)
	if svc.BareSuffixSource != "tld-cn" {
		t.Fatalf("cn-sites BareSuffixSource = %q, want tld-cn", svc.BareSuffixSource)
	}
	found := false
	for _, name := range svc.V2flyNames {
		found = found || name == svc.BareSuffixSource
	}
	if !found {
		t.Error("cn-sites does not read tld-cn")
	}
}

// Sources whose entries time out direct from China (cn-gw, Nanning Telecom,
// 2026-12-03) must not feed cn-sites.
func TestCNSites_NoSourcesBlockedInChina(t *testing.T) {
	for _, name := range cnSites(t).V2flyNames {
		if name == "google-registry-tld" || name == "archive" {
			t.Errorf("cn-sites includes v2fly/%s", name)
		}
	}
}

// ppomppu.co.kr (KR forum) answers datacenter IPs with an empty 200, so it is
// blank through every node, while direct from China returns the full page
// (2026-12-22, ticket 104248: 7 nodes 0 bytes, Nanning Telecom 6/6 full).
// The apex entry covers www, m and the cdn hosts.
func TestCNSites_PpomppuDirect(t *testing.T) {
	for _, d := range cnSites(t).OrphanDomains {
		if d == "ppomppu.co.kr" {
			return
		}
	}
	t.Error("cn-sites OrphanDomains lacks ppomppu.co.kr")
}
