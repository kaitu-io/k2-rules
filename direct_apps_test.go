package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fixture builds an applications.txt body with the anchors plus filler names so
// the total clears the minimum-size guard.
func fixture(drop string, extra ...string) []byte {
	names := []string{"qbittorrent.exe", "Thunder.exe", "aria2c.exe", "v2ray.exe", "aria2c", "qbittorrent-nox", "Surge 2"}
	for i := 0; i < 50; i++ {
		names = append(names, fmt.Sprintf("filler%d", i))
	}
	names = append(names, extra...)
	var b strings.Builder
	b.WriteString("# comment\npayload:\n")
	for _, n := range names {
		if n == drop {
			continue
		}
		b.WriteString("  - PROCESS-NAME," + n + "\n")
	}
	b.WriteString("  - DOMAIN-SUFFIX,example.com\n  - PROCESS-NAME-REGEX,^foo\n")
	return []byte(b.String())
}

func TestParseLoyalsoldierApplications_Happy(t *testing.T) {
	a, err := parseLoyalsoldierApplications(fixture(""))
	if err != nil {
		t.Fatal(err)
	}
	has := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	if !has(a.Windows.Apps, "thunder.exe") || has(a.Windows.Apps, "Thunder.exe") {
		t.Errorf("windows must be lowercased: %v", a.Windows.Apps)
	}
	if has(a.Darwin.Apps, "aria2c.exe") || has(a.Linux.Apps, "aria2c.exe") {
		t.Error(".exe leaked to unix lists")
	}
	for _, l := range [][]string{a.Darwin.Apps, a.Linux.Apps} {
		if !has(l, "Surge 2") || !has(l, "aria2c") {
			t.Errorf("unix name missing (case/space preserved): %v", l)
		}
	}
	if has(a.Darwin.Apps, "example.com") || has(a.Darwin.Apps, "^foo") || has(a.Windows.Apps, "example.com") {
		t.Error("non PROCESS-NAME line parsed")
	}
}

func TestParseLoyalsoldierApplications_Guards(t *testing.T) {
	for _, anchor := range []string{"qbittorrent.exe", "Thunder.exe", "aria2c.exe", "v2ray.exe", "aria2c", "qbittorrent-nox"} {
		if _, err := parseLoyalsoldierApplications(fixture(anchor)); err == nil {
			t.Errorf("missing anchor %q must fail", anchor)
		}
	}
	if _, err := parseLoyalsoldierApplications(fixture("", "bad*name")); err == nil {
		t.Error("name containing * must fail")
	}
	small := []byte("payload:\n  - PROCESS-NAME,qbittorrent.exe\n  - PROCESS-NAME,thunder.exe\n  - PROCESS-NAME,aria2c.exe\n  - PROCESS-NAME,v2ray.exe\n  - PROCESS-NAME,aria2c\n  - PROCESS-NAME,qbittorrent-nox\n")
	if _, err := parseLoyalsoldierApplications(small); err == nil {
		t.Error("fewer than 50 names must fail")
	}
}

func TestFetchDirectApps(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(fixture("")) }))
	defer ok.Close()
	if a, err := fetchDirectApps(ok.URL); err != nil || len(a.Windows.Apps) == 0 {
		t.Fatalf("fetch ok: %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 404) }))
	defer bad.Close()
	if _, err := fetchDirectApps(bad.URL); err == nil {
		t.Error("non-200 must fail")
	}
}
