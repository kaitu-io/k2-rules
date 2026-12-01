package main

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/kaitu-io/k2-rules/krs"
)

// loyalsoldierApplicationsURL is the single upstream of direct-apps.krs. The
// list is fetched fresh on every build; there are no local additions or
// exclusions.
const loyalsoldierApplicationsURL = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/applications.txt"

const directAppsMinNames = 50

// directAppsAnchors must be present in the upstream list; a missing one means
// the upstream changed shape or was truncated, and the build must not ship a
// degraded list.
var (
	directAppsWindowsAnchors = []string{"qbittorrent.exe", "thunder.exe", "aria2c.exe", "v2ray.exe"}
	directAppsUnixAnchors    = []string{"aria2c", "qbittorrent-nox"}
)

// parseLoyalsoldierApplications turns applications.txt into AppPatterns.
// Names ending in .exe (case-insensitive) are Windows process names; every
// other name goes unchanged to both Darwin and Linux.
func parseLoyalsoldierApplications(body []byte) (*krs.AppPatterns, error) {
	win := map[string]bool{}
	unix := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "- PROCESS-NAME,")
		if !ok {
			continue
		}
		name := strings.TrimSpace(rest)
		if name == "" {
			continue
		}
		if strings.Contains(name, "*") {
			return nil, fmt.Errorf("direct-apps: name %q contains '*'", name)
		}
		if strings.HasSuffix(strings.ToLower(name), ".exe") {
			win[strings.ToLower(name)] = true
		} else {
			unix[name] = true
		}
	}
	if total := len(win) + len(unix); total < directAppsMinNames {
		return nil, fmt.Errorf("direct-apps: only %d names, want at least %d", total, directAppsMinNames)
	}
	for _, a := range directAppsWindowsAnchors {
		if !win[a] {
			return nil, fmt.Errorf("direct-apps: missing windows anchor %q", a)
		}
	}
	for _, a := range directAppsUnixAnchors {
		if !unix[a] {
			return nil, fmt.Errorf("direct-apps: missing unix anchor %q", a)
		}
	}
	apps := &krs.AppPatterns{}
	apps.Windows.Apps = sortedKeys(win)
	apps.Darwin.Apps = sortedKeys(unix)
	apps.Linux.Apps = sortedKeys(unix)
	return apps, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fetchDirectApps(url string) (*krs.AppPatterns, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return parseLoyalsoldierApplications(body)
}
