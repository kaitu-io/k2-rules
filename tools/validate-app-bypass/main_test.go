package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeYAML(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidate_V2_Valid(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: cn
description: |
  China region preset.
android:
  installers:
    - com.xiaomi.market
  apps:
    - "com.tencent.*"
    - "com.alipay.*"
windows:
  apps:
    - "WeChat*"
darwin:
  apps:
    - "WeChat"
    - "WeChatHelper*"
`)
	if errs := validateFile(path); len(errs) > 0 {
		t.Fatalf("expected clean, got: %v", errs)
	}
}

func TestValidate_V2_RejectsV1Fields(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 1
region: cn
android:
  installer_exact:
    - com.xiaomi.market
desktop:
  process_prefix:
    - WeChat
`)
	errs := validateFile(path)
	if len(errs) == 0 {
		t.Fatal("expected errors for v1 schema")
	}
}

func TestValidate_V2_RegionMustMatchFilename(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: ir
android:
  installers: [com.x]
`)
	errs := validateFile(path)
	if !hasErr(errs, "region") {
		t.Errorf("expected region mismatch error, got: %v", errs)
	}
}

func TestValidate_V2_RejectsEmptyAndWhitespace(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: cn
android:
  apps:
    - ""
    - "  "
    - "  com.foo  "
`)
	errs := validateFile(path)
	if len(errs) < 2 {
		t.Errorf("expected multiple errors, got %d: %v", len(errs), errs)
	}
}

func TestValidate_V2_RejectsDuplicates(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: cn
android:
  apps:
    - "com.foo.*"
    - "com.foo.*"
`)
	errs := validateFile(path)
	if !hasErr(errs, "duplicate") {
		t.Errorf("expected duplicate error, got: %v", errs)
	}
}

func TestValidate_V2_InstallersAreExact_RejectsGlob(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: cn
android:
  installers:
    - "com.xiaomi.*"
`)
	errs := validateFile(path)
	if !hasErr(errs, "installers") {
		t.Errorf("expected installer-glob error, got: %v", errs)
	}
}

// All-star patterns (*, **, ***, …) collapse to "match everything" under
// matchGlob and would route every installed app direct — the canonical
// accidental-wildcard attack vector. The validator must reject every form,
// not just the bare single-* it originally guarded against.
func TestValidate_V2_RejectsAllStarPatterns(t *testing.T) {
	for _, pat := range []string{"*", "**", "***", "*****"} {
		dir := t.TempDir()
		path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: cn
android:
  apps:
    - "`+pat+`"
`)
		errs := validateFile(path)
		if !hasErr(errs, "wildcard") && !hasErr(errs, "*") {
			t.Errorf("pattern %q: expected wildcard rejection, got: %v", pat, errs)
		}
	}
}

func TestValidate_V2_UnknownFieldsRejected(t *testing.T) {
	dir := t.TempDir()
	path := writeYAML(t, dir, "cn.yaml", `
version: 2
region: cn
android:
  installers: [com.x]
ios:
  apps: ["com.example"]
`)
	errs := validateFile(path)
	if len(errs) == 0 {
		t.Errorf("expected unknown-field error for 'ios:' at top level")
	}
}

func hasErr(errs []error, substr string) bool {
	for _, e := range errs {
		if strings.Contains(e.Error(), substr) {
			return true
		}
	}
	return false
}

// directAppsYAML renders a one-app direct-apps.yaml; each argument is the
// raw YAML text of the field's value (flow style), so cases can break one
// field at a time.
func directAppsYAML(header, app string) string {
	if header == "" {
		header = "version: 3\nset: direct-apps\n"
	}
	return header + "apps:\n" + app
}

const goodApp = `  - app: Thunder
    category: download
    windows: ["thunder.exe"]
    darwin_dirs: ["/Applications/Thunder.app"]
    linux: []
    evidence: ["lab:2026-12-01-win11"]
`

func TestValidateDirectApps(t *testing.T) {
	app := func(windows, darwin, category, evidence string) string {
		return "  - app: X\n    category: " + category +
			"\n    windows: " + windows +
			"\n    darwin_dirs: " + darwin +
			"\n    linux: []\n    evidence: " + evidence + "\n"
	}
	lab := `["lab:2026-12-01-win11"]`
	oss := `["oss:blackmatrix7/ios_rule_script/rule/Clash/Download/Download.list"]`
	cases := []struct {
		name    string
		body    string
		wantErr string // "" = must pass
	}{
		{"valid", directAppsYAML("", goodApp), ""},
		{"generic name with oss evidence", directAppsYAML("", app(`["downloadservice.exe"]`, `[]`, "download", oss)), ""},
		{"glob", directAppsYAML("", app(`["qq*.exe"]`, `[]`, "download", lab)), "*"},
		{"no .exe", directAppsYAML("", app(`["thunder"]`, `[]`, "download", lab)), ".exe"},
		{"empty evidence", directAppsYAML("", app(`["a.exe"]`, `[]`, "download", `[]`)), "evidence"},
		{"bad evidence prefix", directAppsYAML("", app(`["a.exe"]`, `[]`, "download", `["blog:x"]`)), "evidence"},
		{"bad category", directAppsYAML("", app(`["a.exe"]`, `[]`, "game", lab)), "category"},
		{"relative darwin dir", directAppsYAML("", app(`[]`, `["Applications/X.app"]`, "download", lab)), "darwin_dirs"},
		{"darwin dir without .app", directAppsYAML("", app(`[]`, `["/Applications/X"]`, "download", lab)), "darwin_dirs"},
		{"darwin dir root", directAppsYAML("", app(`[]`, `["/"]`, "download", lab)), "darwin_dirs"},
		{"generic name lab only", directAppsYAML("", app(`["downloadserver.exe"]`, `[]`, "download", lab)), "generic"},
		{"version 2", directAppsYAML("version: 2\nset: direct-apps\n", goodApp), "version"},
		{"wrong set", directAppsYAML("version: 3\nset: other\n", goodApp), "set"},
		{"duplicate windows across apps", directAppsYAML("", goodApp+strings.Replace(goodApp, "app: Thunder", "app: Other", 1)), "duplicate"},
		{"no names at all", directAppsYAML("", app(`[]`, `[]`, "download", lab)), "at least one"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeYAML(t, t.TempDir(), "direct-apps.yaml", tc.body)
			errs := validateDirectApps(path)
			if tc.wantErr == "" {
				if len(errs) > 0 {
					t.Fatalf("want clean, got %v", errs)
				}
				return
			}
			var all []string
			for _, e := range errs {
				all = append(all, e.Error())
			}
			if !strings.Contains(strings.Join(all, "\n"), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, errs)
			}
		})
	}
}

func TestIsGenericName(t *testing.T) {
	for _, n := range []string{"helper.exe", "DownloadServer.exe", "fooservice.exe", "xserver.exe"} {
		if !isGenericName(n) {
			t.Errorf("isGenericName(%q) = false, want true", n)
		}
	}
	for _, n := range []string{"thunder.exe", "qbittorrent.exe"} {
		if isGenericName(n) {
			t.Errorf("isGenericName(%q) = true, want false", n)
		}
	}
}

// The v2 path must not see direct-apps.yaml's schema, and the directory
// walk must route by file name.
func TestValidateDispatch(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "direct-apps.yaml", directAppsYAML("", goodApp))
	if errs := validateAny(filepath.Join(dir, "direct-apps.yaml")); len(errs) > 0 {
		t.Fatalf("direct-apps.yaml via dispatch: %v", errs)
	}
}
