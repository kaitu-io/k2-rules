package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// directAppsFile is the name that selects the schema-v3 validator.
const directAppsFile = "direct-apps.yaml"

type rawDirectApps struct {
	Version int            `yaml:"version"`
	Set     string         `yaml:"set"`
	Apps    []rawDirectApp `yaml:"apps"`
}

type rawDirectApp struct {
	App        string   `yaml:"app"`
	Category   string   `yaml:"category"`
	Windows    []string `yaml:"windows"`
	DarwinDirs []string `yaml:"darwin_dirs"`
	Linux      []string `yaml:"linux"`
	Evidence   []string `yaml:"evidence"`
}

var (
	labEvidence = regexp.MustCompile(`^lab:\d{4}-\d{2}-\d{2}-\S+$`)
	ossEvidence = regexp.MustCompile(`^oss:[^/\s]+/[^/\s]+/\S+$`)

	directCategories = map[string]bool{"download": true, "proxy": true, "remote": true, "clouddrive": true}

	genericNames = map[string]bool{
		"helper.exe": true, "update.exe": true, "updater.exe": true, "service.exe": true,
		"upnp.exe": true, "crashpad_handler.exe": true, "crashreport.exe": true,
		"devcon.exe": true, "driverinstaller.exe": true,
	}
)

// validateAny routes a file to its validator by name.
func validateAny(path string) []error {
	if filepath.Base(path) == directAppsFile {
		return validateDirectApps(path)
	}
	return validateFile(path)
}

// isGenericName reports whether a Windows executable name is too common to
// trust on lab evidence alone (case-insensitive).
func isGenericName(exe string) bool {
	n := strings.ToLower(exe)
	return genericNames[n] ||
		(strings.HasPrefix(n, "download") && strings.HasSuffix(n, ".exe")) ||
		strings.HasSuffix(n, "server.exe") ||
		strings.HasSuffix(n, "service.exe")
}

func validateDirectApps(path string) []error {
	data, err := os.ReadFile(path)
	if err != nil {
		return []error{fmt.Errorf("read: %w", err)}
	}
	var raw rawDirectApps
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return []error{fmt.Errorf("yaml decode: %w", err)}
	}

	var errs []error
	if raw.Version != 3 {
		errs = append(errs, fmt.Errorf("version must be 3, got %d", raw.Version))
	}
	if raw.Set != "direct-apps" {
		errs = append(errs, fmt.Errorf("set must be %q, got %q", "direct-apps", raw.Set))
	}

	seenWin := map[string]string{}
	for i, a := range raw.Apps {
		at := fmt.Sprintf("apps[%d] %q", i, a.App)
		if !directCategories[a.Category] {
			errs = append(errs, fmt.Errorf("%s: category %q not in download|proxy|remote|clouddrive", at, a.Category))
		}
		if len(a.Windows)+len(a.DarwinDirs)+len(a.Linux) == 0 {
			errs = append(errs, fmt.Errorf("%s: needs at least one of windows, darwin_dirs, linux", at))
		}

		hasOSS := false
		if len(a.Evidence) == 0 {
			errs = append(errs, fmt.Errorf("%s: evidence must not be empty", at))
		}
		for _, ev := range a.Evidence {
			switch {
			case ossEvidence.MatchString(ev):
				hasOSS = true
			case labEvidence.MatchString(ev):
			default:
				errs = append(errs, fmt.Errorf("%s: evidence %q must be lab:<YYYY-MM-DD>-<host> or oss:<owner>/<repo>/<path>", at, ev))
			}
		}

		for _, w := range a.Windows {
			lw := strings.ToLower(w)
			switch {
			case strings.Contains(w, "*"):
				errs = append(errs, fmt.Errorf("%s: windows %q must not contain '*'", at, w))
			case !strings.HasSuffix(lw, ".exe"):
				errs = append(errs, fmt.Errorf("%s: windows %q must end in .exe", at, w))
			}
			if prev, dup := seenWin[lw]; dup {
				errs = append(errs, fmt.Errorf("%s: windows %q is a duplicate of %s", at, w, prev))
			}
			seenWin[lw] = at
			if isGenericName(lw) && !hasOSS {
				errs = append(errs, fmt.Errorf("%s: generic name %q needs at least one oss: evidence", at, w))
			}
		}
		for _, d := range a.DarwinDirs {
			if strings.Contains(d, "*") {
				errs = append(errs, fmt.Errorf("%s: darwin_dirs %q must not contain '*'", at, d))
			} else if !strings.HasPrefix(d, "/") || !strings.HasSuffix(d, ".app") || filepath.Base(d) == ".app" {
				errs = append(errs, fmt.Errorf("%s: darwin_dirs %q must be an absolute path ending in .app", at, d))
			}
		}
		for _, l := range a.Linux {
			if strings.Contains(l, "*") {
				errs = append(errs, fmt.Errorf("%s: linux %q must not contain '*'", at, l))
			}
		}
	}
	return errs
}
