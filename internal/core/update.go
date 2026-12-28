package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const DefaultUpdateURL = "https://realalphas.github.io/nadkop"
const DefaultUpdateIntervalHours = 24

type UpdateSettings struct {
	Auto          bool   `json:"auto,omitempty"`
	IntervalHours int    `json:"intervalHours,omitempty"`
	URL           string `json:"url,omitempty"`
}

type PackageVersions struct {
	Core  string `json:"core,omitempty"`
	UI    string `json:"ui,omitempty"`
	NFQWS string `json:"nfqws,omitempty"`
}

type UpdateManifest struct {
	Tag     string `json:"tag"`
	Core    string `json:"core"`
	UI      string `json:"ui"`
	NFQWS   string `json:"nfqws"`
	BaseURL string `json:"baseURL"`
}

var (
	strictVersionPattern = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)-r([0-9]+)$`)
	opkgVersionPattern   = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-([0-9]+)$`)
	getterPinPattern     = regexp.MustCompile(`(?m)^(CORE|UI|NFQWS)="\$\{NADKOP_(CORE|UI|NFQWS):-([0-9]+\.[0-9]+\.[0-9]+-r[0-9]+)\}"$`)
	getterBaseURLPattern = regexp.MustCompile(`(?m)^BASE_URL="\$\{1:-([^}\r\n]+)\}"$`)
	safeFilenamePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

func ValidateUpdateURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || len(trimmed) > 2048 || strings.ContainsAny(trimmed, "\r\n\t ") {
		return "", fmt.Errorf("update URL must be HTTPS without userinfo, query, or fragment")
	}
	return trimmed, nil
}

func UpdateBaseURL(c Config) string {
	if trimmed, err := ValidateUpdateURL(c.Updates.URL); err == nil && trimmed != "" {
		return trimmed
	}
	return DefaultUpdateURL
}

func UpdateInterval(c Config) time.Duration {
	if c.Updates.IntervalHours > 0 {
		return time.Duration(c.Updates.IntervalHours) * time.Hour
	}
	return DefaultUpdateIntervalHours * time.Hour
}

// NormalizePackageVersion accepts OpenWrt APK (X.Y.Z-rN) and opkg (X.Y.Z-N) versions.
func NormalizePackageVersion(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if strictVersionPattern.MatchString(v) {
		return v, true
	}
	if m := opkgVersionPattern.FindStringSubmatch(v); m != nil {
		return m[1] + "-r" + m[2], true
	}
	return "", false
}

func parseVersionParts(raw string) ([4]uint64, bool) {
	var parts [4]uint64
	norm, ok := NormalizePackageVersion(raw)
	if !ok {
		return parts, false
	}
	m := strictVersionPattern.FindStringSubmatch(norm)
	if m == nil {
		return parts, false
	}
	for i := 0; i < 4; i++ {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}

// ComparePackageVersion returns -1 if a < b, 0 if a == b, 1 if a > b.
func ComparePackageVersion(a, b string) (int, bool) {
	pa, okA := parseVersionParts(a)
	pb, okB := parseVersionParts(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < 4; i++ {
		if pa[i] < pb[i] {
			return -1, true
		}
		if pa[i] > pb[i] {
			return 1, true
		}
	}
	return 0, true
}

func validateManifest(m UpdateManifest, sourceURL string) (UpdateManifest, error) {
	src, err := ValidateUpdateURL(sourceURL)
	if err != nil || src == "" {
		return m, errors.New("invalid update source URL")
	}
	srcURL, err := url.Parse(src)
	if err != nil {
		return m, errors.New("invalid update source URL")
	}
	base, err := ValidateUpdateURL(m.BaseURL)
	if err != nil || base == "" {
		return m, errors.New("update manifest has invalid baseURL")
	}
	baseURL, err := url.Parse(base)
	if err != nil || !strings.EqualFold(baseURL.Host, srcURL.Host) {
		return m, errors.New("update manifest baseURL host does not match configured update server")
	}
	m.BaseURL = base
	for name, val := range map[string]*string{
		"core":  &m.Core,
		"ui":    &m.UI,
		"nfqws": &m.NFQWS,
	} {
		if !strictVersionPattern.MatchString(strings.TrimSpace(*val)) {
			return m, fmt.Errorf("update manifest has invalid %s version", name)
		}
		*val = strings.TrimSpace(*val)
	}
	m.Tag = strings.TrimSpace(m.Tag)
	if m.Tag == "" {
		m.Tag = "v" + m.UI
	}
	if m.Tag != "v"+m.UI {
		return m, errors.New("update manifest tag does not match UI version")
	}
	return m, nil
}

func ParseUpdateManifest(data []byte, sourceURL string) (UpdateManifest, error) {
	var m UpdateManifest
	if len(data) > 65536 {
		return m, errors.New("update manifest exceeds 64 KiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, errors.New("invalid update manifest JSON")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return m, errors.New("invalid trailing data in update manifest")
	}
	return validateManifest(m, sourceURL)
}

// ParseGetScriptManifest extracts pinned package versions and base URL from a
// published get-nadkop.sh when latest.json is not yet present on the mirror.
func ParseGetScriptManifest(data []byte, sourceURL string) (UpdateManifest, error) {
	var m UpdateManifest
	if len(data) > 65536 {
		return m, errors.New("update script exceeds 64 KiB")
	}
	text := string(data)
	for _, match := range getterPinPattern.FindAllStringSubmatch(text, -1) {
		if match[1] != match[2] {
			continue
		}
		switch match[1] {
		case "CORE":
			m.Core = match[3]
		case "UI":
			m.UI = match[3]
		case "NFQWS":
			m.NFQWS = match[3]
		}
	}
	if match := getterBaseURLPattern.FindStringSubmatch(text); match != nil {
		m.BaseURL = match[1]
	}
	m.Tag = "v" + m.UI
	return validateManifest(m, sourceURL)
}

// PlanUpdate compares installed versions against a remote manifest.
// It returns the list of package names that have a strictly newer version, and
// reports downgrade=true if any installed package is newer than the manifest.
func PlanUpdate(installed PackageVersions, manifest UpdateManifest) ([]string, bool, error) {
	entries := []struct {
		name, inst, remote string
	}{
		{"nadkop-nfqws", installed.NFQWS, manifest.NFQWS},
		{"nadkop", installed.Core, manifest.Core},
		{"luci-app-nadkop", installed.UI, manifest.UI},
	}
	upgradable := []string{}
	downgrade := false
	for _, entry := range entries {
		if entry.inst == "" {
			continue
		}
		cmp, ok := ComparePackageVersion(entry.remote, entry.inst)
		if !ok {
			return nil, false, fmt.Errorf("invalid installed version for %s", entry.name)
		}
		if cmp > 0 {
			upgradable = append(upgradable, entry.name)
		} else if cmp < 0 {
			downgrade = true
		}
	}
	return upgradable, downgrade, nil
}

// PackageFiles returns package filenames in install-openwrt.sh order:
// nfqws, core, luci-app-nadkop.
func PackageFiles(manifest UpdateManifest, pkgType, arch string) ([]string, error) {
	if arch != "x86_64" && arch != "aarch64" {
		return nil, fmt.Errorf("unsupported release architecture: %s", arch)
	}
	var files []string
	switch pkgType {
	case "apk":
		files = []string{
			fmt.Sprintf("nadkop-nfqws-%s-%s.apk", manifest.NFQWS, arch),
			fmt.Sprintf("nadkop-%s-%s.apk", manifest.Core, arch),
			fmt.Sprintf("luci-app-nadkop-%s.apk", manifest.UI),
		}
	case "opkg":
		files = []string{
			fmt.Sprintf("nadkop-nfqws_%s_%s.ipk", manifest.NFQWS, arch),
			fmt.Sprintf("nadkop_%s_%s.ipk", manifest.Core, arch),
			fmt.Sprintf("luci-app-nadkop_%s_all.ipk", manifest.UI),
		}
	default:
		return nil, errors.New("neither apk nor opkg is available")
	}
	for _, f := range files {
		if !safeFilenamePattern.MatchString(f) {
			return nil, fmt.Errorf("invalid package filename: %s", f)
		}
	}
	return files, nil
}
