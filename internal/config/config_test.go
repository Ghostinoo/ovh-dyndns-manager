package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "config.example.yml"))
	if err != nil {
		t.Fatalf("Load(config.example.yml) error = %v", err)
	}

	if cfg.Interval != 5*time.Minute {
		t.Errorf("Interval = %s, want 5m", cfg.Interval)
	}
	if cfg.Timeout != 5*time.Second {
		t.Errorf("Timeout = %s, want 5s", cfg.Timeout)
	}
	if cfg.ConsensusThreshold != 2 {
		t.Errorf("ConsensusThreshold = %d, want 2", cfg.ConsensusThreshold)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want info", cfg.LogLevel)
	}
	if cfg.DynHost.Endpoint != DefaultDynHostEndpoint {
		t.Errorf("DynHost.Endpoint = %q, want %q", cfg.DynHost.Endpoint, DefaultDynHostEndpoint)
	}
	if len(cfg.IPv4Services) != 3 || len(cfg.IPv6Services) != 2 {
		t.Errorf("service counts = (%d, %d), want (3, 2)", len(cfg.IPv4Services), len(cfg.IPv6Services))
	}
	if len(cfg.Subdomains) != 3 {
		t.Fatalf("subdomain count = %d, want 3", len(cfg.Subdomains))
	}

	want := []Subdomain{
		{Hostname: "home.example.com", Families: []Family{FamilyIPv4, FamilyIPv6}},
		{Hostname: "vpn.example.com", Families: []Family{FamilyIPv4}},
		{Hostname: "v6only.example.com", Families: []Family{FamilyIPv6}},
	}
	for i, sub := range cfg.Subdomains {
		if sub.Hostname != want[i].Hostname {
			t.Errorf("Subdomains[%d].Hostname = %q, want %q", i, sub.Hostname, want[i].Hostname)
		}
		if len(sub.Families) != len(want[i].Families) {
			t.Errorf("Subdomains[%d].Families = %v, want %v", i, sub.Families, want[i].Families)
			continue
		}
		for j, family := range sub.Families {
			if family != want[i].Families[j] {
				t.Errorf("Subdomains[%d].Families[%d] = %q, want %q", i, j, family, want[i].Families[j])
			}
		}
	}
}

func TestParseDefaults(t *testing.T) {
	cfg := mustParse(t, `
subdomains:
  - hostname: home.example.com
`)

	if cfg.Interval != DefaultInterval {
		t.Errorf("Interval = %s, want %s", cfg.Interval, DefaultInterval)
	}
	if cfg.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %s, want %s", cfg.Timeout, DefaultTimeout)
	}
	if cfg.ConsensusThreshold != DefaultConsensusThreshold {
		t.Errorf("ConsensusThreshold = %d, want %d", cfg.ConsensusThreshold, DefaultConsensusThreshold)
	}
	if cfg.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, DefaultLogLevel)
	}
	if cfg.DynHost.Endpoint != DefaultDynHostEndpoint {
		t.Errorf("DynHost.Endpoint = %q, want %q", cfg.DynHost.Endpoint, DefaultDynHostEndpoint)
	}
	if cfg.IPv4Services != nil || cfg.IPv6Services != nil {
		t.Errorf("services = (%v, %v), want nil slices", cfg.IPv4Services, cfg.IPv6Services)
	}

	sub := cfg.Subdomains[0]
	if !sub.Allows(FamilyIPv4) || !sub.Allows(FamilyIPv6) {
		t.Errorf("omitted families = %v, want both families", sub.Families)
	}
}

func TestParseExplicitValues(t *testing.T) {
	cfg := mustParse(t, `
interval: 30s
timeout: 2s
consensus_threshold: 3
log_level: DEBUG
dynhost:
  endpoint: http://127.0.0.1:8080/nic/update
ipv4_services:
  - https://v4.example.test/ip
ipv6_services:
  - https://v6.example.test/ip
subdomains:
  - hostname: home.example.com.
  - hostname: v6only.example.com
    families: [ipv6]
  - hostname: v4only.example.com
    families: [ipv4]
`)

	if cfg.Interval != 30*time.Second {
		t.Errorf("Interval = %s, want 30s", cfg.Interval)
	}
	if cfg.Timeout != 2*time.Second {
		t.Errorf("Timeout = %s, want 2s", cfg.Timeout)
	}
	if cfg.ConsensusThreshold != 3 {
		t.Errorf("ConsensusThreshold = %d, want 3", cfg.ConsensusThreshold)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug", cfg.LogLevel)
	}
	if cfg.DynHost.Endpoint != "http://127.0.0.1:8080/nic/update" {
		t.Errorf("DynHost.Endpoint = %q", cfg.DynHost.Endpoint)
	}

	if got := cfg.Subdomains[0]; got.Hostname != "home.example.com" {
		t.Errorf("trailing dot not removed: hostname = %q", got.Hostname)
	}
	if got := cfg.Subdomains[0].Families; len(got) != 2 || got[0] != FamilyIPv4 || got[1] != FamilyIPv6 {
		t.Errorf("default families = %v, want [ipv4 ipv6]", got)
	}
	if got := cfg.Subdomains[1]; got.Hostname != "v6only.example.com" || len(got.Families) != 1 || got.Families[0] != FamilyIPv6 {
		t.Errorf("subdomain[1] = %+v, want v6only with [ipv6]", got)
	}
	if got := cfg.Subdomains[2]; got.Hostname != "v4only.example.com" || len(got.Families) != 1 || got.Families[0] != FamilyIPv4 {
		t.Errorf("subdomain[2] = %+v, want v4only with [ipv4]", got)
	}
}

func TestParseTrimsServiceWhitespace(t *testing.T) {
	cfg := mustParse(t, `
ipv4_services:
  - "  https://v4.example.test/ip  "
subdomains:
  - hostname: home.example.com
`)
	if len(cfg.IPv4Services) != 1 || cfg.IPv4Services[0] != "https://v4.example.test/ip" {
		t.Errorf("IPv4Services = %#v, want trimmed URL", cfg.IPv4Services)
	}
}

func TestParseFamiliesNullUsesDefault(t *testing.T) {
	cfg := mustParse(t, `
subdomains:
  - hostname: home.example.com
    families: null
`)
	sub := cfg.Subdomains[0]
	if !sub.Allows(FamilyIPv4) || !sub.Allows(FamilyIPv6) {
		t.Errorf("families = %v, want default both for explicit null", sub.Families)
	}
}

func TestParseErrors(t *testing.T) {
	const validSubdomain = "subdomains:\n  - hostname: home.example.com\n"

	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "empty", yaml: "", want: "config file is empty"},
		{name: "comments only", yaml: "# nothing here\n", want: "config file is empty"},
		{name: "malformed yaml", yaml: "subdomains: [\n", want: "parse"},
		{name: "wrong root type", yaml: "- just\n- a list\n", want: "parse config"},
		{name: "unknown top-level field", yaml: "unknown_option: true\n" + validSubdomain, want: "unknown_option"},
		{name: "unknown dynhost field", yaml: "dynhost:\n  timeout: 1s\n" + validSubdomain, want: "timeout"},
		{name: "unknown subdomain field", yaml: "subdomains:\n  - hostname: home.example.com\n    ttl: 60\n", want: "ttl"},
		{name: "multiple documents", yaml: validSubdomain + "---\n" + validSubdomain, want: "multiple YAML documents"},
		{name: "duplicate mapping key", yaml: "interval: 1m\ninterval: 2m\n" + validSubdomain, want: "already defined"},
		{name: "no subdomains", yaml: "interval: 1m\n", want: "at least one subdomain"},
		{name: "empty subdomains", yaml: "subdomains: []\n", want: "at least one subdomain"},
		{name: "missing hostname", yaml: "subdomains:\n  - families: [ipv4]\n", want: "hostname is required"},
		{name: "uppercase hostname", yaml: "subdomains:\n  - hostname: Home.Example.com\n", want: "must be lowercase"},
		{name: "hostname with scheme", yaml: "subdomains:\n  - hostname: https://home.example.com\n", want: "must not include a scheme"},
		{name: "hostname with wildcard", yaml: "subdomains:\n  - hostname: \"*.example.com\"\n", want: "wildcards"},
		{name: "hostname with whitespace", yaml: "subdomains:\n  - hostname: \"home example.com\"\n", want: "whitespace"},
		{name: "hostname single label", yaml: "subdomains:\n  - hostname: localhost\n", want: "fully qualified"},
		{name: "hostname empty label", yaml: "subdomains:\n  - hostname: home..example.com\n", want: "empty label"},
		{name: "hostname trailing double dot", yaml: "subdomains:\n  - hostname: home.example.com..\n", want: "empty label"},
		{name: "hostname leading hyphen", yaml: "subdomains:\n  - hostname: -home.example.com\n", want: "hyphen"},
		{name: "hostname trailing hyphen", yaml: "subdomains:\n  - hostname: home-.example.com\n", want: "hyphen"},
		{name: "hostname underscore", yaml: "subdomains:\n  - hostname: home_host.example.com\n", want: "only lowercase letters"},
		{name: "hostname numeric tld", yaml: "subdomains:\n  - hostname: 192.0.2.10\n", want: "containing a letter"},
		{name: "hostname label too long", yaml: "subdomains:\n  - hostname: " + strings.Repeat("a", 64) + ".example.com\n", want: "longer than 63"},
		{name: "duplicate hostname", yaml: "subdomains:\n  - hostname: home.example.com\n  - hostname: home.example.com.\n", want: "duplicate hostname"},
		{name: "empty families", yaml: "subdomains:\n  - hostname: home.example.com\n    families: []\n", want: "at least one of"},
		{name: "unsupported family", yaml: "subdomains:\n  - hostname: home.example.com\n    families: [ipv4, ipv5]\n", want: "unsupported family"},
		{name: "uppercase family", yaml: "subdomains:\n  - hostname: home.example.com\n    families: [IPv4]\n", want: "unsupported family"},
		{name: "duplicate family", yaml: "subdomains:\n  - hostname: home.example.com\n    families: [ipv4, ipv4]\n", want: "duplicate family"},
		{name: "threshold zero", yaml: "consensus_threshold: 0\n" + validSubdomain, want: "consensus_threshold"},
		{name: "threshold negative", yaml: "consensus_threshold: -1\n" + validSubdomain, want: "consensus_threshold"},
		{name: "interval zero", yaml: "interval: 0s\n" + validSubdomain, want: "interval must be greater than zero"},
		{name: "interval negative", yaml: "interval: -5m\n" + validSubdomain, want: "interval must be greater than zero"},
		{name: "interval invalid", yaml: "interval: soon\n" + validSubdomain, want: "invalid duration"},
		{name: "interval number", yaml: "interval: 5\n" + validSubdomain, want: "duration string"},
		{name: "timeout zero", yaml: "timeout: 0s\n" + validSubdomain, want: "timeout must be greater than zero"},
		{name: "timeout invalid", yaml: "timeout: 5\n" + validSubdomain, want: "duration string"},
		{name: "invalid log level", yaml: "log_level: trace\n" + validSubdomain, want: "invalid log level"},
		{name: "empty log level", yaml: "log_level: \"\"\n" + validSubdomain, want: "invalid log level"},
		{name: "service http", yaml: "ipv4_services:\n  - http://v4.example.test/ip\n" + validSubdomain, want: "must use https"},
		{name: "service relative", yaml: "ipv4_services:\n  - /ip\n" + validSubdomain, want: "absolute URL"},
		{name: "service empty", yaml: "ipv4_services:\n  - \"\"\n" + validSubdomain, want: "empty"},
		{name: "service with userinfo", yaml: "ipv4_services:\n  - https://user:pass@v4.example.test/ip\n" + validSubdomain, want: "embedded credentials"},
		{name: "service invalid", yaml: "ipv4_services:\n  - \"https://[::1\"\n" + validSubdomain, want: "invalid URL"},
		{name: "duplicate service", yaml: "ipv4_services:\n  - https://v4.example.test/ip\n  - https://v4.example.test/ip\n" + validSubdomain, want: "duplicate URL"},
		{name: "endpoint empty", yaml: "dynhost:\n  endpoint: \"\"\n" + validSubdomain, want: "endpoint URL is empty"},
		{name: "endpoint relative", yaml: "dynhost:\n  endpoint: /nic/update\n" + validSubdomain, want: "absolute URL"},
		{name: "endpoint ftp", yaml: "dynhost:\n  endpoint: ftp://dynhost.example.test/nic/update\n" + validSubdomain, want: "http or https"},
		{name: "endpoint userinfo", yaml: "dynhost:\n  endpoint: https://user:pass@dynhost.example.test/nic/update\n" + validSubdomain, want: "embedded credentials"},
		{name: "endpoint invalid", yaml: "dynhost:\n  endpoint: \"https://[::1\"\n" + validSubdomain, want: "invalid URL"},
		{name: "top-level username", yaml: "username: alice\n" + validSubdomain, want: "must not contain credentials"},
		{name: "top-level password", yaml: "password: s3cr3t-value\n" + validSubdomain, want: "must not contain credentials"},
		{name: "top-level credentials", yaml: "credentials:\n  username: alice\n  password: s3cr3t-value\n" + validSubdomain, want: "must not contain credentials"},
		{name: "api key", yaml: "api_key: s3cr3t-value\n" + validSubdomain, want: "must not contain credentials"},
		{name: "hyphenated api key", yaml: "api-key: s3cr3t-value\n" + validSubdomain, want: "must not contain credentials"},
		{name: "nested dynhost username", yaml: "dynhost:\n  username: alice\n" + validSubdomain, want: "must not contain credentials"},
		{name: "nested dynhost password", yaml: "dynhost:\n  endpoint: https://dynhost.example.test/nic/update\n  password: s3cr3t-value\n" + validSubdomain, want: "must not contain credentials"},
		{name: "nested subdomain token", yaml: "subdomains:\n  - hostname: home.example.com\n    token: s3cr3t-value\n", want: "must not contain credentials"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil {
				t.Fatal("Parse() error = nil, want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse() error = %q, want it to contain %q", err, tt.want)
			}
			if strings.Contains(tt.yaml, "s3cr3t-value") && strings.Contains(err.Error(), "s3cr3t-value") {
				t.Errorf("Parse() error leaked a credential value: %q", err)
			}
		})
	}
}

func TestParseRejectsCredentialValueLeak(t *testing.T) {
	_, err := Parse([]byte("username: alice\npassword: s3cr3t-value\nsubdomains:\n  - hostname: home.example.com\n"))
	if err == nil {
		t.Fatal("Parse() error = nil, want an error")
	}
	if strings.Contains(err.Error(), "s3cr3t-value") || strings.Contains(err.Error(), "alice") {
		t.Errorf("credential value leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "must not contain credentials") {
		t.Errorf("error = %v, want credential-specific message", err)
	}
}

func TestLoadFileErrors(t *testing.T) {
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "path is empty") {
		t.Errorf("Load(empty path) error = %v, want empty-path error", err)
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist.yml")
	if _, err := Load(missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("Load(missing) error = %v, want it to name %q", err, missing)
	}

	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("not: [valid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("Load(invalid) error = %v, want it to name %q", err, path)
	}
}

func TestLoadValidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	content := "timeout: 1s\nsubdomains:\n  - hostname: home.example.com\n    families: [ipv6]\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Timeout != time.Second {
		t.Errorf("Timeout = %s, want 1s", cfg.Timeout)
	}
	if len(cfg.Subdomains) != 1 || !cfg.Subdomains[0].Allows(FamilyIPv6) || cfg.Subdomains[0].Allows(FamilyIPv4) {
		t.Errorf("Subdomains = %+v, want one ipv6-only hostname", cfg.Subdomains)
	}
}

func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		input string
		want  slog.Level
		ok    bool
	}{
		{input: "debug", want: slog.LevelDebug, ok: true},
		{input: "info", want: slog.LevelInfo, ok: true},
		{input: "INFO", want: slog.LevelInfo, ok: true},
		{input: " warn ", want: slog.LevelWarn, ok: true},
		{input: "error", want: slog.LevelError, ok: true},
		{input: "", ok: false},
		{input: "trace", ok: false},
		{input: "warning", ok: false},
	}
	for _, tt := range tests {
		got, err := ParseLogLevel(tt.input)
		if tt.ok {
			if err != nil {
				t.Errorf("ParseLogLevel(%q) error = %v", tt.input, err)
				continue
			}
			if got != tt.want {
				t.Errorf("ParseLogLevel(%q) = %s, want %s", tt.input, got, tt.want)
			}
			continue
		}
		if err == nil {
			t.Errorf("ParseLogLevel(%q) error = nil, want an error", tt.input)
		}
	}
}

func TestSubdomainAllows(t *testing.T) {
	both := Subdomain{Hostname: "home.example.com", Families: []Family{FamilyIPv4, FamilyIPv6}}
	v4 := Subdomain{Hostname: "v4.example.com", Families: []Family{FamilyIPv4}}
	v6 := Subdomain{Hostname: "v6.example.com", Families: []Family{FamilyIPv6}}

	checks := []struct {
		name string
		sub  Subdomain
		fam  Family
		want bool
	}{
		{"both v4", both, FamilyIPv4, true},
		{"both v6", both, FamilyIPv6, true},
		{"v4 only v4", v4, FamilyIPv4, true},
		{"v4 only v6", v4, FamilyIPv6, false},
		{"v6 only v4", v6, FamilyIPv4, false},
		{"v6 only v6", v6, FamilyIPv6, true},
		{"unknown family", both, Family("ipv5"), false},
	}
	for _, tt := range checks {
		if got := tt.sub.Allows(tt.fam); got != tt.want {
			t.Errorf("%s: Allows(%q) = %v, want %v", tt.name, tt.fam, got, tt.want)
		}
	}
}

func TestServicesFor(t *testing.T) {
	cfg := &Config{
		IPv4Services: []string{"https://v4.example.test"},
		IPv6Services: []string{"https://v6.example.test"},
	}
	if got := cfg.ServicesFor(FamilyIPv4); len(got) != 1 || got[0] != "https://v4.example.test" {
		t.Errorf("ServicesFor(ipv4) = %v", got)
	}
	if got := cfg.ServicesFor(FamilyIPv6); len(got) != 1 || got[0] != "https://v6.example.test" {
		t.Errorf("ServicesFor(ipv6) = %v", got)
	}
	if got := cfg.ServicesFor(Family("other")); got != nil {
		t.Errorf("ServicesFor(other) = %v, want nil", got)
	}
}

func TestNormalizeHostname(t *testing.T) {
	valid := map[string]string{
		"home.example.com":               "home.example.com",
		"home.example.com.":              "home.example.com",
		"a-b.example.co":                 "a-b.example.co",
		"123.example.com":                "123.example.com",
		"xn--bcher-kva.example":          "xn--bcher-kva.example",
		strings.Repeat("a", 63) + ".com": strings.Repeat("a", 63) + ".com",
		strings.Repeat("a.", 63) + "com": strings.Repeat("a.", 63) + "com",
	}
	for input, want := range valid {
		got, err := normalizeHostname(input)
		if err != nil {
			t.Errorf("normalizeHostname(%q) error = %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("normalizeHostname(%q) = %q, want %q", input, got, want)
		}
	}

	invalid := []string{
		"",
		"com",
		"home.example.com..",
		"home..example.com",
		".home.example.com",
		"Home.example.com",
		"home.Example.com",
		"https://home.example.com",
		"home.example.com/path",
		"*.example.com",
		"home_example.com",
		"-home.example.com",
		"home-.example.com",
		"home.example.123",
		"home example.com",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 127) + "com",
	}
	for _, input := range invalid {
		if got, err := normalizeHostname(input); err == nil {
			t.Errorf("normalizeHostname(%q) = %q, error = nil, want an error", input, got)
		}
	}
}

func mustParse(t *testing.T, yaml string) *Config {
	t.Helper()
	cfg, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("Parse() error = %v\ninput:\n%s", err, yaml)
	}
	return cfg
}
