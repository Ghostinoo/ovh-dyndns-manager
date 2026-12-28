// Package config loads and validates the single YAML configuration file used
// by dynhost. Credentials are deliberately not part of the configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Family identifies one IP address family.
type Family string

const (
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

const (
	// DefaultInterval is the update loop interval when interval is omitted.
	DefaultInterval = 5 * time.Minute
	// DefaultTimeout is the per-request IP service timeout when timeout is omitted.
	DefaultTimeout = 5 * time.Second
	// DefaultConsensusThreshold is the number of matching services required when
	// consensus_threshold is omitted.
	DefaultConsensusThreshold = 2
	// DefaultLogLevel is the log level when log_level is omitted.
	DefaultLogLevel = "info"
	// DefaultDynHostEndpoint is the OVH DynHost update endpoint.
	DefaultDynHostEndpoint = "https://dns.eu.ovhapis.com/nic/update"
)

// DynHost holds the settings for the DynHost HTTP client.
type DynHost struct {
	Endpoint string
}

// Subdomain is one DNS record to keep updated.
type Subdomain struct {
	Hostname string
	Families []Family
}

// Config is the validated, normalized configuration.
type Config struct {
	Interval           time.Duration
	Timeout            time.Duration
	ConsensusThreshold int
	LogLevel           string
	DynHost            DynHost
	IPv4Services       []string
	IPv6Services       []string
	Subdomains         []Subdomain
}

// AllFamilies returns the supported families in update order.
func AllFamilies() []Family {
	return []Family{FamilyIPv4, FamilyIPv6}
}

// Valid reports whether f is a supported IP family.
func (f Family) Valid() bool {
	return f == FamilyIPv4 || f == FamilyIPv6
}

// Allows reports whether the subdomain may be updated for family f.
func (s Subdomain) Allows(f Family) bool {
	for _, allowed := range s.Families {
		if allowed == f {
			return true
		}
	}
	return false
}

// ServicesFor returns the configured IP detection services for family f. An
// empty slice means detection for that family is disabled.
func (c *Config) ServicesFor(f Family) []string {
	switch f {
	case FamilyIPv4:
		return c.IPv4Services
	case FamilyIPv6:
		return c.IPv6Services
	default:
		return nil
	}
}

// ParseLogLevel converts a configured log level name into a slog level.
func ParseLogLevel(value string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q: must be one of debug, info, warn, error", value)
	}
}

// Load reads, parses, and validates the YAML file at path.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config file path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config file %q: %w", path, err)
	}
	return cfg, nil
}

// Parse parses and validates YAML configuration bytes.
func Parse(data []byte) (*Config, error) {
	// Inspect the YAML tree first so credential-like keys get a specific error
	// instead of only the generic unknown-field error from strict decoding.
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	if err := rejectCredentialKeys(&root, make(map[*yaml.Node]bool)); err != nil {
		return nil, err
	}

	raw := rawConfig{
		Interval:           durationValue{value: DefaultInterval},
		Timeout:            durationValue{value: DefaultTimeout},
		ConsensusThreshold: DefaultConsensusThreshold,
		LogLevel:           DefaultLogLevel,
		DynHost:            rawDynHost{Endpoint: DefaultDynHostEndpoint},
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config file is empty")
		}
		return nil, fmt.Errorf("parse config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("parse config: multiple YAML documents are not supported")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	return build(raw)
}

type rawConfig struct {
	Interval           durationValue  `yaml:"interval"`
	Timeout            durationValue  `yaml:"timeout"`
	ConsensusThreshold int            `yaml:"consensus_threshold"`
	LogLevel           string         `yaml:"log_level"`
	DynHost            rawDynHost     `yaml:"dynhost"`
	IPv4Services       []string       `yaml:"ipv4_services"`
	IPv6Services       []string       `yaml:"ipv6_services"`
	Subdomains         []rawSubdomain `yaml:"subdomains"`
}

type rawDynHost struct {
	Endpoint string `yaml:"endpoint"`
}

type rawSubdomain struct {
	Hostname string    `yaml:"hostname"`
	Families *[]Family `yaml:"families"`
}

type durationValue struct {
	value time.Duration
}

func (d *durationValue) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return fmt.Errorf("must be a duration string such as %q or %q", "5s", "5m")
	}
	parsed, err := time.ParseDuration(node.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", node.Value, err)
	}
	d.value = parsed
	return nil
}

// credentialKeys are rejected anywhere in the YAML tree. Configuration must
// never contain credentials; they belong in Docker secret files.
var credentialKeys = map[string]struct{}{
	"api_key":         {},
	"apikey":          {},
	"application_key": {},
	"auth":            {},
	"authorization":   {},
	"consumer_key":    {},
	"credential":      {},
	"credentials":     {},
	"pass":            {},
	"passwd":          {},
	"password":        {},
	"secret":          {},
	"secrets":         {},
	"token":           {},
	"user":            {},
	"username":        {},
}

func rejectCredentialKeys(node *yaml.Node, seen map[*yaml.Node]bool) error {
	if node == nil || seen[node] {
		return nil
	}
	seen[node] = true

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if err := rejectCredentialKeys(child, seen); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind == yaml.ScalarNode {
				normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key.Value)), "-", "_")
				if _, forbidden := credentialKeys[normalized]; forbidden {
					return fmt.Errorf(
						"config must not contain credentials (found key %q): "+
							"provide the DynHost username and password through Docker secret files "+
							"(--dynhost-username-file and --dynhost-password-file)",
						key.Value,
					)
				}
			}
			if err := rejectCredentialKeys(value, seen); err != nil {
				return err
			}
		}
	case yaml.AliasNode:
		return rejectCredentialKeys(node.Alias, seen)
	}
	return nil
}

func build(raw rawConfig) (*Config, error) {
	cfg := &Config{
		Interval:           raw.Interval.value,
		Timeout:            raw.Timeout.value,
		ConsensusThreshold: raw.ConsensusThreshold,
		DynHost:            DynHost{Endpoint: strings.TrimSpace(raw.DynHost.Endpoint)},
	}

	if cfg.Interval <= 0 {
		return nil, fmt.Errorf("interval must be greater than zero (got %s)", cfg.Interval)
	}
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("timeout must be greater than zero (got %s)", cfg.Timeout)
	}
	if cfg.ConsensusThreshold < 1 {
		return nil, fmt.Errorf("consensus_threshold must be at least 1 (got %d)", cfg.ConsensusThreshold)
	}

	levelName := strings.ToLower(strings.TrimSpace(raw.LogLevel))
	if _, err := ParseLogLevel(levelName); err != nil {
		return nil, fmt.Errorf("log_level: %w", err)
	}
	cfg.LogLevel = levelName

	if err := validateEndpoint(cfg.DynHost.Endpoint); err != nil {
		return nil, fmt.Errorf("dynhost.endpoint: %w", err)
	}

	var err error
	if cfg.IPv4Services, err = validateServices(raw.IPv4Services, "ipv4_services"); err != nil {
		return nil, err
	}
	if cfg.IPv6Services, err = validateServices(raw.IPv6Services, "ipv6_services"); err != nil {
		return nil, err
	}

	if len(raw.Subdomains) == 0 {
		return nil, errors.New("at least one subdomain must be configured")
	}

	seenHostnames := make(map[string]struct{}, len(raw.Subdomains))
	for i, rs := range raw.Subdomains {
		hostname, err := normalizeHostname(rs.Hostname)
		if err != nil {
			return nil, fmt.Errorf("subdomains[%d]: %w", i, err)
		}
		if _, duplicate := seenHostnames[hostname]; duplicate {
			return nil, fmt.Errorf("subdomains[%d]: duplicate hostname %q", i, hostname)
		}
		seenHostnames[hostname] = struct{}{}

		families := []Family{FamilyIPv4, FamilyIPv6}
		if rs.Families != nil {
			if len(*rs.Families) == 0 {
				return nil, fmt.Errorf("subdomains[%d]: families must contain at least one of %q or %q", i, FamilyIPv4, FamilyIPv6)
			}
			families = make([]Family, 0, len(*rs.Families))
			seenFamilies := make(map[Family]struct{}, len(*rs.Families))
			for _, family := range *rs.Families {
				if !family.Valid() {
					return nil, fmt.Errorf("subdomains[%d]: unsupported family %q: must be %q or %q", i, family, FamilyIPv4, FamilyIPv6)
				}
				if _, duplicate := seenFamilies[family]; duplicate {
					return nil, fmt.Errorf("subdomains[%d]: duplicate family %q", i, family)
				}
				seenFamilies[family] = struct{}{}
				families = append(families, family)
			}
		}

		cfg.Subdomains = append(cfg.Subdomains, Subdomain{
			Hostname: hostname,
			Families: families,
		})
	}

	return cfg, nil
}

func validateServices(raw []string, field string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	services := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for i, item := range raw {
		service := strings.TrimSpace(item)
		if err := validateServiceURL(service); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", field, i, err)
		}
		if _, duplicate := seen[service]; duplicate {
			return nil, fmt.Errorf("%s[%d]: duplicate URL %q", field, i, service)
		}
		seen[service] = struct{}{}
		services = append(services, service)
	}
	return services, nil
}

func validateServiceURL(raw string) error {
	if raw == "" {
		return errors.New("service URL is empty")
	}
	u, err := parseURL(raw)
	if err != nil {
		return err
	}
	if !u.IsAbs() || u.Hostname() == "" {
		return errors.New("service URL must be an absolute URL with a host")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("service URL must use https (got scheme %q)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("service URL must not contain embedded credentials")
	}
	return nil
}

func validateEndpoint(raw string) error {
	if raw == "" {
		return errors.New("endpoint URL is empty")
	}
	u, err := parseURL(raw)
	if err != nil {
		return err
	}
	if !u.IsAbs() || u.Hostname() == "" {
		return errors.New("endpoint must be an absolute URL with a host")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("endpoint must use http or https (got scheme %q)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("endpoint must not contain embedded credentials")
	}
	return nil
}

// parseURL avoids echoing a raw URL from url.Parse errors: a malformed URL can
// still contain a password in its userinfo section.
func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, fmt.Errorf("invalid URL: %v", urlErr.Err)
		}
		return nil, errors.New("invalid URL")
	}
	return u, nil
}

func normalizeHostname(hostname string) (string, error) {
	if hostname == "" {
		return "", errors.New("hostname is required")
	}
	if strings.Contains(hostname, "://") {
		return "", fmt.Errorf("hostname %q must not include a scheme", hostname)
	}
	if strings.ContainsAny(hostname, " \t\r\n") {
		return "", fmt.Errorf("hostname %q must not contain whitespace", hostname)
	}
	if strings.Contains(hostname, "*") {
		return "", fmt.Errorf("hostname %q must not contain wildcards", hostname)
	}

	// Accept the optional root label (a single trailing dot) and store the
	// hostname in the form DynHost expects.
	host := strings.TrimSuffix(hostname, ".")
	if host == "" {
		return "", fmt.Errorf("hostname %q is not a valid fully qualified domain name", hostname)
	}
	if len(host) > 253 {
		return "", fmt.Errorf("hostname %q is longer than 253 characters", hostname)
	}
	if strings.ToLower(host) != host {
		return "", fmt.Errorf("hostname %q must be lowercase", hostname)
	}

	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("hostname %q must be a fully qualified domain name such as %q", hostname, "home.example.com")
	}
	for _, label := range labels {
		if label == "" {
			return "", fmt.Errorf("hostname %q contains an empty label", hostname)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("hostname %q contains a label longer than 63 characters", hostname)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", fmt.Errorf("hostname %q must contain only lowercase letters, digits, and hyphens", hostname)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("hostname %q must not have a label starting or ending with a hyphen", hostname)
		}
	}

	last := labels[len(labels)-1]
	hasLetter := false
	for i := 0; i < len(last); i++ {
		if last[i] >= 'a' && last[i] <= 'z' {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return "", fmt.Errorf("hostname %q must end in a domain label containing a letter", hostname)
	}

	return host, nil
}
