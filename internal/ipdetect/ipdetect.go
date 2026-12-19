// Package ipdetect discovers the host's public IPv4 and IPv6 addresses from
// configurable HTTPS services and accepts an address only when enough distinct
// services agree on it.
package ipdetect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ghostinoo/ovh-dyndns-manager/internal/config"
)

// maxResponseBytes bounds how much of an IP service response is read.
const maxResponseBytes = 1024

// Detector queries IP services and applies a consensus threshold.
type Detector struct {
	timeout   time.Duration
	threshold int
	client    *http.Client
}

// ServiceResult is the outcome of querying one IP detection service.
type ServiceResult struct {
	Service string
	IP      net.IP
	Err     string
}

// Result is the outcome of detecting one address family.
type Result struct {
	Family    config.Family
	IP        net.IP
	Votes     int
	Threshold int
	Services  []ServiceResult
	Reason    string
}

// Accepted reports whether consensus produced an address.
func (r Result) Accepted() bool {
	return r.IP != nil
}

// New creates a Detector. timeout applies to each individual service request.
// If client is nil, http.DefaultClient is used.
func New(timeout time.Duration, threshold int, client *http.Client) (*Detector, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("ipdetect: timeout must be greater than zero (got %s)", timeout)
	}
	if threshold < 1 {
		return nil, fmt.Errorf("ipdetect: consensus threshold must be at least 1 (got %d)", threshold)
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &Detector{
		timeout:   timeout,
		threshold: threshold,
		client:    client,
	}, nil
}

// Detect queries all services concurrently and returns the consensus result.
// A service that times out, fails, or returns an invalid address for the
// requested family is ignored; it never blocks the other services or the other
// address family.
func (d *Detector) Detect(ctx context.Context, family config.Family, services []string) Result {
	result := Result{
		Family:    family,
		Threshold: d.threshold,
	}
	if !family.Valid() {
		result.Reason = fmt.Sprintf("unsupported IP family %q", family)
		return result
	}

	services = uniqueStrings(services)
	if len(services) == 0 {
		result.Reason = "no detection services configured"
		return result
	}

	serviceResults := make([]ServiceResult, len(services))
	var wg sync.WaitGroup
	wg.Add(len(services))
	for i, service := range services {
		go func() {
			defer wg.Done()

			ip, err := d.query(ctx, family, service)
			serviceResult := ServiceResult{Service: service}
			if err != nil {
				serviceResult.Err = err.Error()
			} else {
				serviceResult.IP = ip
			}
			serviceResults[i] = serviceResult
		}()
	}
	wg.Wait()

	result.Services = serviceResults
	applyConsensus(&result)
	return result
}

func (d *Detector) query(ctx context.Context, family config.Family, service string) (net.IP, error) {
	reqCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, service, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", stripURLError(err))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", stripURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", stripURLError(err))
	}

	ip, ok := extractIP(body, family)
	if !ok {
		return nil, fmt.Errorf("no valid %s address in response", family)
	}
	return ip, nil
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

// stripURLError drops the *url.Error wrapper, whose URL field can contain an
// API token in a query string. The service URL is logged separately.
func stripURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

func extractIP(body []byte, family config.Family) (net.IP, bool) {
	text := strings.TrimSpace(string(body))
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, false
	}

	if ip, ok := parseCandidate(text, family); ok {
		return ip, true
	}

	tokens := strings.FieldsFunc(text, func(r rune) bool {
		return !isIPTokenRune(r)
	})
	for _, token := range tokens {
		if ip, ok := parseCandidate(token, family); ok {
			return ip, true
		}
		// A sentence may end directly after the address ("203.0.113.5.").
		if trimmed := strings.TrimRight(token, "."); trimmed != token {
			if ip, ok := parseCandidate(trimmed, family); ok {
				return ip, true
			}
		}
	}
	return nil, false
}

func isIPTokenRune(r rune) bool {
	return (r >= '0' && r <= '9') ||
		(r >= 'a' && r <= 'f') ||
		(r >= 'A' && r <= 'F') ||
		r == ':' ||
		r == '.'
}

func parseCandidate(candidate string, family config.Family) (net.IP, bool) {
	ip := net.ParseIP(candidate)
	if ip == nil {
		return nil, false
	}
	return normalizeIP(ip, family)
}

func normalizeIP(ip net.IP, family config.Family) (net.IP, bool) {
	switch family {
	case config.FamilyIPv4:
		if v4 := ip.To4(); v4 != nil {
			return append(net.IP(nil), v4...), true
		}
	case config.FamilyIPv6:
		// IPv4-mapped IPv6 addresses are IPv4 addresses for this purpose.
		if ip.To4() != nil {
			return nil, false
		}
		if v6 := ip.To16(); v6 != nil {
			return append(net.IP(nil), v6...), true
		}
	}
	return nil, false
}

func applyConsensus(result *Result) {
	counts := make(map[string]int)
	ips := make(map[string]net.IP)
	for _, serviceResult := range result.Services {
		if serviceResult.IP == nil {
			continue
		}
		key := serviceResult.IP.String()
		counts[key]++
		ips[key] = serviceResult.IP
	}

	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	maxVotes := 0
	var winners []string
	for _, key := range keys {
		votes := counts[key]
		switch {
		case votes > maxVotes:
			maxVotes = votes
			winners = append(winners[:0], key)
		case votes == maxVotes:
			winners = append(winners, key)
		}
	}
	result.Votes = maxVotes

	switch {
	case maxVotes == 0:
		result.Reason = "no valid IP addresses were returned"
	case maxVotes < result.Threshold:
		result.Reason = fmt.Sprintf("consensus threshold not met: highest vote count is %d, need %d", maxVotes, result.Threshold)
	case len(winners) > 1:
		result.Reason = fmt.Sprintf("ambiguous consensus: %d addresses tied with %d votes each", len(winners), maxVotes)
	default:
		result.IP = ips[winners[0]]
		result.Reason = ""
	}
}
