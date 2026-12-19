package ipdetect

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostinoo/ovh-dyndns-manager/internal/config"
)

func TestExtractIP(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		family config.Family
		want   string
		ok     bool
	}{
		{name: "plain ipv4", body: "203.0.113.5", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "plain ipv4 with whitespace", body: " \t203.0.113.5\r\n", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "plain ipv4 with bom", body: "\ufeff203.0.113.5\n", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "json ipv4", body: `{"ip":"203.0.113.5","country":"US"}`, family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "json ipv4 spaces", body: "{\n  \"origin\": \"203.0.113.5\"\n}\n", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "html text ipv4", body: "<html><body>Current IP: 203.0.113.5</body></html>", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "sentence trailing period ipv4", body: "Your IP address is 203.0.113.5.", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "key value ipv4", body: "ip=198.51.100.7&country=FR", family: config.FamilyIPv4, want: "198.51.100.7", ok: true},
		{name: "first of several ipv4", body: "203.0.113.5 198.51.100.7", family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "json string ipv4", body: `"203.0.113.5"`, family: config.FamilyIPv4, want: "203.0.113.5", ok: true},
		{name: "ipv6 is wrong family for ipv4", body: "2001:db8::1", family: config.FamilyIPv4, ok: false},
		{name: "json ipv6 is wrong family for ipv4", body: `{"ip":"2001:db8::1"}`, family: config.FamilyIPv4, ok: false},
		{name: "garbage", body: "not an ip address", family: config.FamilyIPv4, ok: false},
		{name: "out of range ipv4", body: "203.0.113.999", family: config.FamilyIPv4, ok: false},
		{name: "empty", body: "", family: config.FamilyIPv4, ok: false},
		{name: "whitespace only", body: " \n\t", family: config.FamilyIPv4, ok: false},

		{name: "plain ipv6", body: "2001:db8::1", family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "plain ipv6 with whitespace", body: " 2001:db8::1\n", family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "full ipv6 canonicalized", body: "2001:0DB8:0000:0000:0000:0000:0000:0001", family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "json ipv6", body: `{"ip":"2001:db8::1","country":"FR"}`, family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "sentence trailing period ipv6", body: "Your IPv6 address is 2001:db8::1.", family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "key value ipv6", body: "ip=2001:db8::1&country=FR", family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "first of several ipv6", body: "2001:db8::1 2001:db8::2", family: config.FamilyIPv6, want: "2001:db8::1", ok: true},
		{name: "ipv4 is wrong family for ipv6", body: "203.0.113.5", family: config.FamilyIPv6, ok: false},
		{name: "ipv4 mapped ipv6 is not ipv6", body: "::ffff:203.0.113.5", family: config.FamilyIPv6, ok: false},
		{name: "json ipv4 is wrong family for ipv6", body: `{"ip":"203.0.113.5"}`, family: config.FamilyIPv6, ok: false},
		{name: "malformed ipv6", body: "2001:db8:::1", family: config.FamilyIPv6, ok: false},
		{name: "garbage ipv6", body: "one two three", family: config.FamilyIPv6, ok: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := extractIP([]byte(tt.body), tt.family)
			if ok != tt.ok {
				t.Fatalf("extractIP(%q, %s) ok = %v, want %v (ip=%v)", tt.body, tt.family, ok, tt.ok, got)
			}
			if !tt.ok {
				return
			}
			if got.String() != tt.want {
				t.Errorf("extractIP(%q, %s) = %q, want %q", tt.body, tt.family, got.String(), tt.want)
			}
			if tt.family == config.FamilyIPv4 && got.To4() == nil {
				t.Errorf("IPv4 result %v has no 4-byte form", got)
			}
			if tt.family == config.FamilyIPv6 && got.To4() != nil {
				t.Errorf("IPv6 result %v is IPv4-mapped", got)
			}
		})
	}
}

func TestApplyConsensus(t *testing.T) {
	service := func(ip string) ServiceResult {
		if ip == "" {
			return ServiceResult{Service: "failed", Err: "boom"}
		}
		return ServiceResult{Service: ip, IP: net.ParseIP(ip)}
	}

	tests := []struct {
		name       string
		services   []ServiceResult
		threshold  int
		wantIP     string
		wantVotes  int
		wantReason string
	}{
		{
			name:      "unanimous",
			services:  []ServiceResult{service("203.0.113.1"), service("203.0.113.1"), service("203.0.113.1")},
			threshold: 2,
			wantIP:    "203.0.113.1",
			wantVotes: 3,
		},
		{
			name:      "majority above threshold",
			services:  []ServiceResult{service("203.0.113.1"), service("203.0.113.1"), service("203.0.113.2")},
			threshold: 2,
			wantIP:    "203.0.113.1",
			wantVotes: 2,
		},
		{
			name:       "below threshold",
			services:   []ServiceResult{service("203.0.113.1"), service("203.0.113.2"), service("203.0.113.3")},
			threshold:  2,
			wantVotes:  1,
			wantReason: "threshold",
		},
		{
			name:       "tie at threshold is ambiguous",
			services:   []ServiceResult{service("203.0.113.1"), service("203.0.113.1"), service("203.0.113.2"), service("203.0.113.2")},
			threshold:  2,
			wantVotes:  2,
			wantReason: "ambiguous",
		},
		{
			name:       "tie below threshold",
			services:   []ServiceResult{service("203.0.113.1"), service("203.0.113.2")},
			threshold:  2,
			wantVotes:  1,
			wantReason: "threshold",
		},
		{
			name:       "all services failed",
			services:   []ServiceResult{service(""), service("")},
			threshold:  1,
			wantVotes:  0,
			wantReason: "no valid IP addresses",
		},
		{
			name:      "failed services do not count against a valid winner",
			services:  []ServiceResult{service(""), service("203.0.113.1"), service("203.0.113.1"), service("")},
			threshold: 2,
			wantIP:    "203.0.113.1",
			wantVotes: 2,
		},
		{
			name:      "threshold one accepts a single vote",
			services:  []ServiceResult{service("203.0.113.1"), service("")},
			threshold: 1,
			wantVotes: 1,
			wantIP:    "203.0.113.1",
		},
		{
			name:       "threshold one still rejects a tie",
			services:   []ServiceResult{service("203.0.113.1"), service("203.0.113.2")},
			threshold:  1,
			wantVotes:  1,
			wantReason: "ambiguous",
		},
		{
			name:      "ipv6 canonical form is accepted",
			services:  []ServiceResult{service("2001:db8::1"), service("2001:db8::1")},
			threshold: 2,
			wantIP:    "2001:db8::1",
			wantVotes: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Result{
				Family:    config.FamilyIPv4,
				Threshold: tt.threshold,
				Services:  tt.services,
			}
			applyConsensus(&result)

			if result.Votes != tt.wantVotes {
				t.Errorf("Votes = %d, want %d", result.Votes, tt.wantVotes)
			}
			if tt.wantIP == "" {
				if result.IP != nil {
					t.Errorf("IP = %v, want nil", result.IP)
				}
				if result.Reason == "" {
					t.Error("Reason is empty, want an explanation for missing consensus")
				}
				if tt.wantReason != "" && !strings.Contains(result.Reason, tt.wantReason) {
					t.Errorf("Reason = %q, want it to contain %q", result.Reason, tt.wantReason)
				}
				return
			}
			if result.IP == nil {
				t.Fatalf("IP = nil, want %s (reason: %s)", tt.wantIP, result.Reason)
			}
			if result.IP.String() != tt.wantIP {
				t.Errorf("IP = %q, want %q", result.IP.String(), tt.wantIP)
			}
			if result.Reason != "" {
				t.Errorf("Reason = %q, want empty on success", result.Reason)
			}
		})
	}
}

func TestDetectConsensusWithFakeHTTPServices(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4/a", "/v4/b":
			io.WriteString(w, "203.0.113.10\n")
		case "/v4/json":
			io.WriteString(w, `{"ip":"203.0.113.10"}`)
		case "/v4/wrong-family":
			io.WriteString(w, "2001:db8::1\n")
		case "/v4/garbage":
			io.WriteString(w, "no address here\n")
		case "/v4/error":
			http.Error(w, "upstream failure", http.StatusServiceUnavailable)
		case "/v6/a":
			io.WriteString(w, "2001:db8::10\n")
		case "/v6/b":
			io.WriteString(w, `{"ip":"2001:0db8:0000:0000:0000:0000:0000:0010"}`)
		case "/v6/wrong-family":
			io.WriteString(w, "203.0.113.10\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	detector, err := New(2*time.Second, 2, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	v4Services := []string{
		server.URL + "/v4/wrong-family",
		server.URL + "/v4/a",
		server.URL + "/v4/garbage",
		server.URL + "/v4/b",
		server.URL + "/v4/error",
		server.URL + "/v4/json",
	}
	result := detector.Detect(context.Background(), config.FamilyIPv4, v4Services)
	if !result.Accepted() {
		t.Fatalf("IPv4 result not accepted: %+v", result)
	}
	if result.IP.String() != "203.0.113.10" {
		t.Errorf("IPv4 = %q, want 203.0.113.10", result.IP.String())
	}
	if result.Votes != 3 {
		t.Errorf("IPv4 Votes = %d, want 3", result.Votes)
	}
	if result.Threshold != 2 {
		t.Errorf("IPv4 Threshold = %d, want 2", result.Threshold)
	}
	if len(result.Services) != len(v4Services) {
		t.Fatalf("IPv4 Services length = %d, want %d", len(result.Services), len(v4Services))
	}
	for i, serviceResult := range result.Services {
		if serviceResult.Service != v4Services[i] {
			t.Errorf("Services[%d].Service = %q, want %q", i, serviceResult.Service, v4Services[i])
		}
	}
	if result.Services[0].Err == "" || result.Services[2].Err == "" || result.Services[4].Err == "" {
		t.Errorf("failed services should carry an error: %+v", result.Services)
	}
	if result.Services[1].IP == nil || result.Services[3].IP == nil || result.Services[5].IP == nil {
		t.Errorf("successful services should carry an IP: %+v", result.Services)
	}

	v6Services := []string{
		server.URL + "/v6/a",
		server.URL + "/v6/wrong-family",
		server.URL + "/v6/b",
	}
	result = detector.Detect(context.Background(), config.FamilyIPv6, v6Services)
	if !result.Accepted() {
		t.Fatalf("IPv6 result not accepted: %+v", result)
	}
	if result.IP.String() != "2001:db8::10" {
		t.Errorf("IPv6 = %q, want 2001:db8::10", result.IP.String())
	}
	if result.Votes != 2 {
		t.Errorf("IPv6 Votes = %d, want 2", result.Votes)
	}
	if result.Services[1].Err == "" {
		t.Error("wrong-family IPv6 service should carry an error")
	}
}

func TestDetectNoConsensus(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			io.WriteString(w, "203.0.113.1\n")
		case "/b":
			io.WriteString(w, "203.0.113.2\n")
		case "/c":
			io.WriteString(w, "not an IP\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	detector, err := New(time.Second, 2, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	result := detector.Detect(context.Background(), config.FamilyIPv4, []string{
		server.URL + "/a",
		server.URL + "/b",
		server.URL + "/c",
	})
	if result.Accepted() {
		t.Fatalf("Detect() accepted %v without consensus", result.IP)
	}
	if result.Votes != 1 {
		t.Errorf("Votes = %d, want 1", result.Votes)
	}
	if !strings.Contains(result.Reason, "threshold") {
		t.Errorf("Reason = %q, want threshold explanation", result.Reason)
	}
	if len(result.Services) != 3 {
		t.Errorf("len(Services) = %d, want 3", len(result.Services))
	}
}

func TestDetectCountsDistinctServicesOnly(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "203.0.113.7\n")
	}))
	defer server.Close()

	detector, err := New(time.Second, 2, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	service := server.URL + "/ip"
	result := detector.Detect(context.Background(), config.FamilyIPv4, []string{service, service, service})
	if result.Accepted() {
		t.Fatal("duplicate service URLs were counted as distinct services")
	}
	if result.Votes != 1 {
		t.Errorf("Votes = %d, want 1", result.Votes)
	}
	if len(result.Services) != 1 {
		t.Errorf("len(Services) = %d, want 1 deduplicated service", len(result.Services))
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("HTTP hits = %d, want 1", got)
	}
}

func TestDetectZeroAndInvalidInputs(t *testing.T) {
	detector, err := New(time.Second, 2, nil)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	result := detector.Detect(context.Background(), config.FamilyIPv4, nil)
	if result.Accepted() || len(result.Services) != 0 {
		t.Errorf("Detect(nil services) = %+v, want no accepted IP and no services", result)
	}
	if !strings.Contains(result.Reason, "no detection services") {
		t.Errorf("Reason = %q, want no-services explanation", result.Reason)
	}

	result = detector.Detect(context.Background(), config.Family("ipv5"), []string{"https://example.test"})
	if result.Accepted() || len(result.Services) != 0 {
		t.Errorf("Detect(invalid family) = %+v, want no accepted IP and no services", result)
	}
	if !strings.Contains(result.Reason, "unsupported IP family") {
		t.Errorf("Reason = %q, want unsupported-family explanation", result.Reason)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(0, 1, nil); err == nil {
		t.Error("New(zero timeout) error = nil, want an error")
	}
	if _, err := New(time.Second, 0, nil); err == nil {
		t.Error("New(zero threshold) error = nil, want an error")
	}
	detector, err := New(time.Second, 2, nil)
	if err != nil {
		t.Fatalf("New(valid) error = %v", err)
	}
	if detector.client != http.DefaultClient {
		t.Error("New(nil client) did not select http.DefaultClient")
	}
}

func TestDetectBoundsResponseBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/address-beyond-limit":
			// The address starts after byte 1024 and must not be read.
			io.WriteString(w, strings.Repeat(" ", 2048))
			io.WriteString(w, "203.0.113.30\n")
		case "/address-within-limit":
			io.WriteString(w, "203.0.113.31\n")
			io.WriteString(w, strings.Repeat("x", 4096))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	detector, err := New(time.Second, 2, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	result := detector.Detect(context.Background(), config.FamilyIPv4, []string{
		server.URL + "/address-beyond-limit",
		server.URL + "/address-within-limit",
	})
	if result.Accepted() {
		t.Fatalf("Detect() accepted %v when only one bounded response contained an IP", result.IP)
	}
	if result.Votes != 1 {
		t.Errorf("Votes = %d, want 1", result.Votes)
	}
	if result.Services[0].Err == "" {
		t.Error("service with IP beyond the 1 KiB body limit should fail")
	}
	if result.Services[1].IP == nil || result.Services[1].IP.String() != "203.0.113.31" {
		t.Errorf("service with IP at the start of a large body = %+v, want 203.0.113.31", result.Services[1])
	}
}

func TestDetectAppliesPerRequestTimeout(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hang":
			<-r.Context().Done()
		case "/good":
			io.WriteString(w, "203.0.113.20\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	detector, err := New(60*time.Millisecond, 2, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	started := time.Now()
	result := detector.Detect(context.Background(), config.FamilyIPv4, []string{
		server.URL + "/hang",
		server.URL + "/good",
	})
	elapsed := time.Since(started)

	if elapsed > 2*time.Second {
		t.Errorf("Detect() took %s; per-request timeout of 60ms was not applied", elapsed)
	}
	if result.Accepted() {
		t.Fatalf("Detect() accepted %v; the hanging service should not contribute a vote", result.IP)
	}
	if result.Votes != 1 {
		t.Errorf("Votes = %d, want 1", result.Votes)
	}
	if len(result.Services) != 2 {
		t.Fatalf("len(Services) = %d, want 2", len(result.Services))
	}
	if result.Services[0].Err == "" || result.Services[0].IP != nil {
		t.Errorf("hanging service = %+v, want an error and no IP", result.Services[0])
	}
	if result.Services[1].IP == nil || result.Services[1].IP.String() != "203.0.113.20" {
		t.Errorf("good service = %+v, want 203.0.113.20", result.Services[1])
	}
}

func TestDetectQueriesServicesConcurrently(t *testing.T) {
	const serviceCount = 3
	var arrived atomic.Int32
	release := make(chan struct{})
	var releaseOnce sync.Once

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == serviceCount {
			releaseOnce.Do(func() { close(release) })
		}
		select {
		case <-release:
			io.WriteString(w, "203.0.113.40\n")
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	detector, err := New(3*time.Second, 2, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// Each handler waits until all three requests have arrived. This can only
	// finish quickly if Detect queries the services concurrently.
	started := time.Now()
	result := detector.Detect(context.Background(), config.FamilyIPv4, []string{
		server.URL + "/a",
		server.URL + "/b",
		server.URL + "/c",
	})
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Detect() took %s; services were not queried concurrently (attempts=%d)", elapsed, arrived.Load())
	}
	if !result.Accepted() || result.IP.String() != "203.0.113.40" || result.Votes != 3 {
		t.Fatalf("Detect() = %+v, want 203.0.113.40 with 3 votes", result)
	}
}

func TestDetectHonorsParentContextCancellation(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
			io.WriteString(w, "203.0.113.50\n")
		}
	}))
	defer server.Close()

	detector, err := New(5*time.Second, 1, server.Client())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	started := time.Now()
	result := detector.Detect(ctx, config.FamilyIPv4, []string{server.URL + "/slow"})
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Detect() took %s after parent context cancellation", elapsed)
	}
	if result.Accepted() {
		t.Fatalf("Detect() accepted %v after cancellation", result.IP)
	}
	if len(result.Services) != 1 || result.Services[0].Err == "" {
		t.Errorf("Services = %+v, want one failed service", result.Services)
	}
}
