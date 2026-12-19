package runner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostinoo/ovh-dyndns-manager/internal/config"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/dynhost"
	"github.com/ghostinoo/ovh-dyndns-manager/internal/ipdetect"
)

type detectCall struct {
	family   config.Family
	services []string
}

type fakeDetector struct {
	mu      sync.Mutex
	calls   []detectCall
	results map[config.Family]ipdetect.Result
}

func newFakeDetector(results map[config.Family]ipdetect.Result) *fakeDetector {
	return &fakeDetector{results: results}
}

func (f *fakeDetector) Detect(_ context.Context, family config.Family, services []string) ipdetect.Result {
	f.mu.Lock()
	f.calls = append(f.calls, detectCall{family: family, services: append([]string(nil), services...)})
	f.mu.Unlock()

	result, ok := f.results[family]
	if !ok {
		return ipdetect.Result{Family: family, Threshold: 2, Reason: "no fake result"}
	}
	if result.Family == "" {
		result.Family = family
	}
	return result
}

func (f *fakeDetector) recordedCalls() []detectCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]detectCall(nil), f.calls...)
}

func (f *fakeDetector) callsFor(family config.Family) []detectCall {
	var calls []detectCall
	for _, call := range f.recordedCalls() {
		if call.family == family {
			calls = append(calls, call)
		}
	}
	return calls
}

type updateCall struct {
	hostname string
	ip       string
}

type fakeUpdater struct {
	mu    sync.Mutex
	calls []updateCall
	fn    func(ctx context.Context, hostname, ip string) (dynhost.Result, error)
}

func (f *fakeUpdater) Update(ctx context.Context, hostname, ip string) (dynhost.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, updateCall{hostname: hostname, ip: ip})
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(ctx, hostname, ip)
	}
	return goodUpdate(), nil
}

func (f *fakeUpdater) recordedCalls() []updateCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]updateCall(nil), f.calls...)
}

func goodUpdate() dynhost.Result {
	return dynhost.Result{Status: dynhost.StatusGood, HTTPStatus: 200, Attempts: 1}
}

func baseConfig() *config.Config {
	return &config.Config{
		Interval:           time.Minute,
		Timeout:            time.Second,
		ConsensusThreshold: 2,
		LogLevel:           "info",
		DynHost:            config.DynHost{Endpoint: config.DefaultDynHostEndpoint},
		IPv4Services:       []string{"https://v4a.example.test", "https://v4b.example.test"},
		IPv6Services:       []string{"https://v6a.example.test", "https://v6b.example.test"},
		Subdomains: []config.Subdomain{
			{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4, config.FamilyIPv6}},
		},
	}
}

func acceptedResult(family config.Family, ip string, votes int) ipdetect.Result {
	return ipdetect.Result{
		Family:    family,
		IP:        net.ParseIP(ip),
		Votes:     votes,
		Threshold: 2,
	}
}

func newBufferedLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return logger, &buf
}

func newTestRunner(t *testing.T, cfg *config.Config, detector IPDetector, updater Updater) (*Runner, *bytes.Buffer) {
	t.Helper()
	logger, buf := newBufferedLogger()
	r, err := New(cfg, detector, updater, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return r, buf
}

func TestNewValidation(t *testing.T) {
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := baseConfig()
	detector := newFakeDetector(nil)
	updater := &fakeUpdater{}

	tests := []struct {
		name     string
		cfg      *config.Config
		detector IPDetector
		updater  Updater
		want     string
	}{
		{name: "nil config", cfg: nil, detector: detector, updater: updater, want: "config is nil"},
		{
			name: "no subdomains",
			cfg: func() *config.Config {
				c := baseConfig()
				c.Subdomains = nil
				return c
			}(),
			detector: detector,
			updater:  updater,
			want:     "at least one subdomain",
		},
		{
			name: "zero interval",
			cfg: func() *config.Config {
				c := baseConfig()
				c.Interval = 0
				return c
			}(),
			detector: detector,
			updater:  updater,
			want:     "interval must be greater than zero",
		},
		{name: "nil detector", cfg: cfg, detector: nil, updater: updater, want: "IP detector is nil"},
		{name: "nil updater", cfg: cfg, detector: detector, updater: nil, want: "DynHost updater is nil"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.cfg, tt.detector, tt.updater, discard)
			if err == nil {
				t.Fatal("New() error = nil, want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("New() error = %q, want it to contain %q", err, tt.want)
			}
		})
	}

	runner, err := New(baseConfig(), detector, updater, nil)
	if err != nil {
		t.Fatalf("New(valid, nil logger) error = %v", err)
	}
	if runner.logger == nil {
		t.Error("runner.logger = nil, want slog.Default fallback")
	}
}

func TestCycleUpdatesEachAllowedFamily(t *testing.T) {
	cfg := baseConfig()
	cfg.Subdomains = []config.Subdomain{
		// Deliberately list ipv6 first: updates still run IPv4 before IPv6.
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv6, config.FamilyIPv4}},
		{Hostname: "v4only.example.com", Families: []config.Family{config.FamilyIPv4}},
		{Hostname: "v6only.example.com", Families: []config.Family{config.FamilyIPv6}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
		config.FamilyIPv6: acceptedResult(config.FamilyIPv6, "2001:db8::10", 2),
	})
	updater := &fakeUpdater{}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Fatal != nil {
		t.Fatalf("Cycle() Fatal = %v, want nil", result.Fatal)
	}
	if result.Succeeded != 4 || result.Failed != 0 {
		t.Errorf("Cycle() succeeded/failed = %d/%d, want 4/0", result.Succeeded, result.Failed)
	}
	if len(result.Updates) != 4 {
		t.Errorf("len(Updates) = %d, want 4", len(result.Updates))
	}
	if len(result.Detected) != 2 {
		t.Errorf("len(Detected) = %d, want 2", len(result.Detected))
	}

	wantUpdates := []updateCall{
		{hostname: "home.example.com", ip: "203.0.113.10"},
		{hostname: "home.example.com", ip: "2001:db8::10"},
		{hostname: "v4only.example.com", ip: "203.0.113.10"},
		{hostname: "v6only.example.com", ip: "2001:db8::10"},
	}
	gotUpdates := updater.recordedCalls()
	if len(gotUpdates) != len(wantUpdates) {
		t.Fatalf("Update calls = %+v, want %+v", gotUpdates, wantUpdates)
	}
	for i, want := range wantUpdates {
		if gotUpdates[i] != want {
			t.Errorf("Update calls[%d] = %+v, want %+v", i, gotUpdates[i], want)
		}
	}

	for _, family := range config.AllFamilies() {
		calls := detector.callsFor(family)
		if len(calls) != 1 {
			t.Fatalf("Detect(%s) calls = %d, want 1", family, len(calls))
		}
		if got, want := calls[0].services, cfg.ServicesFor(family); !equalStrings(got, want) {
			t.Errorf("Detect(%s) services = %v, want %v", family, got, want)
		}
	}

	logText := logs.String()
	for _, want := range []string{
		"update cycle started",
		"public IP detected with consensus",
		"updating DynHost record",
		"DynHost record updated",
		"update cycle completed",
		"family=ipv4",
		"family=ipv6",
		"ip=203.0.113.10",
		"ip=2001:db8::10",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("logs do not contain %q\nlogs:\n%s", want, logText)
		}
	}
}

func TestCycleLogsNoChangeAsSuccess(t *testing.T) {
	cfg := baseConfig()
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
	})
	updater := &fakeUpdater{
		fn: func(context.Context, string, string) (dynhost.Result, error) {
			return dynhost.Result{Status: dynhost.StatusNoChange, HTTPStatus: 200, Attempts: 1}, nil
		},
	}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Succeeded != 1 || result.Failed != 0 || result.Fatal != nil {
		t.Errorf("Cycle() = %+v, want one success and no failure", result)
	}
	if !strings.Contains(logs.String(), "DynHost record already up to date") {
		t.Errorf("logs do not mark nochg as already up to date:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "status=nochg") {
		t.Errorf("logs do not include status=nochg:\n%s", logs.String())
	}
}

func TestCycleSkipsFamilyWithNoServices(t *testing.T) {
	cfg := baseConfig()
	cfg.IPv6Services = nil
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
		config.FamilyIPv6: acceptedResult(config.FamilyIPv6, "2001:db8::10", 2),
	})
	updater := &fakeUpdater{}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Fatal != nil || result.Failed != 0 || result.Succeeded != 1 {
		t.Errorf("Cycle() = %+v, want one success, no failure, no fatal error", result)
	}
	if got := detector.callsFor(config.FamilyIPv6); len(got) != 0 {
		t.Errorf("Detect(ipv6) was called %d times although no services are configured", len(got))
	}
	if got := detector.callsFor(config.FamilyIPv4); len(got) != 1 {
		t.Errorf("Detect(ipv4) calls = %d, want 1", len(got))
	}
	gotUpdates := updater.recordedCalls()
	if len(gotUpdates) != 1 || gotUpdates[0].hostname != "home.example.com" || gotUpdates[0].ip != "203.0.113.10" {
		t.Errorf("Update calls = %+v, want only home.example.com with IPv4", gotUpdates)
	}
	if _, detected := result.Detected[config.FamilyIPv6]; detected {
		t.Error("Detected contains ipv6 although detection was skipped")
	}

	logText := logs.String()
	for _, want := range []string{
		`level=WARN`,
		"skipping IP family",
		"family=ipv6",
		"subdomains=[home.example.com]",
		"update cycle completed",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("logs do not contain %q\nlogs:\n%s", want, logText)
		}
	}
}

func TestCycleWithAllFamiliesMissingServicesCompletesWithoutUpdates(t *testing.T) {
	cfg := baseConfig()
	cfg.IPv4Services = nil
	cfg.IPv6Services = nil
	detector := newFakeDetector(nil)
	updater := &fakeUpdater{}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Fatal != nil || result.Failed != 0 || result.Succeeded != 0 {
		t.Errorf("Cycle() = %+v, want no updates, no failure, no fatal error", result)
	}
	if len(detector.recordedCalls()) != 0 {
		t.Errorf("Detect was called %d times, want 0", len(detector.recordedCalls()))
	}
	if len(updater.recordedCalls()) != 0 {
		t.Errorf("Update was called %d times, want 0", len(updater.recordedCalls()))
	}
	if len(result.Detected) != 0 {
		t.Errorf("len(Detected) = %d, want 0", len(result.Detected))
	}
	// Two requested families have no services, so both warnings must appear.
	logText := logs.String()
	if strings.Count(logText, "skipping IP family") != 2 {
		t.Errorf("want two skipped-family warnings, logs:\n%s", logText)
	}
	if !strings.Contains(logText, "update cycle completed") {
		t.Errorf("logs do not contain cycle completion:\n%s", logText)
	}
}

func TestCycleDetectionFailureDoesNotBlockOtherFamily(t *testing.T) {
	cfg := baseConfig()
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: {
			Family:    config.FamilyIPv4,
			Votes:     1,
			Threshold: 2,
			Reason:    "consensus threshold not met: highest vote count is 1, need 2",
			Services: []ipdetect.ServiceResult{
				{Service: "https://v4a.example.test", IP: net.ParseIP("203.0.113.1")},
				{Service: "https://v4b.example.test", Err: "unexpected HTTP status 503"},
				{Service: "https://v4c.example.test", Err: "no valid ipv4 address in response"},
			},
		},
		config.FamilyIPv6: acceptedResult(config.FamilyIPv6, "2001:db8::20", 2),
	})
	updater := &fakeUpdater{}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Fatal != nil || result.Failed != 0 || result.Succeeded != 1 {
		t.Errorf("Cycle() = %+v, want one IPv6 success and no fatal error", result)
	}
	if len(detector.callsFor(config.FamilyIPv4)) != 1 || len(detector.callsFor(config.FamilyIPv6)) != 1 {
		t.Errorf("expected both families to be detected independently, calls = %+v", detector.recordedCalls())
	}
	gotUpdates := updater.recordedCalls()
	if len(gotUpdates) != 1 || gotUpdates[0].ip != "2001:db8::20" {
		t.Errorf("Update calls = %+v, want only the accepted IPv6 address", gotUpdates)
	}
	if detected := result.Detected[config.FamilyIPv4]; detected.IP != nil {
		t.Errorf("ipv4 detection = %+v, want no accepted IP", detected)
	}

	logText := logs.String()
	for _, want := range []string{
		"level=WARN",
		"public IP detection failed",
		"family=ipv4",
		"https://v4a.example.test => 203.0.113.1",
		"https://v4b.example.test => error: unexpected HTTP status 503",
		"https://v4c.example.test => error: no valid ipv4 address in response",
		"update cycle completed",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("logs do not contain %q\nlogs:\n%s", want, logText)
		}
	}
}

func TestCycleNoConsensusSkipsAllUpdates(t *testing.T) {
	cfg := baseConfig()
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: {Family: config.FamilyIPv4, Votes: 1, Threshold: 2, Reason: "consensus threshold not met"},
		config.FamilyIPv6: {Family: config.FamilyIPv6, Votes: 0, Threshold: 2, Reason: "no valid IP addresses were returned"},
	})
	updater := &fakeUpdater{}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Fatal != nil || result.Failed != 0 || result.Succeeded != 0 {
		t.Errorf("Cycle() = %+v, want no updates and no fatal error", result)
	}
	if len(updater.recordedCalls()) != 0 {
		t.Errorf("Update calls = %+v, want none without consensus", updater.recordedCalls())
	}
	if !strings.Contains(logs.String(), "no valid IP addresses were returned") {
		t.Errorf("logs do not contain the fake no-valid-IP reason:\n%s", logs.String())
	}
}

func TestCycleFatalDynHostErrors(t *testing.T) {
	tests := []struct {
		name       string
		status     dynhost.Status
		err        error
		wantLog    string
		wantStatus string
	}{
		{
			name:       "badauth",
			status:     dynhost.StatusBadAuth,
			err:        dynhost.ErrAuthentication,
			wantLog:    "DynHost authentication failed",
			wantStatus: "status=badauth",
		},
		{
			name:       "abuse",
			status:     dynhost.StatusAbuse,
			err:        dynhost.ErrAbuse,
			wantLog:    "blocked for abuse",
			wantStatus: "status=abuse",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseConfig()
			cfg.Subdomains = []config.Subdomain{
				{Hostname: "first.example.com", Families: []config.Family{config.FamilyIPv4}},
				{Hostname: "second.example.com", Families: []config.Family{config.FamilyIPv4}},
			}
			detector := newFakeDetector(map[config.Family]ipdetect.Result{
				config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
			})
			updater := &fakeUpdater{
				fn: func(context.Context, string, string) (dynhost.Result, error) {
					return dynhost.Result{Status: tt.status, HTTPStatus: 200, Attempts: 1}, tt.err
				},
			}
			runner, logs := newTestRunner(t, cfg, detector, updater)

			result := runner.Cycle(context.Background())

			if !errors.Is(result.Fatal, tt.err) {
				t.Fatalf("Cycle() Fatal = %v, want errors.Is(_, %v)", result.Fatal, tt.err)
			}
			if result.Failed != 1 || result.Succeeded != 0 {
				t.Errorf("Cycle() succeeded/failed = %d/%d, want 0/1", result.Succeeded, result.Failed)
			}
			gotUpdates := updater.recordedCalls()
			if len(gotUpdates) != 1 || gotUpdates[0].hostname != "first.example.com" {
				t.Errorf("Update calls = %+v, want the loop to stop after the first fatal failure", gotUpdates)
			}
			logText := logs.String()
			for _, want := range []string{
				tt.wantLog,
				tt.wantStatus,
				"hostname=first.example.com",
				"update cycle stopped by a fatal DynHost error",
			} {
				if !strings.Contains(logText, want) {
					t.Errorf("logs do not contain %q\nlogs:\n%s", want, logText)
				}
			}
			if strings.Contains(logText, "hostname=second.example.com") {
				t.Errorf("logs show a request for second.example.com after a fatal error:\n%s", logText)
			}
		})
	}
}

func TestCycleStopsAfterSecondUpdateGetsBadAuth(t *testing.T) {
	cfg := baseConfig()
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4, config.FamilyIPv6}},
		{Hostname: "v4only.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
		config.FamilyIPv6: acceptedResult(config.FamilyIPv6, "2001:db8::10", 2),
	})
	updater := &fakeUpdater{}
	updater.fn = func(_ context.Context, hostname, ip string) (dynhost.Result, error) {
		if hostname == "home.example.com" && ip == "203.0.113.10" {
			return goodUpdate(), nil
		}
		return dynhost.Result{Status: dynhost.StatusBadAuth, HTTPStatus: 200, Attempts: 1}, dynhost.ErrAuthentication
	}
	runner, _ := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if !errors.Is(result.Fatal, dynhost.ErrAuthentication) {
		t.Fatalf("Cycle() Fatal = %v, want ErrAuthentication", result.Fatal)
	}
	if result.Succeeded != 1 || result.Failed != 1 {
		t.Errorf("Cycle() succeeded/failed = %d/%d, want 1/1", result.Succeeded, result.Failed)
	}
	gotUpdates := updater.recordedCalls()
	if len(gotUpdates) != 2 {
		t.Fatalf("Update calls = %+v, want exactly 2 before stopping", gotUpdates)
	}
	for _, call := range gotUpdates {
		if call.hostname == "v4only.example.com" {
			t.Errorf("v4only.example.com was updated after badauth: %+v", gotUpdates)
		}
	}
}

func TestCycleNonFatalFailuresContinueRemainingUpdates(t *testing.T) {
	cfg := baseConfig()
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "a.example.com", Families: []config.Family{config.FamilyIPv4}},
		{Hostname: "b.example.com", Families: []config.Family{config.FamilyIPv4}},
		{Hostname: "c.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
	})
	updater := &fakeUpdater{
		fn: func(_ context.Context, hostname, _ string) (dynhost.Result, error) {
			switch hostname {
			case "a.example.com":
				return dynhost.Result{Status: dynhost.StatusNoHost, HTTPStatus: 200, Attempts: 1}, dynhost.ErrHostname
			case "c.example.com":
				return dynhost.Result{Status: dynhost.StatusTransient, HTTPStatus: 503, Attempts: 3}, dynhost.ErrTransient
			default:
				return goodUpdate(), nil
			}
		},
	}
	runner, logs := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Fatal != nil {
		t.Fatalf("Cycle() Fatal = %v, want nil for non-fatal errors", result.Fatal)
	}
	if result.Succeeded != 1 || result.Failed != 2 {
		t.Errorf("Cycle() succeeded/failed = %d/%d, want 1/2", result.Succeeded, result.Failed)
	}
	gotUpdates := updater.recordedCalls()
	wantHosts := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(gotUpdates) != len(wantHosts) {
		t.Fatalf("Update calls = %+v, want %v", gotUpdates, wantHosts)
	}
	for i, want := range wantHosts {
		if gotUpdates[i].hostname != want {
			t.Errorf("Update calls[%d].hostname = %q, want %q", i, gotUpdates[i].hostname, want)
		}
	}
	if len(result.Updates) != 3 {
		t.Fatalf("len(Updates) = %d, want 3", len(result.Updates))
	}
	if !errors.Is(result.Updates[0].Err, dynhost.ErrHostname) {
		t.Errorf("Updates[0].Err = %v, want ErrHostname", result.Updates[0].Err)
	}
	if result.Updates[1].Err != nil {
		t.Errorf("Updates[1].Err = %v, want nil", result.Updates[1].Err)
	}
	if !errors.Is(result.Updates[2].Err, dynhost.ErrTransient) {
		t.Errorf("Updates[2].Err = %v, want ErrTransient", result.Updates[2].Err)
	}

	logText := logs.String()
	for _, want := range []string{
		"DynHost hostname is not associated with the configured credentials",
		"hostname=a.example.com",
		"status=nohost",
		"DynHost update failed after retries",
		"hostname=c.example.com",
		"status=transient",
		"attempts=3",
		"http_status=503",
		"DynHost record updated",
		"hostname=b.example.com",
		"update cycle completed",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("logs do not contain %q\nlogs:\n%s", want, logText)
		}
	}
}

func TestCycleTreatsSuccessStatusWithoutErrorAsUnexpected(t *testing.T) {
	cfg := baseConfig()
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
	})
	updater := &fakeUpdater{
		fn: func(context.Context, string, string) (dynhost.Result, error) {
			return dynhost.Result{Status: dynhost.StatusNoHost, HTTPStatus: 200, Attempts: 1}, nil
		},
	}
	runner, _ := newTestRunner(t, cfg, detector, updater)

	result := runner.Cycle(context.Background())

	if result.Failed != 1 || result.Succeeded != 0 || result.Fatal != nil {
		t.Errorf("Cycle() = %+v, want one non-fatal failure", result)
	}
	if len(result.Updates) != 1 || !errors.Is(result.Updates[0].Err, dynhost.ErrUnexpected) {
		t.Errorf("Updates = %+v, want an ErrUnexpected failure", result.Updates)
	}
}

func TestCycleCanceledContextDoesNothing(t *testing.T) {
	cfg := baseConfig()
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
		config.FamilyIPv6: acceptedResult(config.FamilyIPv6, "2001:db8::10", 2),
	})
	updater := &fakeUpdater{}
	runner, _ := newTestRunner(t, cfg, detector, updater)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := runner.Cycle(ctx)

	if !errors.Is(result.Fatal, context.Canceled) {
		t.Fatalf("Cycle() Fatal = %v, want context.Canceled", result.Fatal)
	}
	if len(detector.recordedCalls()) != 0 || len(updater.recordedCalls()) != 0 {
		t.Errorf("Cycle() made network calls after cancellation: detect=%d update=%d", len(detector.recordedCalls()), len(updater.recordedCalls()))
	}
}

func TestRunPerformsImmediateAndPeriodicCycles(t *testing.T) {
	cfg := baseConfig()
	cfg.Interval = 20 * time.Millisecond
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
	})

	updateSignals := make(chan struct{}, 100)
	updater := &fakeUpdater{
		fn: func(context.Context, string, string) (dynhost.Result, error) {
			updateSignals <- struct{}{}
			return goodUpdate(), nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner, err := New(cfg, detector, updater, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	started := time.Now()
	go func() {
		errCh <- runner.Run(ctx)
	}()

	select {
	case <-updateSignals:
		if elapsed := time.Since(started); elapsed > time.Second {
			t.Errorf("first cycle started after %s, want it immediately", elapsed)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Run() did not perform the first cycle immediately")
	}

	select {
	case <-updateSignals:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Run() did not perform a second cycle from the ticker")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("Run() error = %v, want nil after context cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not stop promptly after context cancellation")
	}
}

func TestRunStopsOnFatalDynHostError(t *testing.T) {
	cfg := baseConfig()
	cfg.Interval = time.Hour
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
	})
	updater := &fakeUpdater{
		fn: func(context.Context, string, string) (dynhost.Result, error) {
			return dynhost.Result{Status: dynhost.StatusBadAuth, HTTPStatus: 200, Attempts: 1}, dynhost.ErrAuthentication
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner, err := New(cfg, detector, updater, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runner.Run(ctx)
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, dynhost.ErrAuthentication) {
			t.Errorf("Run() error = %v, want ErrAuthentication", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Run() did not stop on a fatal DynHost error")
	}
	if got := len(updater.recordedCalls()); got != 1 {
		t.Errorf("Update calls = %d, want 1", got)
	}
}

func TestRunContinuesAfterNonFatalFailure(t *testing.T) {
	cfg := baseConfig()
	cfg.Interval = 15 * time.Millisecond
	cfg.Subdomains = []config.Subdomain{
		{Hostname: "home.example.com", Families: []config.Family{config.FamilyIPv4}},
	}
	detector := newFakeDetector(map[config.Family]ipdetect.Result{
		config.FamilyIPv4: acceptedResult(config.FamilyIPv4, "203.0.113.10", 2),
	})

	updateSignals := make(chan struct{}, 100)
	updater := &fakeUpdater{
		fn: func(context.Context, string, string) (dynhost.Result, error) {
			updateSignals <- struct{}{}
			return dynhost.Result{Status: dynhost.StatusTransient, HTTPStatus: 503, Attempts: 3}, dynhost.ErrTransient
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner, err := New(cfg, detector, updater, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runner.Run(ctx)
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-updateSignals:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("Run() did not perform cycle %d after a non-fatal failure", i+1)
		}
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("Run() error = %v, want nil after cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not stop after cancellation")
	}
}

func TestFormatServiceResults(t *testing.T) {
	if got := formatServiceResults(nil); got != "no services queried" {
		t.Errorf("formatServiceResults(nil) = %q", got)
	}
	services := []ipdetect.ServiceResult{
		{Service: "https://a.example.test", IP: net.ParseIP("203.0.113.1")},
		{Service: "https://b.example.test", Err: "HTTP status 500"},
		{Service: "https://c.example.test"},
	}
	want := "https://a.example.test => 203.0.113.1; https://b.example.test => error: HTTP status 500; https://c.example.test => no result"
	if got := formatServiceResults(services); got != want {
		t.Errorf("formatServiceResults() = %q, want %q", got, want)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
