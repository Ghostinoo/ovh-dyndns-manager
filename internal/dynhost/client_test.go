package dynhost

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testUsername = "unit-test-user-XYZ"
	testPassword = "unit-test-pass-XYZ"
)

type sleepRecorder struct {
	delays []time.Duration
	fn     func(ctx context.Context, d time.Duration) error
}

func (s *sleepRecorder) sleep(ctx context.Context, d time.Duration) error {
	s.delays = append(s.delays, d)
	if s.fn != nil {
		return s.fn(ctx, d)
	}
	return nil
}

func assertNoCredentials(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	message := err.Error()
	if strings.Contains(message, testUsername) || strings.Contains(message, testPassword) {
		t.Errorf("error leaked credentials: %q", message)
	}
}

func testClient(t *testing.T, opts Options) *Client {
	t.Helper()
	if opts.Endpoint == "" {
		opts.Endpoint = "https://dynhost.example.test/nic/update"
	}
	if opts.Username == "" {
		opts.Username = testUsername
	}
	if opts.Password == "" {
		opts.Password = testPassword
	}
	client, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	return client
}

type capturedRequest struct {
	method  string
	path    string
	raw     string
	query   url.Values
	user    string
	pass    string
	hasAuth bool
}

func TestUpdateRequestFormat(t *testing.T) {
	captured := make(chan capturedRequest, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		captured <- capturedRequest{
			method:  r.Method,
			path:    r.URL.Path,
			raw:     r.URL.RawQuery,
			query:   r.URL.Query(),
			user:    user,
			pass:    pass,
			hasAuth: ok,
		}
		io.WriteString(w, "good 2001:db8::1\n")
	}))
	defer server.Close()

	client := testClient(t, Options{
		Endpoint:   server.URL + "/nic/update?keep=1&system=old",
		HTTPClient: server.Client(),
		Sleep:      (&sleepRecorder{}).sleep,
	})
	result, err := client.Update(context.Background(), "home.example.com", "2001:db8::1")
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if result.Status != StatusGood || result.HTTPStatus != http.StatusOK || result.Attempts != 1 {
		t.Errorf("Update() result = %+v, want status=good http=200 attempts=1", result)
	}

	got := <-captured
	if got.method != http.MethodGet {
		t.Errorf("method = %q, want GET", got.method)
	}
	if got.path != "/nic/update" {
		t.Errorf("path = %q, want /nic/update", got.path)
	}
	if got.query.Get("system") != "dyndns" {
		t.Errorf("system = %q, want dyndns", got.query.Get("system"))
	}
	if got.query.Get("hostname") != "home.example.com" {
		t.Errorf("hostname = %q, want home.example.com", got.query.Get("hostname"))
	}
	if got.query.Get("myip") != "2001:db8::1" {
		t.Errorf("myip = %q, want 2001:db8::1", got.query.Get("myip"))
	}
	if got.query.Get("keep") != "1" {
		t.Errorf("existing endpoint query parameter keep = %q, want 1 preserved", got.query.Get("keep"))
	}
	if !strings.Contains(got.raw, "myip=2001%3Adb8%3A%3A1") {
		t.Errorf("RawQuery = %q, want URL-encoded IPv6 myip", got.raw)
	}
	if !got.hasAuth || got.user != testUsername || got.pass != testPassword {
		t.Errorf("Basic Auth = (%q, %q, present=%v), want configured credentials", got.user, got.pass, got.hasAuth)
	}
	if strings.Contains(got.raw, "password") || strings.Contains(got.raw, "username") || strings.Contains(got.raw, testPassword) {
		t.Errorf("credentials leaked into query string: %q", got.raw)
	}
}

func TestUpdateResponseStatuses(t *testing.T) {
	tests := []struct {
		name       string
		httpStatus int
		body       string
		wantStatus Status
		wantErr    error
		wantError  string
	}{
		{
			name:       "good",
			httpStatus: http.StatusOK,
			body:       "good 203.0.113.5\n",
			wantStatus: StatusGood,
		},
		{
			name:       "good without address",
			httpStatus: http.StatusOK,
			body:       "good",
			wantStatus: StatusGood,
		},
		{
			name:       "good is case insensitive",
			httpStatus: http.StatusOK,
			body:       "Good 203.0.113.5\n",
			wantStatus: StatusGood,
		},
		{
			name:       "nochg",
			httpStatus: http.StatusOK,
			body:       "nochg 203.0.113.5\n",
			wantStatus: StatusNoChange,
		},
		{
			name:       "nochg on its own line",
			httpStatus: http.StatusOK,
			body:       "nochg\nsome trailing text that must be ignored",
			wantStatus: StatusNoChange,
		},
		{
			name:       "badauth",
			httpStatus: http.StatusOK,
			body:       "badauth\n",
			wantStatus: StatusBadAuth,
			wantErr:    ErrAuthentication,
			wantError:  "authentication",
		},
		{
			name:       "HTTP 401 Unauthorized is an authentication error",
			httpStatus: http.StatusUnauthorized,
			body:       `{"class":"Client::Unauthorized","message":"Unauthorized"}`,
			wantStatus: StatusBadAuth,
			wantErr:    ErrAuthentication,
			wantError:  "HTTP status 401 Unauthorized",
		},
		{
			name:       "nohost",
			httpStatus: http.StatusOK,
			body:       "nohost\n",
			wantStatus: StatusNoHost,
			wantErr:    ErrHostname,
			wantError:  "hostname",
		},
		{
			name:       "abuse",
			httpStatus: http.StatusOK,
			body:       "abuse\n",
			wantStatus: StatusAbuse,
			wantErr:    ErrAbuse,
			wantError:  "abuse",
		},
		{
			name:       "unknown status",
			httpStatus: http.StatusOK,
			body:       "wat 203.0.113.5\n",
			wantStatus: StatusUnexpected,
			wantErr:    ErrUnexpected,
			wantError:  "unexpected",
		},
		{
			name:       "html error page with HTTP 200",
			httpStatus: http.StatusOK,
			body:       "<html><body>gateway problem</body></html>",
			wantStatus: StatusUnexpected,
			wantErr:    ErrUnexpected,
			wantError:  "unexpected",
		},
		{
			name:       "empty body with HTTP 200",
			httpStatus: http.StatusOK,
			body:       "",
			wantStatus: StatusUnexpected,
			wantErr:    ErrUnexpected,
			wantError:  "empty response body",
		},
		{
			name:       "whitespace body",
			httpStatus: http.StatusOK,
			body:       " \r\n\t",
			wantStatus: StatusUnexpected,
			wantErr:    ErrUnexpected,
			wantError:  "empty response body",
		},
		{
			name:       "HTTP 403 is not retried",
			httpStatus: http.StatusForbidden,
			body:       "forbidden",
			wantStatus: StatusUnexpected,
			wantErr:    ErrUnexpected,
			wantError:  "HTTP status 403",
		},
		{
			name:       "HTTP 404 is not retried",
			httpStatus: http.StatusNotFound,
			body:       "not found",
			wantStatus: StatusUnexpected,
			wantErr:    ErrUnexpected,
			wantError:  "HTTP status 404",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(tt.httpStatus)
				io.WriteString(w, tt.body)
			}))
			defer server.Close()

			sleeper := &sleepRecorder{}
			client := testClient(t, Options{
				Endpoint:    server.URL + "/nic/update",
				HTTPClient:  server.Client(),
				MaxAttempts: 3,
				BaseBackoff: 10 * time.Millisecond,
				MaxBackoff:  25 * time.Millisecond,
				Sleep:       sleeper.sleep,
			})

			result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")

			if result.Status != tt.wantStatus {
				t.Errorf("Status = %q, want %q", result.Status, tt.wantStatus)
			}
			if result.HTTPStatus != tt.httpStatus {
				t.Errorf("HTTPStatus = %d, want %d", result.HTTPStatus, tt.httpStatus)
			}
			if result.Attempts != 1 {
				t.Errorf("Attempts = %d, want 1", result.Attempts)
			}
			if got := hits.Load(); got != 1 {
				t.Errorf("server hits = %d, want 1", got)
			}
			if len(sleeper.delays) != 0 {
				t.Errorf("backoff sleeps = %v, want none", sleeper.delays)
			}

			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Update() error = %v, want nil", err)
				}
				if !result.Status.Success() {
					t.Errorf("Status.Success() = false for %q", result.Status)
				}
				return
			}
			if err == nil {
				t.Fatalf("Update() error = nil, want %v", tt.wantErr)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Update() error = %v, want errors.Is(_, %v)", err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("Update() error = %q, want it to contain %q", err, tt.wantError)
			}
			assertNoCredentials(t, err)
		})
	}
}

type responseSpec struct {
	status int
	body   string
}

func sequenceServer(t *testing.T, specs ...responseSpec) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := int(hits.Add(1)) - 1
		if index >= len(specs) {
			index = len(specs) - 1
		}
		spec := specs[index]
		status := spec.status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		io.WriteString(w, spec.body)
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

func TestUpdateRetriesTransientThenSucceeds(t *testing.T) {
	tests := []struct {
		name        string
		specs       []responseSpec
		wantStatus  Status
		wantAttempt int32
		wantSleeps  []time.Duration
	}{
		{
			name: "two HTTP 500 then good",
			specs: []responseSpec{
				{status: http.StatusInternalServerError, body: "oops"},
				{status: http.StatusInternalServerError, body: "oops"},
				{status: http.StatusOK, body: "good 203.0.113.5\n"},
			},
			wantStatus:  StatusGood,
			wantAttempt: 3,
			wantSleeps:  []time.Duration{10 * time.Millisecond, 20 * time.Millisecond},
		},
		{
			name: "HTTP 503 then nochg",
			specs: []responseSpec{
				{status: http.StatusServiceUnavailable, body: "unavailable"},
				{status: http.StatusOK, body: "nochg 203.0.113.5\n"},
			},
			wantStatus:  StatusNoChange,
			wantAttempt: 2,
			wantSleeps:  []time.Duration{10 * time.Millisecond},
		},
		{
			name: "HTTP 429 then good",
			specs: []responseSpec{
				{status: http.StatusTooManyRequests, body: "slow down"},
				{status: http.StatusOK, body: "good 203.0.113.5\n"},
			},
			wantStatus:  StatusGood,
			wantAttempt: 2,
			wantSleeps:  []time.Duration{10 * time.Millisecond},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, hits := sequenceServer(t, tt.specs...)
			sleeper := &sleepRecorder{}
			client := testClient(t, Options{
				Endpoint:    server.URL + "/nic/update",
				HTTPClient:  server.Client(),
				MaxAttempts: 3,
				BaseBackoff: 10 * time.Millisecond,
				MaxBackoff:  25 * time.Millisecond,
				Sleep:       sleeper.sleep,
			})

			result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")
			if err != nil {
				t.Fatalf("Update() error = %v, want success after retries", err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("Status = %q, want %q", result.Status, tt.wantStatus)
			}
			if result.Attempts != int(tt.wantAttempt) {
				t.Errorf("Attempts = %d, want %d", result.Attempts, tt.wantAttempt)
			}
			if result.HTTPStatus != http.StatusOK {
				t.Errorf("HTTPStatus = %d, want 200 on final success", result.HTTPStatus)
			}
			if got := hits.Load(); got != tt.wantAttempt {
				t.Errorf("server hits = %d, want %d", got, tt.wantAttempt)
			}
			if len(sleeper.delays) != len(tt.wantSleeps) {
				t.Fatalf("backoff sleeps = %v, want %v", sleeper.delays, tt.wantSleeps)
			}
			for i, want := range tt.wantSleeps {
				if sleeper.delays[i] != want {
					t.Errorf("sleep[%d] = %s, want %s", i, sleeper.delays[i], want)
				}
			}
		})
	}
}

func TestUpdateTransientExhausted(t *testing.T) {
	server, hits := sequenceServer(t, responseSpec{status: http.StatusInternalServerError, body: "still broken"})
	sleeper := &sleepRecorder{}
	client := testClient(t, Options{
		Endpoint:    server.URL + "/nic/update",
		HTTPClient:  server.Client(),
		MaxAttempts: 4,
		BaseBackoff: 10 * time.Millisecond,
		MaxBackoff:  15 * time.Millisecond,
		Sleep:       sleeper.sleep,
	})

	result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("Update() error = %v, want ErrTransient", err)
	}
	if result.Status != StatusTransient {
		t.Errorf("Status = %q, want %q", result.Status, StatusTransient)
	}
	if result.Attempts != 4 {
		t.Errorf("Attempts = %d, want 4", result.Attempts)
	}
	if result.HTTPStatus != http.StatusInternalServerError {
		t.Errorf("HTTPStatus = %d, want 500", result.HTTPStatus)
	}
	if got := hits.Load(); got != 4 {
		t.Errorf("server hits = %d, want 4", got)
	}
	wantSleeps := []time.Duration{10 * time.Millisecond, 15 * time.Millisecond, 15 * time.Millisecond}
	if len(sleeper.delays) != len(wantSleeps) {
		t.Fatalf("backoff sleeps = %v, want %v (bounded exponential)", sleeper.delays, wantSleeps)
	}
	for i, want := range wantSleeps {
		if sleeper.delays[i] != want {
			t.Errorf("sleep[%d] = %s, want %s", i, sleeper.delays[i], want)
		}
	}
	assertNoCredentials(t, err)
}

func TestUpdateUsesDefaultRetrySettings(t *testing.T) {
	server, hits := sequenceServer(t,
		responseSpec{status: http.StatusInternalServerError},
		responseSpec{status: http.StatusInternalServerError},
		responseSpec{status: http.StatusInternalServerError},
	)
	sleeper := &sleepRecorder{}
	// Leave MaxAttempts and both backoff values at zero to use defaults.
	client := testClient(t, Options{
		Endpoint:   server.URL + "/nic/update",
		HTTPClient: server.Client(),
		Sleep:      sleeper.sleep,
	})

	result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("Update() error = %v, want ErrTransient", err)
	}
	if result.Attempts != 3 {
		t.Errorf("Attempts = %d, want default limit of 3", result.Attempts)
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("server hits = %d, want 3", got)
	}
	wantSleeps := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond}
	if len(sleeper.delays) != len(wantSleeps) {
		t.Fatalf("backoff sleeps = %v, want %v", sleeper.delays, wantSleeps)
	}
	for i, want := range wantSleeps {
		if sleeper.delays[i] != want {
			t.Errorf("sleep[%d] = %s, want %s", i, sleeper.delays[i], want)
		}
	}
}

type failingTransport struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return nil, f.err
}

func (f *failingTransport) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestUpdateRetriesNetworkErrors(t *testing.T) {
	transport := &failingTransport{err: errors.New("connection reset by peer")}
	sleeper := &sleepRecorder{}
	client := testClient(t, Options{
		Endpoint:    "https://dynhost.example.test/nic/update",
		HTTPClient:  &http.Client{Transport: transport},
		MaxAttempts: 3,
		BaseBackoff: 10 * time.Millisecond,
		MaxBackoff:  25 * time.Millisecond,
		Sleep:       sleeper.sleep,
	})

	result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("Update() error = %v, want ErrTransient", err)
	}
	if result.Status != StatusTransient {
		t.Errorf("Status = %q, want %q", result.Status, StatusTransient)
	}
	if result.Attempts != 3 {
		t.Errorf("Attempts = %d, want 3", result.Attempts)
	}
	if result.HTTPStatus != 0 {
		t.Errorf("HTTPStatus = %d, want 0 for a network error", result.HTTPStatus)
	}
	if got := transport.callCount(); got != 3 {
		t.Errorf("transport calls = %d, want 3", got)
	}
	if !strings.Contains(err.Error(), "connection reset by peer") {
		t.Errorf("Update() error = %q, want transport error detail", err)
	}
	wantSleeps := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond}
	if len(sleeper.delays) != len(wantSleeps) {
		t.Fatalf("backoff sleeps = %v, want %v", sleeper.delays, wantSleeps)
	}
	for i, want := range wantSleeps {
		if sleeper.delays[i] != want {
			t.Errorf("sleep[%d] = %s, want %s", i, sleeper.delays[i], want)
		}
	}
	assertNoCredentials(t, err)
}

type responseThenErrorTransport struct {
	calls int
}

func (f *responseThenErrorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	if f.calls == 1 {
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Status:     "500 Internal Server Error",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("upstream error")),
			Request:    r,
		}, nil
	}
	return nil, errors.New("connection reset by peer")
}

func TestUpdateReportsFinalAttemptHTTPStatus(t *testing.T) {
	transport := &responseThenErrorTransport{}
	sleeper := &sleepRecorder{}
	client := testClient(t, Options{
		Endpoint:    "https://dynhost.example.test/nic/update",
		HTTPClient:  &http.Client{Transport: transport},
		MaxAttempts: 3,
		BaseBackoff: 10 * time.Millisecond,
		MaxBackoff:  25 * time.Millisecond,
		Sleep:       sleeper.sleep,
	})

	result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("Update() error = %v, want ErrTransient", err)
	}
	if result.Attempts != 3 || transport.calls != 3 {
		t.Errorf("attempts = %d (transport calls %d), want 3", result.Attempts, transport.calls)
	}
	if result.HTTPStatus != 0 {
		t.Errorf("HTTPStatus = %d, want 0 because the final attempt was a network error", result.HTTPStatus)
	}
	if !strings.Contains(err.Error(), "connection reset by peer") {
		t.Errorf("Update() error = %q, want the final network error", err)
	}
}

func TestUpdateAppliesPerAttemptTimeout(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			io.WriteString(w, "good 203.0.113.5\n")
		}
	}))
	defer server.Close()

	sleeper := &sleepRecorder{}
	client := testClient(t, Options{
		Endpoint:       server.URL + "/nic/update",
		HTTPClient:     server.Client(),
		MaxAttempts:    2,
		BaseBackoff:    5 * time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
		RequestTimeout: 50 * time.Millisecond,
		Sleep:          sleeper.sleep,
	})

	started := time.Now()
	result, err := client.Update(context.Background(), "home.example.com", "203.0.113.5")
	elapsed := time.Since(started)

	if !errors.Is(err, ErrTransient) {
		t.Fatalf("Update() error = %v, want ErrTransient after timed-out attempts", err)
	}
	if result.Status != StatusTransient || result.Attempts != 2 || result.HTTPStatus != 0 {
		t.Errorf("Update() result = %+v, want transient, 2 attempts, no HTTP status", result)
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("server hits = %d, want 2 timed-out attempts", got)
	}
	if elapsed > 2*time.Second {
		t.Errorf("Update() took %s; 50ms per-attempt timeout was not applied", elapsed)
	}
	if len(sleeper.delays) != 1 || sleeper.delays[0] != 5*time.Millisecond {
		t.Errorf("backoff sleeps = %v, want [5ms]", sleeper.delays)
	}
	if !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("Update() error = %q, want deadline detail", err)
	}
	assertNoCredentials(t, err)
}

func TestUpdateStopsWhenParentContextCanceledDuringBackoff(t *testing.T) {
	server, hits := sequenceServer(t, responseSpec{status: http.StatusInternalServerError})
	ctx, cancel := context.WithCancel(context.Background())
	sleeper := &sleepRecorder{
		fn: func(ctx context.Context, d time.Duration) error {
			cancel()
			return ctx.Err()
		},
	}
	client := testClient(t, Options{
		Endpoint:    server.URL + "/nic/update",
		HTTPClient:  server.Client(),
		MaxAttempts: 3,
		BaseBackoff: 10 * time.Millisecond,
		MaxBackoff:  25 * time.Millisecond,
		Sleep:       sleeper.sleep,
	})

	result, err := client.Update(ctx, "home.example.com", "203.0.113.5")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Update() error = %v, want context.Canceled", err)
	}
	if result.Attempts != 1 {
		t.Errorf("Attempts = %d, want 1 (canceled during backoff)", result.Attempts)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("server hits = %d, want 1", got)
	}
	if len(sleeper.delays) != 1 {
		t.Errorf("backoff sleeps = %v, want one canceled sleep", sleeper.delays)
	}
}

func TestUpdateStopsWhenParentContextCanceledDuringRequest(t *testing.T) {
	startedRequest := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case startedRequest <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-startedRequest
		cancel()
	}()
	client := testClient(t, Options{
		Endpoint:       server.URL + "/nic/update",
		HTTPClient:     server.Client(),
		MaxAttempts:    3,
		RequestTimeout: 5 * time.Second,
		Sleep:          (&sleepRecorder{}).sleep,
	})

	started := time.Now()
	result, err := client.Update(ctx, "home.example.com", "203.0.113.5")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Update() error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Update() took %s after context cancellation", elapsed)
	}
	if result.Attempts != 1 {
		t.Errorf("Attempts = %d, want 1 (retries must stop on cancellation)", result.Attempts)
	}
}

func TestUpdateRejectsEmptyInputsWithoutRequests(t *testing.T) {
	client := testClient(t, Options{
		Endpoint:   "https://dynhost.example.test/nic/update",
		HTTPClient: &http.Client{Transport: &failingTransport{err: errors.New("must not be called")}},
		Sleep:      (&sleepRecorder{}).sleep,
	})

	for _, tt := range []struct {
		name     string
		hostname string
		ip       string
	}{
		{name: "empty hostname", hostname: "", ip: "203.0.113.5"},
		{name: "empty ip", hostname: "home.example.com", ip: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result, err := client.Update(context.Background(), tt.hostname, tt.ip)
			if !errors.Is(err, ErrUnexpected) {
				t.Errorf("Update() error = %v, want ErrUnexpected", err)
			}
			if result.Attempts != 0 {
				t.Errorf("Attempts = %d, want 0", result.Attempts)
			}
		})
	}
}

func TestNewClientValidation(t *testing.T) {
	valid := Options{
		Endpoint: "https://dynhost.example.test/nic/update",
		Username: testUsername,
		Password: testPassword,
	}

	tests := []struct {
		name    string
		mutate  func(*Options)
		wantErr string
	}{
		{name: "empty endpoint", mutate: func(o *Options) { o.Endpoint = "" }, wantErr: "endpoint is empty"},
		{name: "relative endpoint", mutate: func(o *Options) { o.Endpoint = "/nic/update" }, wantErr: "absolute URL"},
		{name: "ftp endpoint", mutate: func(o *Options) { o.Endpoint = "ftp://dynhost.example.test/nic/update" }, wantErr: "http or https"},
		{name: "userinfo endpoint", mutate: func(o *Options) { o.Endpoint = "https://user:pw@dynhost.example.test/nic/update" }, wantErr: "embedded credentials"},
		{name: "malformed endpoint", mutate: func(o *Options) { o.Endpoint = "https://[::1" }, wantErr: "invalid endpoint URL"},
		{name: "empty username", mutate: func(o *Options) { o.Username = "" }, wantErr: "username is empty"},
		{name: "empty password", mutate: func(o *Options) { o.Password = "" }, wantErr: "password is empty"},
		{name: "negative attempts", mutate: func(o *Options) { o.MaxAttempts = -1 }, wantErr: "max attempts"},
		{name: "negative base backoff", mutate: func(o *Options) { o.BaseBackoff = -time.Second }, wantErr: "base backoff"},
		{name: "negative max backoff", mutate: func(o *Options) { o.MaxBackoff = -time.Second }, wantErr: "maximum backoff"},
		{name: "max backoff below base", mutate: func(o *Options) {
			o.BaseBackoff = 2 * time.Second
			o.MaxBackoff = time.Second
		}, wantErr: "must not be less than"},
		{name: "negative request timeout", mutate: func(o *Options) { o.RequestTimeout = -time.Second }, wantErr: "request timeout"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := valid
			tt.mutate(&opts)
			_, err := NewClient(opts)
			if err == nil {
				t.Fatal("NewClient() error = nil, want an error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("NewClient() error = %q, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), testPassword) {
				t.Errorf("NewClient() error leaked the password: %q", err)
			}
		})
	}
}

func TestNewClientDefaults(t *testing.T) {
	client, err := NewClient(Options{
		Endpoint: "https://dynhost.example.test/nic/update",
		Username: testUsername,
		Password: testPassword,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if client.maxTries != 3 {
		t.Errorf("maxTries = %d, want 3", client.maxTries)
	}
	if client.baseDelay != 250*time.Millisecond {
		t.Errorf("baseDelay = %s, want 250ms", client.baseDelay)
	}
	if client.maxDelay != 2*time.Second {
		t.Errorf("maxDelay = %s, want 2s", client.maxDelay)
	}
	if client.timeout != 10*time.Second {
		t.Errorf("timeout = %s, want 10s", client.timeout)
	}
	if client.client == nil || client.client.Timeout != 0 {
		t.Errorf("HTTP client = %+v, want default client with no global Timeout", client.client)
	}
	if client.sleep == nil {
		t.Error("sleep = nil, want context-aware default")
	}
}

func TestParseResponse(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus Status
		wantToken  string
	}{
		{name: "good", body: "good 203.0.113.5\n", wantStatus: StatusGood, wantToken: "good"},
		{name: "nochg", body: "nochg 203.0.113.5\r\n", wantStatus: StatusNoChange, wantToken: "nochg"},
		{name: "badauth", body: "badauth", wantStatus: StatusBadAuth, wantToken: "badauth"},
		{name: "nohost", body: "nohost\n", wantStatus: StatusNoHost, wantToken: "nohost"},
		{name: "abuse", body: "abuse\n", wantStatus: StatusAbuse, wantToken: "abuse"},
		{name: "bom and leading spaces", body: "\ufeff  good\n", wantStatus: StatusGood, wantToken: "good"},
		{name: "first line wins", body: "good\nbadauth\n", wantStatus: StatusGood, wantToken: "good"},
		{name: "case folded", body: "NoChg 203.0.113.5", wantStatus: StatusNoChange, wantToken: "NoChg"},
		{name: "empty", body: "", wantStatus: StatusUnexpected, wantToken: ""},
		{name: "blank lines", body: "\n \r\n", wantStatus: StatusUnexpected, wantToken: ""},
		{name: "html", body: "<html>bad gateway</html>", wantStatus: StatusUnexpected, wantToken: "<html>bad"},
		{name: "unknown single token", body: "wat\n", wantStatus: StatusUnexpected, wantToken: "wat"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, token := parseResponse([]byte(tt.body))
			if status != tt.wantStatus {
				t.Errorf("parseResponse(%q) status = %q, want %q", tt.body, status, tt.wantStatus)
			}
			if token != tt.wantToken {
				t.Errorf("parseResponse(%q) token = %q, want %q", tt.body, token, tt.wantToken)
			}
		})
	}
}

func TestParseResponseTruncatesLongUnknownToken(t *testing.T) {
	token := strings.Repeat("z", 500)
	status, got := parseResponse([]byte(token + "\n"))
	if status != StatusUnexpected {
		t.Errorf("status = %q, want unexpected", status)
	}
	if len(got) > maxTokenBytes+3 {
		t.Errorf("token length = %d, want it bounded near %d", len(got), maxTokenBytes)
	}
	if !strings.HasSuffix(got, "...") {
		t.Errorf("truncated token = %q, want an ellipsis marker", got)
	}
}
