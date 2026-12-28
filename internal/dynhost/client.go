// Package dynhost implements the small HTTP client for the OVH DynHost
// (DynDNS-compatible) update endpoint. It does not use the OVH REST API.
package dynhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultMaxAttempts    = 3
	defaultBaseBackoff    = 250 * time.Millisecond
	defaultMaxBackoff     = 2 * time.Second
	defaultRequestTimeout = 10 * time.Second

	// maxResponseBytes bounds how much of a DynHost response body is read.
	maxResponseBytes = 1024
	maxTokenBytes    = 64
)

var (
	// ErrAuthentication means DynHost rejected the credentials (a badauth body
	// or an HTTP 401 response). Retrying with the same configuration cannot
	// succeed.
	ErrAuthentication = errors.New("DynHost authentication failed: check the DynHost username, password, and endpoint")
	// ErrHostname means DynHost answered nohost. The hostname is not associated
	// with the DynHost credentials.
	ErrHostname = errors.New("DynHost hostname is not associated with the configured credentials (nohost)")
	// ErrAbuse means DynHost answered abuse. This is a permanent account-level
	// error.
	ErrAbuse = errors.New("DynHost account is blocked for abuse (abuse)")
	// ErrTransient covers network failures, HTTP 429, and HTTP 5xx responses.
	// The client retries these with bounded exponential backoff.
	ErrTransient = errors.New("DynHost request failed transiently")
	// ErrUnexpected covers a non-retryable HTTP error or an unrecognized
	// DynHost response.
	ErrUnexpected = errors.New("DynHost returned an unexpected response")
)

// Status is a normalized DynHost response status.
type Status string

const (
	StatusGood       Status = "good"
	StatusNoChange   Status = "nochg"
	StatusBadAuth    Status = "badauth"
	StatusNoHost     Status = "nohost"
	StatusAbuse      Status = "abuse"
	StatusTransient  Status = "transient"
	StatusUnexpected Status = "unexpected"
)

// Success reports whether the status means the record is up to date.
func (s Status) Success() bool {
	return s == StatusGood || s == StatusNoChange
}

// Result describes the final outcome of an Update call. Attempts is the number
// of HTTP requests made, including retries. HTTPStatus is zero when no HTTP
// response was received.
type Result struct {
	Status     Status
	HTTPStatus int
	Attempts   int
}

// Options configures a Client. Zero values for MaxAttempts, the backoff
// durations, RequestTimeout, HTTPClient, and Sleep select defaults.
type Options struct {
	Endpoint string
	Username string
	Password string

	HTTPClient     *http.Client
	MaxAttempts    int
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
	RequestTimeout time.Duration
	Sleep          func(ctx context.Context, d time.Duration) error
}

// Client updates records through a DynHost endpoint.
type Client struct {
	endpoint  *url.URL
	username  string
	password  string
	client    *http.Client
	maxTries  int
	baseDelay time.Duration
	maxDelay  time.Duration
	timeout   time.Duration
	sleep     func(ctx context.Context, d time.Duration) error
}

// NewClient validates opts and constructs a Client.
func NewClient(opts Options) (*Client, error) {
	if opts.Endpoint == "" {
		return nil, errors.New("dynhost: endpoint is empty")
	}
	endpoint, err := url.Parse(opts.Endpoint)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("dynhost: invalid endpoint URL: %w", err)
	}
	if !endpoint.IsAbs() || endpoint.Hostname() == "" {
		return nil, errors.New("dynhost: endpoint must be an absolute URL with a host")
	}
	if endpoint.Scheme != "http" && endpoint.Scheme != "https" {
		return nil, fmt.Errorf("dynhost: endpoint must use http or https (got scheme %q)", endpoint.Scheme)
	}
	if endpoint.User != nil {
		return nil, errors.New("dynhost: endpoint must not contain embedded credentials")
	}
	if opts.Username == "" {
		return nil, errors.New("dynhost: username is empty")
	}
	if opts.Password == "" {
		return nil, errors.New("dynhost: password is empty")
	}

	maxTries := opts.MaxAttempts
	if maxTries == 0 {
		maxTries = defaultMaxAttempts
	}
	if maxTries < 1 {
		return nil, fmt.Errorf("dynhost: max attempts must be at least 1 (got %d)", maxTries)
	}

	baseDelay := opts.BaseBackoff
	if baseDelay == 0 {
		baseDelay = defaultBaseBackoff
	}
	if baseDelay < 0 {
		return nil, fmt.Errorf("dynhost: base backoff must not be negative (got %s)", baseDelay)
	}
	maxDelay := opts.MaxBackoff
	if maxDelay == 0 {
		maxDelay = defaultMaxBackoff
	}
	if maxDelay < 0 {
		return nil, fmt.Errorf("dynhost: maximum backoff must not be negative (got %s)", maxDelay)
	}
	if maxDelay < baseDelay {
		return nil, fmt.Errorf("dynhost: maximum backoff (%s) must not be less than base backoff (%s)", maxDelay, baseDelay)
	}

	timeout := opts.RequestTimeout
	if timeout == 0 {
		timeout = defaultRequestTimeout
	}
	if timeout < 0 {
		return nil, fmt.Errorf("dynhost: request timeout must not be negative (got %s)", timeout)
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = sleepWithContext
	}

	return &Client{
		endpoint:  endpoint,
		username:  opts.Username,
		password:  opts.Password,
		client:    httpClient,
		maxTries:  maxTries,
		baseDelay: baseDelay,
		maxDelay:  maxDelay,
		timeout:   timeout,
		sleep:     sleep,
	}, nil
}

// Update sends one DynHost GET request for hostname and ip. Network errors,
// HTTP 429, and HTTP 5xx are retried up to the configured attempt limit with
// bounded exponential backoff. badauth, nohost, abuse, and unexpected responses
// are never retried. Credentials are sent only in the Authorization header.
func (c *Client) Update(ctx context.Context, hostname, ip string) (Result, error) {
	var result Result
	if hostname == "" {
		return result, fmt.Errorf("%w: hostname is empty", ErrUnexpected)
	}
	if ip == "" {
		return result, fmt.Errorf("%w: IP address is empty", ErrUnexpected)
	}

	requestURL := c.buildURL(hostname, ip)
	for attempt := 1; attempt <= c.maxTries; attempt++ {
		result.Attempts = attempt

		status, httpStatus, retryable, err := c.attempt(ctx, requestURL)
		result.Status = status
		// Report the final attempt's HTTP status. A network error on a later
		// attempt therefore leaves HTTPStatus at zero, even if an earlier
		// attempt received an HTTP response.
		result.HTTPStatus = httpStatus
		if err == nil || !retryable {
			return result, err
		}
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if attempt == c.maxTries {
			return result, err
		}
		if sleepErr := c.sleep(ctx, c.backoff(attempt)); sleepErr != nil {
			return result, sleepErr
		}
	}

	// The loop always returns; this is only a defensive fallback.
	return result, fmt.Errorf("%w", ErrTransient)
}

func (c *Client) buildURL(hostname, ip string) string {
	endpoint := *c.endpoint
	query := endpoint.Query()
	query.Set("system", "dyndns")
	query.Set("hostname", hostname)
	query.Set("myip", ip)
	endpoint.RawQuery = query.Encode()
	return endpoint.String()
}

// backoff returns baseDelay * 2^(failedAttempt-1), capped at maxDelay.
func (c *Client) backoff(failedAttempt int) time.Duration {
	delay := c.baseDelay
	for i := 1; i < failedAttempt && delay < c.maxDelay; i++ {
		if delay > c.maxDelay/2 {
			return c.maxDelay
		}
		delay *= 2
	}
	if delay > c.maxDelay {
		delay = c.maxDelay
	}
	return delay
}

func (c *Client) attempt(ctx context.Context, requestURL string) (Status, int, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, requestURL, nil)
	if err != nil {
		return StatusUnexpected, 0, false, fmt.Errorf("%w: build request: %v", ErrUnexpected, stripURLError(err))
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "text/plain")

	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return StatusTransient, 0, false, ctx.Err()
		}
		return StatusTransient, 0, true, fmt.Errorf("%w: %v", ErrTransient, stripURLError(err))
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	// A bounded amount was read, so closing does not block. A close error does
	// not change the response; it only prevents connection reuse.
	_ = resp.Body.Close()
	httpStatus := resp.StatusCode

	if ctx.Err() != nil {
		return StatusTransient, httpStatus, false, ctx.Err()
	}
	if readErr != nil {
		return StatusTransient, httpStatus, true, fmt.Errorf("%w: read response: %v", ErrTransient, stripURLError(readErr))
	}

	if httpStatus == http.StatusTooManyRequests || (httpStatus >= http.StatusInternalServerError && httpStatus <= 599) {
		return StatusTransient, httpStatus, true, fmt.Errorf("%w: HTTP status %d", ErrTransient, httpStatus)
	}
	// OVH's DynHost endpoint reports rejected credentials as HTTP 401 with a
	// JSON body (for example {"class":"Client::Unauthorized","message":"Unauthorized"})
	// rather than as the DynDNS "badauth" token. Never retry it.
	if httpStatus == http.StatusUnauthorized {
		return StatusBadAuth, httpStatus, false, fmt.Errorf("%w: HTTP status 401 Unauthorized", ErrAuthentication)
	}
	if httpStatus < http.StatusOK || httpStatus >= http.StatusMultipleChoices {
		return StatusUnexpected, httpStatus, false, fmt.Errorf("%w: HTTP status %d", ErrUnexpected, httpStatus)
	}

	status, token := parseResponse(body)
	switch status {
	case StatusGood, StatusNoChange:
		return status, httpStatus, false, nil
	case StatusBadAuth:
		return status, httpStatus, false, fmt.Errorf("%w (badauth)", ErrAuthentication)
	case StatusNoHost:
		return status, httpStatus, false, ErrHostname
	case StatusAbuse:
		return status, httpStatus, false, ErrAbuse
	default:
		if token == "" {
			return StatusUnexpected, httpStatus, false, fmt.Errorf("%w: empty response body", ErrUnexpected)
		}
		return StatusUnexpected, httpStatus, false, fmt.Errorf("%w: %q", ErrUnexpected, token)
	}
}

func parseResponse(body []byte) (Status, string) {
	text := strings.TrimSpace(string(body))
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return StatusUnexpected, ""
	}
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		text = text[:i]
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return StatusUnexpected, ""
	}

	token := fields[0]
	switch strings.ToLower(token) {
	case string(StatusGood):
		return StatusGood, token
	case string(StatusNoChange):
		return StatusNoChange, token
	case string(StatusBadAuth):
		return StatusBadAuth, token
	case string(StatusNoHost):
		return StatusNoHost, token
	case string(StatusAbuse):
		return StatusAbuse, token
	default:
		if len(token) > maxTokenBytes {
			token = token[:maxTokenBytes] + "..."
		}
		return StatusUnexpected, token
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func stripURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}
