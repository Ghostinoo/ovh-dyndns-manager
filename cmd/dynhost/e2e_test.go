package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	e2eUsername = "e2e-dynhost-user-XYZ"
	e2ePassword = "e2e-dynhost-password-XYZ"
)

type dynHostRequest struct {
	method   string
	path     string
	system   string
	hostname string
	myip     string
	user     string
	pass     string
	hasAuth  bool
}

type testPKI struct {
	caPEM     []byte
	serverKey tls.Certificate
}

var (
	testPKIOnce sync.Once
	sharedPKI   testPKI
	testPKIErr  error
)

// sharedTestCertificate creates (once per test process) a CA and a server
// certificate for 127.0.0.1/localhost. The CA is returned as PEM so it can be
// trusted through SSL_CERT_FILE, which is how the scratch image trusts its CA
// bundle too. It is shared so repeated test runs in one process still match the
// process-wide cached system root pool.
func sharedTestCertificate(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	testPKIOnce.Do(func() {
		sharedPKI, testPKIErr = generateTestPKI()
	})
	if testPKIErr != nil {
		t.Fatalf("generate test PKI: %v", testPKIErr)
	}
	return sharedPKI.caPEM, sharedPKI.serverKey
}

func generateTestPKI() (testPKI, error) {
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return testPKI{}, fmt.Errorf("generate CA key: %w", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dynhost end-to-end test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return testPKI{}, fmt.Errorf("create CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return testPKI{}, fmt.Errorf("parse CA certificate: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return testPKI{}, fmt.Errorf("generate server key: %w", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return testPKI{}, fmt.Errorf("create server certificate: %w", err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return testPKI{}, fmt.Errorf("marshal server key: %w", err)
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER}),
	)
	if err != nil {
		return testPKI{}, fmt.Errorf("load server key pair: %w", err)
	}
	return testPKI{caPEM: caPEM, serverKey: certificate}, nil
}

func TestRunOnceEndToEnd(t *testing.T) {
	caPEM, certificate := sharedTestCertificate(t)
	caPath := writeTestFile(t, "test-ca.pem", string(caPEM))
	// The updater uses the default HTTP client, so trust the test CA exactly as
	// the scratch image trusts SSL_CERT_FILE. This must happen before the first
	// TLS verification in this test binary.
	t.Setenv("SSL_CERT_FILE", caPath)

	ipServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4/a", "/v4/b":
			io.WriteString(w, "203.0.113.42\n")
		case "/v6/a":
			io.WriteString(w, "2001:db8::42\n")
		case "/v6/b":
			io.WriteString(w, `{"ip":"2001:db8::42"}`+"\n")
		default:
			http.NotFound(w, r)
		}
	}))
	ipServer.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}
	// Idle keep-alive connections are closed when the server shuts down; that
	// expected handshake noise is not useful in test output.
	ipServer.Config.ErrorLog = log.New(io.Discard, "", 0)
	ipServer.StartTLS()
	defer ipServer.Close()

	configForEndpoint := func(endpoint string) string {
		return fmt.Sprintf(`interval: 5m
timeout: 2s
consensus_threshold: 2
log_level: debug

dynhost:
  endpoint: %s

ipv4_services:
  - %s/v4/a
  - %s/v4/b

ipv6_services:
  - %s/v6/a
  - %s/v6/b

subdomains:
  - hostname: home.example.com
    families: [ipv4, ipv6]
  - hostname: v4only.example.com
    families: [ipv4]
`, endpoint, ipServer.URL, ipServer.URL, ipServer.URL, ipServer.URL)
	}

	usernamePath := writeTestFile(t, "username", e2eUsername+"\n")
	passwordPath := writeTestFile(t, "password", e2ePassword+"\n")

	newDynHostServerWithStatus := func(status int, response string) (*httptest.Server, chan dynHostRequest) {
		requests := make(chan dynHostRequest, 16)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			requests <- dynHostRequest{
				method:   r.Method,
				path:     r.URL.Path,
				system:   r.URL.Query().Get("system"),
				hostname: r.URL.Query().Get("hostname"),
				myip:     r.URL.Query().Get("myip"),
				user:     user,
				pass:     pass,
				hasAuth:  ok,
			}
			w.WriteHeader(status)
			io.WriteString(w, response)
		}))
		t.Cleanup(server.Close)
		return server, requests
	}
	newDynHostServer := func(response string) (*httptest.Server, chan dynHostRequest) {
		return newDynHostServerWithStatus(http.StatusOK, response)
	}

	t.Run("successful cycle updates each configured family", func(t *testing.T) {
		dynHostServer, requests := newDynHostServer("good 203.0.113.42\n")
		configPath := writeTestFile(t, "config.yml", configForEndpoint(dynHostServer.URL+"/nic/update"))

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--once",
			"--config", configPath,
			"--dynhost-username-file", usernamePath,
			"--dynhost-password-file", passwordPath,
		}, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("run() = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty (runtime logs belong on stdout)", stderr.String())
		}

		want := []dynHostRequest{
			{hostname: "home.example.com", myip: "203.0.113.42"},
			{hostname: "home.example.com", myip: "2001:db8::42"},
			{hostname: "v4only.example.com", myip: "203.0.113.42"},
		}
		close(requests)
		var got []dynHostRequest
		for request := range requests {
			got = append(got, request)
		}
		if len(got) != len(want) {
			t.Fatalf("DynHost requests = %+v, want %d requests", got, len(want))
		}
		for i, request := range got {
			if request.method != http.MethodGet {
				t.Errorf("request[%d].method = %q, want GET", i, request.method)
			}
			if request.path != "/nic/update" {
				t.Errorf("request[%d].path = %q, want /nic/update", i, request.path)
			}
			if request.system != "dyndns" {
				t.Errorf("request[%d].system = %q, want dyndns", i, request.system)
			}
			if request.hostname != want[i].hostname || request.myip != want[i].myip {
				t.Errorf("request[%d] hostname/myip = %q/%q, want %q/%q", i, request.hostname, request.myip, want[i].hostname, want[i].myip)
			}
			if !request.hasAuth || request.user != e2eUsername || request.pass != e2ePassword {
				t.Errorf("request[%d] Basic Auth did not use the secret-file credentials", i)
			}
		}

		logText := stdout.String()
		for _, wantLog := range []string{
			"configuration loaded",
			"public IP detected with consensus",
			"family=ipv4",
			"ip=203.0.113.42",
			"family=ipv6",
			"ip=2001:db8::42",
			"DynHost record updated",
			"hostname=home.example.com",
			"hostname=v4only.example.com",
			"update cycle completed",
			"succeeded=3",
			"failed=0",
		} {
			if !strings.Contains(logText, wantLog) {
				t.Errorf("stdout does not contain %q\nstdout:\n%s", wantLog, logText)
			}
		}
		for _, secret := range []string{e2eUsername, e2ePassword} {
			if strings.Contains(logText, secret) || strings.Contains(stderr.String(), secret) {
				t.Errorf("process output leaked a credential value")
			}
		}
	})

	t.Run("badauth exits non-zero without retrying or updating later hosts", func(t *testing.T) {
		dynHostServer, requests := newDynHostServer("badauth\n")
		configPath := writeTestFile(t, "config.yml", configForEndpoint(dynHostServer.URL+"/nic/update"))

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--once",
			"--config", configPath,
			"--dynhost-username-file", usernamePath,
			"--dynhost-password-file", passwordPath,
		}, &stdout, &stderr)

		if code != 1 {
			t.Fatalf("run() = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}

		close(requests)
		var got []dynHostRequest
		for request := range requests {
			got = append(got, request)
		}
		if len(got) != 1 {
			t.Errorf("DynHost requests = %+v, want exactly 1 (no retry and no later host after badauth)", got)
		}

		logText := stdout.String()
		for _, wantLog := range []string{
			"DynHost authentication failed",
			"status=badauth",
			"update cycle stopped by a fatal DynHost error",
			"fatal DynHost error",
		} {
			if !strings.Contains(logText, wantLog) {
				t.Errorf("stdout does not contain %q\nstdout:\n%s", wantLog, logText)
			}
		}
		for _, secret := range []string{e2eUsername, e2ePassword} {
			if strings.Contains(logText, secret) {
				t.Errorf("stdout leaked a credential value")
			}
		}
	})

	t.Run("OVH-style HTTP 401 is reported as a fatal authentication error", func(t *testing.T) {
		dynHostServer, requests := newDynHostServerWithStatus(
			http.StatusUnauthorized,
			`{"class":"Client::Unauthorized","message":"Unauthorized"}`,
		)
		configPath := writeTestFile(t, "config.yml", configForEndpoint(dynHostServer.URL+"/nic/update"))

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--once",
			"--config", configPath,
			"--dynhost-username-file", usernamePath,
			"--dynhost-password-file", passwordPath,
		}, &stdout, &stderr)

		if code != 1 {
			t.Fatalf("run() = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}

		close(requests)
		var got []dynHostRequest
		for request := range requests {
			got = append(got, request)
		}
		if len(got) != 1 {
			t.Errorf("DynHost requests = %+v, want exactly 1 (no retry and no later host after HTTP 401)", got)
		}

		logText := stdout.String()
		for _, wantLog := range []string{
			"DynHost authentication failed",
			"status=badauth",
			"http_status=401",
			"update cycle stopped by a fatal DynHost error",
			"fatal DynHost error",
		} {
			if !strings.Contains(logText, wantLog) {
				t.Errorf("stdout does not contain %q\nstdout:\n%s", wantLog, logText)
			}
		}
		for _, secret := range []string{e2eUsername, e2ePassword} {
			if strings.Contains(logText, secret) {
				t.Errorf("stdout leaked a credential value")
			}
		}
	})
}
