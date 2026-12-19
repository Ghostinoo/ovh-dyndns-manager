package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseArgsHelpAndVersion(t *testing.T) {
	t.Run("long help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		_, code, done := parseArgs([]string{"--help"}, &stdout, &stderr)
		if !done || code != 0 {
			t.Fatalf("parseArgs(--help) = code %d, done %v; want 0, true", code, done)
		}
		for _, want := range []string{
			"Usage: dynhost [flags]",
			"--config <path>",
			"--dynhost-username-file <path>",
			"--dynhost-password-file <path>",
			"--once",
			"--log-level <level>",
			"--version",
			"--help",
			"/config/config.yml",
			"/run/secrets/ovh_dynhost_username",
			"/run/secrets/ovh_dynhost_password",
		} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("help output does not contain %q\noutput:\n%s", want, stdout.String())
			}
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})

	t.Run("short help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		_, code, done := parseArgs([]string{"-h"}, &stdout, &stderr)
		if !done || code != 0 {
			t.Fatalf("parseArgs(-h) = code %d, done %v; want 0, true", code, done)
		}
		if !strings.Contains(stdout.String(), "Usage: dynhost [flags]") {
			t.Errorf("help output missing usage:\n%s", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})

	t.Run("version does not require config or secrets", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		_, code, done := parseArgs(
			[]string{"--version", "--config", "/definitely/missing.yml", "--dynhost-username-file", "/missing/user"},
			&stdout,
			&stderr,
		)
		if !done || code != 0 {
			t.Fatalf("parseArgs(--version) = code %d, done %v; want 0, true", code, done)
		}
		if !strings.Contains(stdout.String(), "dynhost "+version) || !strings.Contains(stdout.String(), commit) || !strings.Contains(stdout.String(), buildDate) {
			t.Errorf("version output = %q, want version, commit, and build date", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})
}

func TestParseArgsDefaults(t *testing.T) {
	var stdout, stderr bytes.Buffer
	opts, code, done := parseArgs(nil, &stdout, &stderr)
	if done || code != 0 {
		t.Fatalf("parseArgs() = code %d, done %v; want 0, false", code, done)
	}
	if opts.configPath != "/config/config.yml" {
		t.Errorf("configPath = %q, want /config/config.yml", opts.configPath)
	}
	if opts.usernamePath != "/run/secrets/ovh_dynhost_username" {
		t.Errorf("usernamePath = %q", opts.usernamePath)
	}
	if opts.passwordPath != "/run/secrets/ovh_dynhost_password" {
		t.Errorf("passwordPath = %q", opts.passwordPath)
	}
	if opts.once {
		t.Error("once = true, want false")
	}
	if opts.logLevel != "" {
		t.Errorf("logLevel = %q, want empty (no override)", opts.logLevel)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Errorf("default parse produced output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestParseArgsAllFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	opts, code, done := parseArgs([]string{
		"--config", "/tmp/config.yml",
		"--dynhost-username-file", "/tmp/username",
		"--dynhost-password-file=/tmp/password",
		"--once",
		"--log-level", "debug",
	}, &stdout, &stderr)
	if done || code != 0 {
		t.Fatalf("parseArgs() = code %d, done %v; want 0, false", code, done)
	}
	if opts.configPath != "/tmp/config.yml" {
		t.Errorf("configPath = %q", opts.configPath)
	}
	if opts.usernamePath != "/tmp/username" {
		t.Errorf("usernamePath = %q", opts.usernamePath)
	}
	if opts.passwordPath != "/tmp/password" {
		t.Errorf("passwordPath = %q", opts.passwordPath)
	}
	if !opts.once {
		t.Error("once = false, want true")
	}
	if opts.logLevel != "debug" {
		t.Errorf("logLevel = %q, want debug", opts.logLevel)
	}
	if opts.showVersion || opts.help {
		t.Errorf("showVersion/help = %v/%v, want false/false", opts.showVersion, opts.help)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Errorf("valid parse produced output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestParseArgsUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "unknown flag", args: []string{"--definitely-not-a-flag"}, want: "flag provided but not defined"},
		{name: "missing value", args: []string{"--config"}, want: "flag needs an argument"},
		{name: "positional argument", args: []string{"subdomains", "list"}, want: "flags only"},
		{name: "positional after flags", args: []string{"--once", "extra"}, want: "unexpected argument"},
		{name: "log level missing value", args: []string{"--log-level"}, want: "flag needs an argument"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			_, code, done := parseArgs(tt.args, &stdout, &stderr)
			if !done || code != 2 {
				t.Fatalf("parseArgs(%v) = code %d, done %v; want 2, true", tt.args, code, done)
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.want)
			}
			if !strings.Contains(stderr.String(), "Usage: dynhost [flags]") {
				t.Errorf("stderr does not include usage:\n%s", stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
		})
	}
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunHelpAndVersionExitWithoutConfig(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{name: "help", args: []string{"--help"}, want: "Usage: dynhost [flags]"},
		{name: "version", args: []string{"--version"}, want: "dynhost " + version},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(append(tt.args, "--config", "/definitely/missing.yml"), &stdout, &stderr)
			if code != 0 {
				t.Errorf("run() = %d, want 0", code)
			}
			if !strings.Contains(stdout.String(), tt.want) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.want)
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
		})
	}
}

func TestRunUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--once", "unexpected"}, &stdout, &stderr)
	if code != 2 {
		t.Errorf("run() = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unexpected argument") {
		t.Errorf("stderr = %q, want unexpected-argument message", stderr.String())
	}
}

func TestRunStartupErrors(t *testing.T) {
	validConfig := func() string {
		return writeTestFile(t, "config.yml", `
interval: 1h
subdomains:
  - hostname: home.example.com
    families: [ipv4]
`)
	}

	t.Run("missing config", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		missing := filepath.Join(t.TempDir(), "missing.yml")
		code := run([]string{"--once", "--config", missing}, &stdout, &stderr)
		if code != 1 {
			t.Errorf("run() = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "read config file") || !strings.Contains(stderr.String(), missing) {
			t.Errorf("stderr = %q, want missing-config error naming %q", stderr.String(), missing)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty before the logger starts", stdout.String())
		}
	})

	t.Run("invalid config", func(t *testing.T) {
		bad := writeTestFile(t, "bad.yml", "username: alice\npassword: s3cr3t-value\nsubdomains:\n  - hostname: home.example.com\n")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--once", "--config", bad}, &stdout, &stderr)
		if code != 1 {
			t.Errorf("run() = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "must not contain credentials") {
			t.Errorf("stderr = %q, want credential rejection", stderr.String())
		}
		if strings.Contains(stderr.String(), "s3cr3t-value") || strings.Contains(stdout.String(), "s3cr3t-value") {
			t.Error("output leaked the credential value")
		}
	})

	t.Run("no subdomains", func(t *testing.T) {
		bad := writeTestFile(t, "bad.yml", "interval: 5m\n")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--once", "--config", bad}, &stdout, &stderr)
		if code != 1 {
			t.Errorf("run() = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "at least one subdomain must be configured") {
			t.Errorf("stderr = %q, want no-subdomains error", stderr.String())
		}
	})

	t.Run("missing secrets", func(t *testing.T) {
		configPath := validConfig()
		missingUser := filepath.Join(t.TempDir(), "username")
		missingPassword := filepath.Join(t.TempDir(), "password")
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--once",
			"--config", configPath,
			"--dynhost-username-file", missingUser,
			"--dynhost-password-file", missingPassword,
		}, &stdout, &stderr)
		if code != 1 {
			t.Errorf("run() = %d, want 1", code)
		}
		if !strings.Contains(stdout.String(), "failed to load DynHost credentials") {
			t.Errorf("stdout = %q, want credential-load failure log", stdout.String())
		}
		if !strings.Contains(stdout.String(), missingUser) || !strings.Contains(stdout.String(), missingPassword) {
			t.Errorf("stdout = %q, want both missing secret paths", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want runtime logs on stdout only", stderr.String())
		}
	})

	t.Run("empty secret file", func(t *testing.T) {
		configPath := validConfig()
		usernamePath := writeTestFile(t, "username", "dynhost-user\n")
		passwordPath := writeTestFile(t, "password", "\n")
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--once",
			"--config", configPath,
			"--dynhost-username-file", usernamePath,
			"--dynhost-password-file", passwordPath,
		}, &stdout, &stderr)
		if code != 1 {
			t.Errorf("run() = %d, want 1", code)
		}
		if !strings.Contains(stdout.String(), "DynHost password") || !strings.Contains(stdout.String(), "empty") {
			t.Errorf("stdout = %q, want empty-password error", stdout.String())
		}
		if strings.Contains(stdout.String(), "dynhost-user") {
			t.Errorf("stdout leaked the username: %q", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})

	t.Run("invalid log level override", func(t *testing.T) {
		configPath := validConfig()
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--once",
			"--config", configPath,
			"--log-level", "verbose",
			"--dynhost-username-file", "/missing/username",
			"--dynhost-password-file", "/missing/password",
		}, &stdout, &stderr)
		if code != 2 {
			t.Errorf("run() = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "invalid --log-level") {
			t.Errorf("stderr = %q, want invalid log level error", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
	})
}
