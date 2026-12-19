package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSecret(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadTrimsWhitespace(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "trailing newline", content: "alice\n", want: "alice"},
		{name: "crlf", content: "alice\r\n", want: "alice"},
		{name: "surrounding whitespace", content: " \t alice \n\t", want: "alice"},
		{name: "no newline", content: "alice", want: "alice"},
		{name: "internal whitespace preserved", content: "p@ss word\n", want: "p@ss word"},
		{name: "special characters", content: "u$er:with/symbols!\r\n", want: "u$er:with/symbols!"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Read(writeSecret(t, tt.content))
			if err != nil {
				t.Fatalf("Read() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("Read() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadErrors(t *testing.T) {
	t.Run("empty path", func(t *testing.T) {
		_, err := Read("")
		if err == nil || !strings.Contains(err.Error(), "path is empty") {
			t.Errorf("Read(\"\") error = %v, want empty-path error", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		_, err := Read(missing)
		if err == nil {
			t.Fatal("Read(missing) error = nil, want an error")
		}
		if !strings.Contains(err.Error(), missing) {
			t.Errorf("Read(missing) error = %v, want it to name the path", err)
		}
	})

	emptyCases := []struct {
		name    string
		content string
	}{
		{name: "zero bytes", content: ""},
		{name: "newline only", content: "\n"},
		{name: "whitespace only", content: " \t\r\n"},
	}
	for _, tt := range emptyCases {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSecret(t, tt.content)
			_, err := Read(path)
			if err == nil {
				t.Fatal("Read(empty) error = nil, want an error")
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "empty") {
				t.Errorf("Read(empty) error = %v, want it to name the path and say it is empty", err)
			}
			if tt.content != "" && strings.Contains(err.Error(), "secret-value") {
				t.Errorf("Read(empty) error leaked file content: %v", err)
			}
		})
	}

	t.Run("directory", func(t *testing.T) {
		if _, err := Read(t.TempDir()); err == nil {
			t.Error("Read(directory) error = nil, want an error")
		}
	})
}

func TestReadCredentials(t *testing.T) {
	usernamePath := writeSecret(t, " dynhost-user\n")
	passwordPath := writeSecret(t, "p@ss word\n")

	credentials, err := ReadCredentials(usernamePath, passwordPath)
	if err != nil {
		t.Fatalf("ReadCredentials() error = %v", err)
	}
	if credentials.Username != "dynhost-user" {
		t.Errorf("Username = %q, want dynhost-user", credentials.Username)
	}
	if credentials.Password != "p@ss word" {
		t.Errorf("Password did not preserve internal whitespace and trim ends")
	}
}

func TestReadCredentialsReportsBothMissingFiles(t *testing.T) {
	usernamePath := filepath.Join(t.TempDir(), "username-missing")
	passwordPath := filepath.Join(t.TempDir(), "password-missing")

	_, err := ReadCredentials(usernamePath, passwordPath)
	if err == nil {
		t.Fatal("ReadCredentials() error = nil, want an error")
	}
	if !strings.Contains(err.Error(), usernamePath) || !strings.Contains(err.Error(), passwordPath) {
		t.Errorf("ReadCredentials() error = %v, want both paths named", err)
	}
}

func TestReadCredentialsEmptyPassword(t *testing.T) {
	usernamePath := writeSecret(t, "dynhost-user")
	passwordPath := writeSecret(t, "\n")

	_, err := ReadCredentials(usernamePath, passwordPath)
	if err == nil {
		t.Fatal("ReadCredentials() error = nil, want an error")
	}
	if !strings.Contains(err.Error(), "DynHost password") || !strings.Contains(err.Error(), "empty") {
		t.Errorf("ReadCredentials() error = %v, want a password-empty error", err)
	}
}

func TestReadCredentialsEmptyUsername(t *testing.T) {
	usernamePath := writeSecret(t, "   \n")
	passwordPath := writeSecret(t, "password-value")

	_, err := ReadCredentials(usernamePath, passwordPath)
	if err == nil {
		t.Fatal("ReadCredentials() error = nil, want an error")
	}
	if !strings.Contains(err.Error(), "DynHost username") || !strings.Contains(err.Error(), "empty") {
		t.Errorf("ReadCredentials() error = %v, want a username-empty error", err)
	}
	if strings.Contains(err.Error(), "password-value") {
		t.Errorf("ReadCredentials() error leaked a credential: %v", err)
	}
}
