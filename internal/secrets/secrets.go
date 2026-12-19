// Package secrets reads DynHost credentials from files such as Docker secrets.
// Secret values are never included in returned errors.
package secrets

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Credentials are the DynHost HTTP Basic Auth credentials.
type Credentials struct {
	Username string
	Password string
}

// Read returns the trimmed contents of the secret file at path. A missing,
// unreadable, or blank file is an error.
func Read(path string) (string, error) {
	if path == "" {
		return "", errors.New("secret file path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret file %q: %w", path, err)
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", fmt.Errorf("secret file %q is empty", path)
	}
	return value, nil
}

// ReadCredentials reads both DynHost secret files.
func ReadCredentials(usernamePath, passwordPath string) (Credentials, error) {
	username, usernameErr := Read(usernamePath)
	password, passwordErr := Read(passwordPath)

	var errs []error
	if usernameErr != nil {
		errs = append(errs, fmt.Errorf("DynHost username: %w", usernameErr))
	}
	if passwordErr != nil {
		errs = append(errs, fmt.Errorf("DynHost password: %w", passwordErr))
	}
	if len(errs) > 0 {
		return Credentials{}, errors.Join(errs...)
	}
	return Credentials{Username: username, Password: password}, nil
}
