package utils

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// BuildSSHAuthMethods builds SSH client authentication methods supporting
// SSH Private Key (PEM content or file path, with optional passphrase) and/or password.
// Per SCB BRD v1.5, SCB CTFS sFTP authenticates with SSH Key and Password=None.
func BuildSSHAuthMethods(password, privateKeyOrPath, passphrase string) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod

	keyInput := strings.TrimSpace(privateKeyOrPath)
	if keyInput != "" {
		keyBytes := []byte(keyInput)
		if !strings.Contains(keyInput, "-----BEGIN") {
			data, err := os.ReadFile(keyInput)
			if err != nil {
				return nil, fmt.Errorf("read SSH private key file %q: %w", keyInput, err)
			}
			keyBytes = data
		}

		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if password != "" {
		methods = append(methods, ssh.Password(password))
	}

	if len(methods) == 0 {
		return nil, errors.New("SFTP authentication requires either an SSH private key or a password")
	}
	return methods, nil
}
