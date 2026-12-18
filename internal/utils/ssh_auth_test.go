package utils

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func generateTestSSHKeyPEM(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestBuildSSHAuthMethods(t *testing.T) {
	// 1. Neither password nor key -> error
	if _, err := BuildSSHAuthMethods("", "", ""); err == nil {
		t.Fatalf("expected error when both password and SSH key are empty")
	}

	// 2. Password only
	methods, err := BuildSSHAuthMethods("secret", "", "")
	if err != nil || len(methods) != 1 {
		t.Fatalf("password auth failed: len=%d err=%v", len(methods), err)
	}

	// 3. Inline PEM key without password (SCB CTFS mode)
	pemKey := generateTestSSHKeyPEM(t, "")
	methods, err = BuildSSHAuthMethods("", pemKey, "")
	if err != nil || len(methods) != 1 {
		t.Fatalf("inline SSH key auth failed: len=%d err=%v", len(methods), err)
	}

	// 4. Key loaded from file path
	keyFile := filepath.Join(t.TempDir(), "scb_sftp.pem")
	if err := os.WriteFile(keyFile, []byte(pemKey), 0600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	methods, err = BuildSSHAuthMethods("", keyFile, "")
	if err != nil || len(methods) != 1 {
		t.Fatalf("file-based SSH key auth failed: len=%d err=%v", len(methods), err)
	}

	// 5. Passphrase-protected key
	encPEM := generateTestSSHKeyPEM(t, "pass123")
	if _, err := BuildSSHAuthMethods("", encPEM, "wrongpass"); err == nil {
		t.Fatalf("expected error for wrong passphrase")
	}
	methods, err = BuildSSHAuthMethods("", encPEM, "pass123")
	if err != nil || len(methods) != 1 {
		t.Fatalf("encrypted SSH key auth failed: len=%d err=%v", len(methods), err)
	}
}
