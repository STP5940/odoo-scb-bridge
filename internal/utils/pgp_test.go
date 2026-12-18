package utils

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/openpgp"
	"golang.org/x/crypto/openpgp/armor"
)

func TestPGPKeyGenAndEncryption(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Generate Key Pair
	pubKey, privKey, err := GeneratePGPKeyPair("Test User", "test@example.com", "Odoo SCB Bridge")
	if err != nil {
		t.Fatalf("GeneratePGPKeyPair: %v", err)
	}

	if !strings.Contains(pubKey, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Fatalf("unexpected pubKey header: %s", pubKey)
	}
	if !strings.Contains(privKey, "-----BEGIN PGP PRIVATE KEY BLOCK-----") {
		t.Fatalf("unexpected privKey header: %s", privKey)
	}

	// 2. Validate Keys
	if err := ValidatePGPPublicKey(pubKey); err != nil {
		t.Fatalf("ValidatePGPPublicKey: %v", err)
	}
	if err := ValidatePGPPrivateKey(privKey, ""); err != nil {
		t.Fatalf("ValidatePGPPrivateKey: %v", err)
	}

	// 3. Encrypt a file
	srcPath := filepath.Join(tmpDir, "plain.txt")
	testData := "Hello Odoo SCB Bridge Financial Transfer 2026!"
	if err := os.WriteFile(srcPath, []byte(testData), 0644); err != nil {
		t.Fatalf("write src file: %v", err)
	}

	dstPath := filepath.Join(tmpDir, "encrypted.pgp")
	if err := EncryptFilePGP(srcPath, dstPath, pubKey, privKey, ""); err != nil {
		t.Fatalf("EncryptFilePGP: %v", err)
	}

	encBytes, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read encrypted file: %v", err)
	}
	if !strings.Contains(string(encBytes), "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("expected PGP MESSAGE block, got: %s", string(encBytes))
	}

	// 4. Decrypt and verify
	block, err := armor.Decode(bytes.NewReader(encBytes))
	if err != nil {
		t.Fatalf("armor decode: %v", err)
	}

	privKeyEntities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(privKey))
	if err != nil {
		t.Fatalf("read priv key ring: %v", err)
	}

	md, err := openpgp.ReadMessage(block.Body, privKeyEntities, nil, nil)
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}

	decryptedContent, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		t.Fatalf("read decrypted body: %v", err)
	}

	if string(decryptedContent) != testData {
		t.Fatalf("decrypted = %q, want %q", string(decryptedContent), testData)
	}
}

func TestPGPWithoutBlankLine(t *testing.T) {
	pubKey, privKey, err := GeneratePGPKeyPair("Test", "test@test.com", "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Test public key with blank line removed
	noBlankPub := strings.Replace(pubKey, "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", 1)
	if err := ValidatePGPPublicKey(noBlankPub); err != nil {
		t.Fatalf("ValidatePGPPublicKey on noBlankPub failed: %v", err)
	}

	// 2. Test private key with blank line removed
	noBlankPriv := strings.Replace(privKey, "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n", 1)
	if err := ValidatePGPPrivateKey(noBlankPriv, ""); err != nil {
		t.Fatalf("ValidatePGPPrivateKey on noBlankPriv failed: %v", err)
	}

	// 3. Test NormalizePGPArmor directly
	normalizedPub := NormalizePGPArmor(noBlankPub)
	if !strings.Contains(normalizedPub, "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n") {
		t.Fatalf("NormalizePGPArmor did not restore blank line: %s", normalizedPub)
	}
}

func TestEncryptSingleArmorEnd(t *testing.T) {
	pub, priv, err := GeneratePGPKeyPair("Signer", "signer@test.com", "")
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	src := filepath.Join(tmpDir, "sample.txt")
	dst := filepath.Join(tmpDir, "sample.txt.pgp")

	if err := os.WriteFile(src, []byte("Test single armor footer data 2026\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := EncryptFilePGP(src, dst, pub, priv, ""); err != nil {
		t.Fatal(err)
	}

	contentBytes, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)

	// Ensure there is only 1 instance of -----END PGP MESSAGE-----
	count := strings.Count(content, "-----END PGP MESSAGE-----")
	if count != 1 {
		t.Fatalf("expected exactly 1 '-----END PGP MESSAGE-----', got %d. Content:\n%s", count, content)
	}

	// Ensure it ends cleanly with -----END PGP MESSAGE----- (or with trailing newline)
	trimmed := strings.TrimSpace(content)
	if !strings.HasSuffix(trimmed, "-----END PGP MESSAGE-----") {
		t.Fatalf("expected content to end cleanly with '-----END PGP MESSAGE-----', got:\n%s", trimmed)
	}
}

func TestDecryptFilePGP(t *testing.T) {
	pub, priv, err := GeneratePGPKeyPair("Ascend Test", "ascend@test.com", "Test Decrypt")
	if err != nil {
		t.Fatalf("GeneratePGPKeyPair failed: %v", err)
	}

	tmpDir := t.TempDir()
	originalFile := filepath.Join(tmpDir, "original_payment.txt")
	encryptedFile := filepath.Join(tmpDir, "original_payment.txt.gpg")
	decryptedFile := filepath.Join(tmpDir, "decrypted_payment.txt")

	secretData := "SCB BulkERP Test Data: 501|ASCENDCOM|20261104|100000.00\n510|1062420852|1234567890|50000.00\n599|2|100000.00"
	if err := os.WriteFile(originalFile, []byte(secretData), 0644); err != nil {
		t.Fatalf("write original file failed: %v", err)
	}

	// 1. Encrypt
	if err := EncryptFilePGP(originalFile, encryptedFile, pub, priv, ""); err != nil {
		t.Fatalf("EncryptFilePGP failed: %v", err)
	}

	// 2. Decrypt
	if err := DecryptFilePGP(encryptedFile, decryptedFile, priv, ""); err != nil {
		t.Fatalf("DecryptFilePGP failed: %v", err)
	}

	// 3. Verify content
	decryptedBytes, err := os.ReadFile(decryptedFile)
	if err != nil {
		t.Fatalf("read decrypted file failed: %v", err)
	}

	if string(decryptedBytes) != secretData {
		t.Fatalf("decrypted data mismatch: got %q, want %q", string(decryptedBytes), secretData)
	}

	// 4. Test with wrong key
	otherPub, otherPriv, _ := GeneratePGPKeyPair("Other", "other@test.com", "")
	_ = otherPub
	wrongDecryptFile := filepath.Join(tmpDir, "wrong_decrypt.txt")
	if err := DecryptFilePGP(encryptedFile, wrongDecryptFile, otherPriv, ""); err == nil {
		t.Fatalf("expected error when decrypting with wrong key, got nil")
	}
}

func TestEncryptFilePGPBinaryAndFileNameHint(t *testing.T) {
	pub, priv, err := GeneratePGPKeyPair("SCB Binary", "scb@test.com", "")
	if err != nil {
		t.Fatalf("GeneratePGPKeyPair: %v", err)
	}
	tmpDir := t.TempDir()
	src := filepath.Join(tmpDir, "odoo_scbhash_99999_BulkERP_Demo.txt")
	dst := filepath.Join(tmpDir, "BulkERP_Demo.txt.gpg")
	plain := "001SCB BINARY TEST\r\n999000001\r\n"
	if err := os.WriteFile(src, []byte(plain), 0644); err != nil {
		t.Fatal(err)
	}

	if err := EncryptFilePGPWithOptions(src, dst, pub, "", "", PGPEncryptOptions{
		FileName: "BulkERP_Demo.txt",
		Binary:   true,
	}); err != nil {
		t.Fatalf("EncryptFilePGPWithOptions: %v", err)
	}

	encBytes, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encBytes), "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("expected binary OpenPGP output for .gpg, got ASCII armor")
	}

	// Verify literal packet filename hint is the clean original name
	privEntities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(priv))
	if err != nil {
		t.Fatal(err)
	}
	md, err := openpgp.ReadMessage(bytes.NewReader(encBytes), privEntities, nil, nil)
	if err != nil {
		t.Fatalf("ReadMessage on binary OpenPGP: %v", err)
	}
	if md.LiteralData == nil || md.LiteralData.FileName != "BulkERP_Demo.txt" {
		t.Errorf("expected literal FileName %q, got %+v", "BulkERP_Demo.txt", md.LiteralData)
	}

	// Verify DecryptFilePGP handles binary OpenPGP cleanly
	decPath := filepath.Join(tmpDir, "dec.txt")
	if err := DecryptFilePGP(dst, decPath, priv, ""); err != nil {
		t.Fatalf("DecryptFilePGP on binary .gpg: %v", err)
	}
	got, _ := os.ReadFile(decPath)
	if string(got) != plain {
		t.Errorf("decrypted mismatch: got %q, want %q", string(got), plain)
	}
}
