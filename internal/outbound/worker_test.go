package outbound

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/fileguard"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/utils"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestOutboundPairingValidation(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}

	worker := NewWorker(db)
	tmpDir := t.TempDir()

	job := &models.OutboundJob{
		ID:                   999,
		Name:                 "Test SCB Outbound Pair",
		SourceDir:            tmpDir,
		FilePattern:          "*.*",
		Protocol:             "sftp",
		RemoteHost:           "127.0.0.1",
		RemotePort:           22,
		RemoteUser:           "testuser",
		RemotePassword:       "testpass",
		RemoteDir:            "/upload",
		RequireControlFile:   true,
		ControlFileExtension: ".ctrl",
		StrictOrdering:       true,
		PostAction:           "none",
	}

	// Case 1: Only Data file exists (no companion .ctrl)
	dataFilePath := filepath.Join(tmpDir, "BulkERP_ASCENDCOM_001.txt")
	if err := os.WriteFile(dataFilePath, []byte("DATA ROW 1"), 0644); err != nil {
		t.Fatalf("write data file: %v", err)
	}
	markOutboundFileStable(t, dataFilePath)
	temporaryPath := filepath.Join(tmpDir, "partial.tmp")
	if err := os.WriteFile(temporaryPath, []byte("partial"), 0644); err != nil {
		t.Fatalf("write temporary file: %v", err)
	}

	if err := worker.ExecuteJob(job); err != nil {
		t.Fatalf("ExecuteJob returned unexpected error: %v", err)
	}

	// Verify that the file was NOT dispatched (because .ctrl is missing)
	// It should log WAITING_CONTROL
	logs, err := db.GetRecentLogs(10, "")
	if err != nil {
		t.Fatalf("GetRecentLogs: %v", err)
	}
	foundWaiting := false
	for _, l := range logs {
		if l.Status == "WAITING_CONTROL" && l.FileName == "BulkERP_ASCENDCOM_001.txt" {
			foundWaiting = true
			break
		}
	}
	if !foundWaiting {
		t.Errorf("expected WAITING_CONTROL audit log for unpaired data file")
	}

	// Case 2: Only Orphan Control File exists
	_ = os.Remove(dataFilePath)
	orphanCtrlPath := filepath.Join(tmpDir, "BulkERP_ORPHAN.txt.ctrl")
	if err := os.WriteFile(orphanCtrlPath, []byte(""), 0644); err != nil {
		t.Fatalf("write orphan ctrl file: %v", err)
	}
	markOutboundFileStable(t, orphanCtrlPath)

	if err := worker.ExecuteJob(job); err != nil {
		t.Fatalf("ExecuteJob on orphan ctrl returned error: %v", err)
	}

	logs, _ = db.GetRecentLogs(10, "")
	foundOrphan := false
	for _, l := range logs {
		if l.Status == "ORPHAN_CONTROL" && l.FileName == "BulkERP_ORPHAN.txt.ctrl" {
			foundOrphan = true
			break
		}
	}
	if !foundOrphan {
		t.Errorf("expected ORPHAN_CONTROL audit log for orphan control file")
	}
	for _, l := range logs {
		if l.FileName == "partial.tmp" {
			t.Errorf("temporary file should be excluded from transfer logs")
		}
	}
}

func markOutboundFileStable(t *testing.T, path string) {
	t.Helper()
	old := time.Now().Add(-fileguard.StableFor - time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("mark %s as stable: %v", path, err)
	}
}

func TestControlFileNameForBRD(t *testing.T) {
	cases := []struct {
		payment string
		ext     string
		want    string
	}{
		{"BulkERP_SampleGroup_Demo001014PAY20260110151534.txt.gpg", ".ctrl", "BulkERP_SampleGroup_Demo001014PAY20260110151534.ctrl"},
		{"BulkERP_SampleGroup_Demo001014PAY20260110151534.txt.pgp", ".ctrl", "BulkERP_SampleGroup_Demo001014PAY20260110151534.ctrl"},
		{"BulkERP_SampleGroup_Demo001014PAY20260110151534.txt", ".ctrl", "BulkERP_SampleGroup_Demo001014PAY20260110151534.ctrl"},
		{"BulkERP_SampleGroup_Demo001014PAY20260110151534.txt.gpg", ".ctl", "BulkERP_SampleGroup_Demo001014PAY20260110151534.ctl"},
	}
	for _, tc := range cases {
		if got := ControlFileNameFor(tc.payment, tc.ext); got != tc.want {
			t.Errorf("ControlFileNameFor(%q, %q) = %q, want %q", tc.payment, tc.ext, got, tc.want)
		}
	}
}

func startKeyAuthSFTPServer(t *testing.T, rootDir string, allowedPub ssh.PublicKey) (int, func()) {
	t.Helper()
	hostPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sshConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sshConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						return
					}
					go func(in <-chan *ssh.Request) {
						for req := range in {
							ok := req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp"
							_ = req.Reply(ok, nil)
						}
					}(requests)
					srv, err := pkgsftp.NewServer(ch, pkgsftp.WithServerWorkingDirectory(rootDir))
					if err != nil {
						return
					}
					_ = srv.Serve()
					_ = srv.Close()
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestOutboundEndToEndSSHKeyPGPAutoCtrl(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}

	// Generate SSH keypair (Password = None, matching SCB CTFS BRD v1.5 Page 4)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	privBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal ssh priv: %v", err)
	}
	sshPrivPEM := string(pem.EncodeToMemory(privBlock))

	// Generate PGP keypair
	pgpPub, pgpPriv, err := utils.GeneratePGPKeyPair("SCB Test", "scb@test.local", "")
	if err != nil {
		t.Fatalf("generate pgp: %v", err)
	}

	remoteRoot := t.TempDir()
	uploadDir := filepath.Join(remoteRoot, "outbound", "payment_transaction")
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		t.Fatalf("mkdir uploadDir: %v", err)
	}

	port, stopServer := startKeyAuthSFTPServer(t, remoteRoot, sshPub)
	defer stopServer()

	sourceDir := t.TempDir()
	archiveDir := filepath.Join(sourceDir, "archive")
	paymentBase := "BulkERP_SampleGroup_Demo001014PAY20260110151534.txt"
	paymentContent := "001DEMO PAYMENT CONTENT\r\n999000001\r\n"
	localFile := filepath.Join(sourceDir, paymentBase)
	if err := os.WriteFile(localFile, []byte(paymentContent), 0644); err != nil {
		t.Fatalf("write payment file: %v", err)
	}
	markOutboundFileStable(t, localFile)

	job := &models.OutboundJob{
		ID:                      777,
		Name:                    "SCB BRD v1.5 E2E",
		SourceDir:               sourceDir,
		FilePattern:             "*.txt",
		Protocol:                "sftp",
		RemoteHost:              "127.0.0.1",
		RemotePort:              port,
		RemoteUser:              "ctfssftpuat001.demo",
		RemotePassword:          "", // Password = None per SCB BRD v1.5
		RemoteSSHPrivateKey:     sshPrivPEM,
		RemoteDir:               "outbound/payment_transaction",
		PostAction:              "archive",
		ArchiveDir:              "", // Empty ArchiveDir must automatically default to <SourceDir>/archive
		PGPEnabled:              true,
		PGPRecipientPublicKey:   pgpPub,
		PGPFileExtension:        ".gpg",
		AutoGenerateControlFile: true,
		ControlFileExtension:    ".ctrl",
		StrictOrdering:          true,
	}

	// 1. TestConnection must succeed with SSH Key and empty password
	if err := TestConnection(job); err != nil {
		t.Fatalf("TestConnection with SSH key failed: %v", err)
	}

	// 2. ExecuteJob must encrypt -> upload .txt.gpg -> auto-generate & upload .ctrl -> archive source
	worker := NewWorker(db)
	if err := worker.ExecuteJob(job); err != nil {
		t.Fatalf("ExecuteJob failed: %v", err)
	}

	remoteGPG := filepath.Join(uploadDir, paymentBase+".gpg")
	remoteCtrl := filepath.Join(uploadDir, "BulkERP_SampleGroup_Demo001014PAY20260110151534.ctrl")

	if _, err := os.Stat(remoteGPG); err != nil {
		t.Fatalf("expected encrypted payment file %s on remote SFTP: %v", remoteGPG, err)
	}
	gpgBytes, _ := os.ReadFile(remoteGPG)
	if strings.Contains(string(gpgBytes), "-----BEGIN PGP MESSAGE-----") {
		t.Errorf("expected binary OpenPGP format for .gpg file")
	}
	ctrlBytes, err := os.ReadFile(remoteCtrl)
	if err != nil {
		t.Fatalf("expected auto-generated BRD control file %s on remote SFTP: %v", remoteCtrl, err)
	}
	if strings.TrimSpace(string(ctrlBytes)) != paymentBase+".gpg" {
		t.Errorf("control file content = %q, want %q", strings.TrimSpace(string(ctrlBytes)), paymentBase+".gpg")
	}

	// Verify encrypted file decrypts back to original payment content
	decPath := filepath.Join(t.TempDir(), "decrypted.txt")
	if err := utils.DecryptFilePGP(remoteGPG, decPath, pgpPriv, ""); err != nil {
		t.Fatalf("decrypt remote gpg: %v", err)
	}
	decBytes, _ := os.ReadFile(decPath)
	if string(decBytes) != paymentContent {
		t.Errorf("decrypted content mismatch: got %q, want %q", string(decBytes), paymentContent)
	}

	// Verify source file was archived to default <SourceDir>/archive even when ArchiveDir was empty
	if _, err := os.Stat(filepath.Join(archiveDir, paymentBase)); err != nil {
		t.Errorf("expected source file to be archived: %v", err)
	}
	if _, err := os.Stat(localFile); !os.IsNotExist(err) {
		t.Errorf("expected original source file to be moved out of sourceDir to prevent duplicate sends")
	}
}

func TestOutboundConcurrentExecutionGuard(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	w := NewWorker(db)
	// Simulate job 42 already running
	w.activeJobsMu.Lock()
	w.activeJobs[42] = true
	w.activeJobsMu.Unlock()

	// Calling ExecuteJob for job 42 while active must immediately return nil without error
	if err := w.ExecuteJob(&models.OutboundJob{ID: 42, SourceDir: "Z:/nonexistent"}); err != nil {
		t.Fatalf("expected overlapping ExecuteJob to be skipped cleanly, got: %v", err)
	}
}

func TestFormatSCBPaymentFileName(t *testing.T) {
	ts := time.Date(2026, 1, 10, 15, 15, 34, 0, time.UTC)

	// 1. Non-BulkERP filename gets renamed to exact SCB BRD v1.5 format
	got := FormatSCBPaymentFileName("SCB_TEST_120_MCL_Split_WHT.txt", "SampleGroup", "Demo001", ts)
	want := "BulkERP_SampleGroup_Demo001014PAY20260110151534.txt"
	if got != want {
		t.Errorf("FormatSCBPaymentFileName = %q, want %q", got, want)
	}

	// 2. Already BulkERP_ filename is preserved unchanged
	already := "BulkERP_SampleGroup_Demo001014PAY20260110120000.txt"
	if got := FormatSCBPaymentFileName(already, "SampleGroup", "Demo001", ts); got != already {
		t.Errorf("already BulkERP filename should be preserved, got %q", got)
	}

	// 3. Missing CorpGroup/CorpID keeps original filename
	if got := FormatSCBPaymentFileName("custom.txt", "", "Demo001", ts); got != "custom.txt" {
		t.Errorf("missing corpGroup should keep original filename, got %q", got)
	}
}
