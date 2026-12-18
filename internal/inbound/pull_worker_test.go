package inbound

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
	"testing"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/utils"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestPullConnectionValidation(t *testing.T) {
	// Missing required fields
	err := TestPullConnection(nil)
	if err == nil {
		t.Errorf("expected error for nil job, got nil")
	}

	job := &models.InboundPullJob{}
	err = TestPullConnection(job)
	if err == nil {
		t.Errorf("expected error for empty job, got nil")
	}

	job.RemoteHost = "127.0.0.1"
	job.RemotePort = 22
	job.RemoteUser = "test"
	job.RemotePassword = "secret"
	job.Protocol = "invalid_proto"
	err = TestPullConnection(job)
	if err == nil || err.Error() != "unsupported protocol: invalid_proto" {
		t.Errorf("expected unsupported protocol error, got %v", err)
	}
}

func TestControlFileCandidatesBRD(t *testing.T) {
	cands := ControlFileCandidates("Demo001_20260110_DCP_1700.txt.gpg", ".ctrl")
	if len(cands) == 0 || cands[0] != "Demo001_20260110_DCP_1700.ctrl" {
		t.Fatalf("expected BRD v1.5 control file name first, got: %v", cands)
	}
}

func startPullKeyAuthSFTPServer(t *testing.T, rootDir string, allowedPub ssh.PublicKey) (int, func()) {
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

func TestInboundPullEndToEndSSHKeyAndBRDCtrl(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}

	// SSH keypair (Password = None per SCB BRD v1.5)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	privBlock, _ := ssh.MarshalPrivateKey(priv, "")
	sshPrivPEM := string(pem.EncodeToMemory(privBlock))

	// Customer PGP keypair for decrypting SCB return files
	pgpPub, pgpPriv, err := utils.GeneratePGPKeyPair("Customer", "cust@test.local", "")
	if err != nil {
		t.Fatalf("generate pgp: %v", err)
	}

	remoteRoot := t.TempDir()
	returnDir := filepath.Join(remoteRoot, "inbound", "payment_return_file")
	if err := os.MkdirAll(returnDir, 0755); err != nil {
		t.Fatalf("mkdir returnDir: %v", err)
	}

	// 1. Paired encrypted return file (BRD v1.5 Page 9 naming: .txt.gpg + .ctrl)
	plainSrc := filepath.Join(t.TempDir(), "return_plain.txt")
	returnPlain := "50020260110170000REF\r\n510THB0000000100000000S\r\n59900000001\r\n"
	_ = os.WriteFile(plainSrc, []byte(returnPlain), 0644)
	if err := utils.EncryptFilePGP(plainSrc, filepath.Join(returnDir, "Demo001_20260110_DCP_1700.txt.gpg"), pgpPub, "", ""); err != nil {
		t.Fatalf("encrypt return file: %v", err)
	}
	_ = os.WriteFile(filepath.Join(returnDir, "Demo001_20260110_DCP_1700.ctrl"), []byte("Demo001_20260110_DCP_1700.txt.gpg\r\n"), 0644)

	// 2. Paired 0-byte return file (BRD v1.5 Page 9: no transactions in cycle)
	_ = os.WriteFile(filepath.Join(returnDir, "Demo001_20260110_MCL_1700.txt.gpg"), []byte{}, 0644)
	_ = os.WriteFile(filepath.Join(returnDir, "Demo001_20260110_MCL_1700.ctrl"), []byte("Demo001_20260110_MCL_1700.txt.gpg\r\n"), 0644)

	// 3. Unpaired file (missing .ctrl -> must NOT be pulled)
	_ = os.WriteFile(filepath.Join(returnDir, "Demo001_20260110_BNT_1700.txt.gpg"), []byte("unpaired"), 0644)

	port, stopServer := startPullKeyAuthSFTPServer(t, remoteRoot, sshPub)
	defer stopServer()

	localDir := t.TempDir()
	job := &models.InboundPullJob{
		ID:                   888,
		Name:                 "SCB Return Pull BRD v1.5",
		Protocol:             "sftp",
		RemoteHost:           "127.0.0.1",
		RemotePort:           port,
		RemoteUser:           "ctfssftpuat001.demo",
		RemotePassword:       "", // Password = None
		RemoteSSHPrivateKey:  sshPrivPEM,
		RemoteDir:            "inbound/payment_return_file",
		FilePattern:          "*.gpg",
		LocalDir:             localDir,
		RequireControlFile:   true,
		ControlFileExtension: ".ctrl",
		PGPDecryptEnabled:    true,
		PGPPrivateKey:        pgpPriv,
		RemotePostAction:     "none",
	}

	if err := TestPullConnection(job); err != nil {
		t.Fatalf("TestPullConnection with SSH key failed: %v", err)
	}

	worker := NewPullWorker(db)
	if err := worker.ExecuteJob(job); err != nil {
		t.Fatalf("ExecuteJob failed: %v", err)
	}

	// Verify decrypted DCP return file
	gotDCP, err := os.ReadFile(filepath.Join(localDir, "Demo001_20260110_DCP_1700.txt"))
	if err != nil {
		t.Fatalf("expected decrypted DCP return file: %v", err)
	}
	if string(gotDCP) != returnPlain {
		t.Errorf("decrypted DCP content mismatch: got %q, want %q", string(gotDCP), returnPlain)
	}

	// Verify 0-byte MCL file pulled cleanly
	mclInfo, err := os.Stat(filepath.Join(localDir, "Demo001_20260110_MCL_1700.txt.gpg"))
	if err != nil || mclInfo.Size() != 0 {
		t.Errorf("expected 0-byte MCL return file, err=%v", err)
	}

	// Verify unpaired BNT file was NOT pulled
	if _, err := os.Stat(filepath.Join(localDir, "Demo001_20260110_BNT_1700.txt.gpg")); !os.IsNotExist(err) {
		t.Errorf("unpaired BNT file should NOT have been pulled without .ctrl")
	}
}
