package database

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Sample 2048-bit PGP Keypair (Valid OpenPGP ASCII Armor for testing)
const SamplePGPPublicKey = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBGrrFAkBCACeJ+G0ZRTNoUHLqhOfFgkPpq2QuZ7tEetSXfRQPMMxC4kYl+A5
M4e4jm7I42LPO4XBe8/GSkz5kGM8XUlolQ49GnuAsNNojla7syquuNDqeLihJt+f
svj2etjZhuoZbHPozXJsO0aIeUjPvekMfUGePLEVU9iHTjSaVCOCqWcjwFCnjL8K
fSdJvjLwrtyd7mtap/fTtUbDOzkx3Mf8d+H2uVvyA71JgptCPxEBVYNCHy6WzR2d
EaQA/XglwkUODEHzkyD1O94k8fdNAs6LJ5o+BFloNmYNZfjKMuwTjhCJUNqMvnTp
PkAtwkRU7SKYte8MF3HklSWgJnVg8XMGD0tvABEBAAHNLVNDQiBUZXN0IEtleSAo
MjAyNiBUZXN0IEtleSkgPHNjYkBiYW5rLmNvLnRoPsLAYgQTAQgAFgUCausUCQkQ
1XikbOIbbRMCGwMCGQEAAMDICACQ0EyO8eMtV9JJPKauMTka0609dcGk6ysVYX9n
A0q3S/rGVDpjSG0CaZC0xLGEl2l0ojOGvAHUVQ3RKxhlxb0736j5mnF57j4q1s/u
kwNp5A8yzR9SMeUUdot1jyvB9LbMqc8gOPuVkGjTS3KTw3UIjO0/1BMC0oKO8orE
zvb4DllMwD+3DBcpZ4fNVIHyQK0J1lwB5D/+TzG+t9XlFmmW0fGedzhy2/dIOUag
f1K4OmIzswpX5brlpVBcLiEaFdQ02LIUzjcmDPRMZOWt8Qn88P2HHGkM2oK9Ruqn
4z9gK87r+S7Zt79/IfOgG9jvkf3XUnl/QAmUm+2J+ZCC2ZsszsBNBGrrFAkBCACo
ZU96DL9dMIsdYtS7smiT4ovuEp9/34lF0UznQ3CaaywtVxipqRdFYh06n26LSWGE
Qd5AwxEFDXLdVGT5Jn537fq+t7GeekeH3eJjLlilyfv99G9X8yhlNL+WijaYiQvz
dPJlZe+J4LE2MtBCjnAmE3NlMQa28imjV616bbfd6MaImfyBr2WWoDq/GUqPt3el
cIzjZilRdJknUj/Uz7J6xzDMII61l2CipxNSWSbRf7Wph5IvzQMA6JMfOPVKVBZ1
qKzk1lcDzbZSVo6opjEUtKMbCYIzrjC2KNQtRwhccegoWgRODTAWAdFIa+H+FcjV
753Y2cE5aC9uhf/PvS2HABEBAAHCwF8EGAEIABMFAmrrFAkJENV4pGziG20TAhsM
AABuCggAjDZRm1iqeUM6l7j+ppfCMSMjXYgPUku/l9L4jELdtmPWSOqDsyz0jsIz
/NrE10WDzusaai54qf9DCD5kI/eRM0gmP20OFPLLiaV++vwH7jAueFmJHD66dVfj
CyXdvItjhitZvEh9Zok7oh/Iobvqsbi+nufhOvfYFkfl3VWtEZydzwHpfpJmkofu
gqUlPvKd7vbjutxVDq7+OwDp02YK3GuyHRLPaxI+Dk2WQRxJ/9GgFjV+ITzAc/8l
xt+aC/VUxRnpg+uj3t3BJHDaI8xOovRCDfsgQRV47NkFGufvy6FrKYN+Mxi/zBLk
KOw/RLajC7EIJToLWVU6miKkWTiPSA==
=cyER
-----END PGP PUBLIC KEY BLOCK-----`

const SamplePGPPrivateKey = `-----BEGIN PGP PRIVATE KEY BLOCK-----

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
=P4GS
-----END PGP PRIVATE KEY BLOCK-----`

// SeedUserSummary holds details of an auto-generated user during seeding.
type SeedUserSummary struct {
	ID             int64  `json:"id"`
	Username       string `json:"username"`
	RawPassword    string `json:"raw_password"`
	HashedPassword string `json:"hashed_password"`
	RootDir        string `json:"root_dir"`
	Role           string `json:"role"`
}

// SeedResultSummary holds the overall outcome of the seed operation.
type SeedResultSummary struct {
	Success            bool              `json:"success"`
	Message            string            `json:"message"`
	Users              []SeedUserSummary `json:"users"`
	OutboundJobs       []string          `json:"outbound_jobs"`
	InboundPullJobs    []string          `json:"inbound_pull_jobs"`
	AccountBridges     []string          `json:"account_bridges"`
	DirectoriesCreated []string          `json:"directories_created"`
	SeededAt           string            `json:"seeded_at"`
}

// GenerateRandomPassword creates a 24-character random string containing
// lowercase, uppercase, digits, and special characters,
// then computes its SHA-256 hex string (64 characters) to use as the password.
func GenerateRandomPassword() (raw string, hashed string, err error) {
	const (
		lower   = "abcdefghijklmnopqrstuvwxyz"
		upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		digits  = "0123456789"
		symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"
		all     = lower + upper + digits + symbols
	)

	chars := make([]byte, 24)
	groups := []string{lower, upper, digits, symbols}

	// Guarantee at least 1 character from each category
	for i, g := range groups {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(g))))
		if err != nil {
			return "", "", fmt.Errorf("crypto rand error: %w", err)
		}
		chars[i] = g[n.Int64()]
	}

	// Fill the remaining 20 characters randomly from the combined pool
	for i := len(groups); i < 24; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
		if err != nil {
			return "", "", fmt.Errorf("crypto rand error: %w", err)
		}
		chars[i] = all[n.Int64()]
	}

	// Fisher-Yates cryptographically secure shuffle
	for i := len(chars) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", "", fmt.Errorf("crypto shuffle error: %w", err)
		}
		j := int(jBig.Int64())
		chars[i], chars[j] = chars[j], chars[i]
	}

	raw = string(chars)
	sum := sha256.Sum256([]byte(raw))
	hashed = hex.EncodeToString(sum[:])
	return raw, hashed, nil
}

// SeedInitialData resets and populates the database with initial standard workflows,
// creates secure random 24-char + SHA-256 hashed passwords for users,
// and initializes local directories on disk.
func (d *DB) SeedInitialData() (*SeedResultSummary, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	summary := &SeedResultSummary{
		Success:            true,
		Message:            "สร้างชุดข้อมูลเริ่มต้นระบบ DEV & PROD เรียบร้อยแล้ว",
		Users:              make([]SeedUserSummary, 0, 4),
		OutboundJobs:       make([]string, 0, 2),
		InboundPullJobs:    make([]string, 0, 4),
		AccountBridges:     make([]string, 0, 2),
		DirectoriesCreated: make([]string, 0, 16),
		SeededAt:           time.Now().Format("2006-01-02 15:04:05"),
	}

	// 1. Reset and Recreate Schema
	schema := `
		DROP TABLE IF EXISTS users;
		DROP TABLE IF EXISTS inbound_configs;
		DROP TABLE IF EXISTS outbound_jobs;
		DROP TABLE IF EXISTS inbound_pull_jobs;
		DROP TABLE IF EXISTS account_bridges;
		DROP TABLE IF EXISTS audit_logs;
		DROP TABLE IF EXISTS sftp_security_settings;
		DROP TABLE IF EXISTS sftp_ip_rules;
		DROP TABLE IF EXISTS sftp_ip_failures;
		DROP TABLE IF EXISTS app_metadata;

		CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password TEXT NOT NULL,
			root_dir TEXT NOT NULL,
			enabled INTEGER DEFAULT 1,
			can_list INTEGER NOT NULL DEFAULT 1,
			can_read INTEGER NOT NULL DEFAULT 1,
			can_write INTEGER NOT NULL DEFAULT 1,
			can_delete INTEGER NOT NULL DEFAULT 1,
			can_mkdir INTEGER NOT NULL DEFAULT 1,
			can_rename INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE TABLE IF NOT EXISTS inbound_configs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			protocol TEXT DEFAULT 'sftp',
			sftp_port INTEGER DEFAULT 2222,
			ftp_port INTEGER DEFAULT 2121,
			target_dir TEXT NOT NULL,
			temp_dir TEXT NOT NULL,
			host_key_path TEXT DEFAULT '',
			tls_cert_path TEXT DEFAULT '',
			tls_key_path TEXT DEFAULT '',
			auto_move_enabled INTEGER DEFAULT 1,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE TABLE IF NOT EXISTS outbound_jobs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			cron_expr TEXT NOT NULL,
			source_user_id INTEGER NOT NULL DEFAULT 0,
			source_dir TEXT NOT NULL,
			file_pattern TEXT DEFAULT '*.*',
			protocol TEXT DEFAULT 'sftp',
			remote_host TEXT NOT NULL,
			remote_port INTEGER DEFAULT 22,
			remote_user TEXT NOT NULL,
			remote_password TEXT NOT NULL DEFAULT '',
			remote_ssh_private_key TEXT DEFAULT '',
			remote_ssh_passphrase TEXT DEFAULT '',
			remote_dir TEXT NOT NULL,
			post_action TEXT DEFAULT 'archive',
			archive_dir TEXT DEFAULT '',
			enabled INTEGER DEFAULT 1,
			scb_hash_enabled INTEGER NOT NULL DEFAULT 0,
			scb_hash_mode TEXT DEFAULT 'payment',
			scb_hash_full_report INTEGER NOT NULL DEFAULT 0,
			scb_hash_report_dir TEXT DEFAULT '',
			scb_auto_rename INTEGER NOT NULL DEFAULT 0,
			scb_corp_group TEXT DEFAULT '',
			scb_corp_id TEXT DEFAULT '',
			pgp_enabled INTEGER NOT NULL DEFAULT 0,
			pgp_recipient_public_key TEXT DEFAULT '',
			pgp_signer_private_key TEXT DEFAULT '',
			pgp_signer_passphrase TEXT DEFAULT '',
			pgp_our_public_key TEXT DEFAULT '',
			pgp_file_extension TEXT DEFAULT '.gpg',
			require_control_file INTEGER NOT NULL DEFAULT 0,
			auto_generate_control_file INTEGER NOT NULL DEFAULT 0,
			control_file_extension TEXT DEFAULT '.ctrl',
			strict_ordering INTEGER NOT NULL DEFAULT 1,
			last_run_at DATETIME,
			last_status TEXT DEFAULT 'IDLE',
			last_error TEXT DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE TABLE IF NOT EXISTS inbound_pull_jobs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			cron_expr TEXT NOT NULL,
			protocol TEXT DEFAULT 'sftp',
			remote_host TEXT NOT NULL,
			remote_port INTEGER DEFAULT 22,
			remote_user TEXT NOT NULL,
			remote_password TEXT NOT NULL DEFAULT '',
			remote_ssh_private_key TEXT DEFAULT '',
			remote_ssh_passphrase TEXT DEFAULT '',
			remote_dir TEXT NOT NULL,
			file_pattern TEXT DEFAULT '*.*',
			local_user_id INTEGER NOT NULL DEFAULT 0,
			local_dir TEXT NOT NULL,
			require_control_file INTEGER NOT NULL DEFAULT 0,
			control_file_extension TEXT DEFAULT '.ctrl',
			pgp_decrypt_enabled INTEGER NOT NULL DEFAULT 0,
			pgp_private_key TEXT DEFAULT '',
			pgp_passphrase TEXT DEFAULT '',
			remote_post_action TEXT DEFAULT 'none',
			remote_archive_dir TEXT DEFAULT '',
			enabled INTEGER DEFAULT 1,
			last_run_at DATETIME,
			last_status TEXT DEFAULT 'IDLE',
			last_error TEXT DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE TABLE IF NOT EXISTS account_bridges (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			source_user_id INTEGER NOT NULL,
			source_subfolder TEXT DEFAULT '',
			target_user_id INTEGER NOT NULL,
			target_subfolder TEXT DEFAULT '',
			file_pattern TEXT DEFAULT '*.*',
			pgp_enabled INTEGER NOT NULL DEFAULT 0,
			pgp_recipient_public_key TEXT DEFAULT '',
			pgp_signer_private_key TEXT DEFAULT '',
			pgp_signer_passphrase TEXT DEFAULT '',
			pgp_file_extension TEXT DEFAULT '.gpg',
			post_action TEXT DEFAULT 'archive',
			enabled INTEGER DEFAULT 1,
			last_run_at DATETIME,
			last_status TEXT DEFAULT 'IDLE',
			last_error TEXT DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);

		CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			event_type TEXT NOT NULL,
			protocol TEXT NOT NULL,
			username TEXT DEFAULT '',
			client_ip TEXT DEFAULT '',
			file_name TEXT DEFAULT '',
			file_size INTEGER DEFAULT 0,
			file_hash TEXT DEFAULT '',
			status TEXT NOT NULL,
			details TEXT DEFAULT '',
			timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
			job_id INTEGER NOT NULL DEFAULT 0
		);

		CREATE TABLE IF NOT EXISTS sftp_security_settings (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			ip_mode TEXT NOT NULL DEFAULT 'allow_all',
			lockout_minutes INTEGER NOT NULL DEFAULT 60,
			max_failed_attempts INTEGER NOT NULL DEFAULT 5,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
		INSERT OR IGNORE INTO sftp_security_settings (id, ip_mode) VALUES (1, 'allow_all');
	`

	if _, err := d.conn.Exec(schema); err != nil {
		return nil, fmt.Errorf("failed to initialize schema during seed: %w", err)
	}

	// 2. Base Paths & Folders
	baseTargetDir := filepath.Join(d.dataDir, "inbound")
	baseTempDir := filepath.Join(d.dataDir, "temp")
	_ = os.MkdirAll(baseTargetDir, 0755)
	_ = os.MkdirAll(baseTempDir, 0755)

	// Inbound Config
	_, err := d.conn.Exec(`
		INSERT INTO inbound_configs (id, protocol, sftp_port, ftp_port, target_dir, temp_dir, auto_move_enabled)
		VALUES (1, 'sftp', 2222, 2121, ?, ?, 1)
	`, baseTargetDir, baseTempDir)
	if err != nil {
		return nil, fmt.Errorf("failed to insert inbound_configs: %w", err)
	}

	// 3. User Directories Base
	usersBaseDir := filepath.Join(baseTargetDir, "users")
	_ = os.RemoveAll(usersBaseDir)
	_ = os.MkdirAll(usersBaseDir, 0755)

	// 4. Generate Users with 24-char + SHA-256 Hashed Passwords
	type userSpec struct {
		id        int64
		username  string
		rootDir   string
		role      string
		canDelete int
		canRename int
	}

	specs := []userSpec{
		{id: 1, username: "odoo_dev", rootDir: "users/1", role: "DEV Odoo SFTP Gateway", canDelete: 1, canRename: 1},
		{id: 2, username: "ptvn_dev", rootDir: "users/2", role: "DEV Partner/Vendor Client (PTVN)", canDelete: 1, canRename: 1},
		{id: 3, username: "odoo_prod", rootDir: "users/3", role: "PROD Odoo SFTP Gateway", canDelete: 1, canRename: 1},
		{id: 4, username: "ptvn_prod", rootDir: "users/4", role: "PROD Partner/Vendor Client (PTVN)", canDelete: 1, canRename: 1},
	}

	for _, spec := range specs {
		rawPass, hashedPass, err := GenerateRandomPassword()
		if err != nil {
			return nil, fmt.Errorf("failed to generate password for %s: %w", spec.username, err)
		}

		_, err = d.conn.Exec(`
			INSERT INTO users (id, username, password, root_dir, enabled, can_list, can_read, can_write, can_delete, can_mkdir, can_rename)
			VALUES (?, ?, ?, ?, 1, 1, 1, 1, ?, 1, ?)
		`, spec.id, spec.username, hashedPass, spec.rootDir, spec.canDelete, spec.canRename)
		if err != nil {
			return nil, fmt.Errorf("failed to insert user %s: %w", spec.username, err)
		}

		userFolder := filepath.Join(usersBaseDir, fmt.Sprintf("%d", spec.id))
		_ = os.MkdirAll(filepath.Join(userFolder, "archive"), 0755)
		summary.DirectoriesCreated = append(summary.DirectoriesCreated, userFolder)

		// Create subfolders for Odoo accounts
		if spec.id == 1 || spec.id == 3 {
			toScb := filepath.Join(userFolder, "to_scb")
			toPtvn := filepath.Join(userFolder, "to_ptvn")
			fromScb := filepath.Join(userFolder, "from_scb")
			_ = os.MkdirAll(filepath.Join(toScb, "archive"), 0755)
			_ = os.MkdirAll(filepath.Join(toPtvn, "archive"), 0755)
			_ = os.MkdirAll(filepath.Join(fromScb, "archive"), 0755)

			prefix := "DEV/UAT"
			if spec.id == 3 {
				prefix = "PRODUCTION"
			}

			_ = os.WriteFile(filepath.Join(toScb, fmt.Sprintf("README_%s_TO_SCB.txt", spec.username)), []byte(fmt.Sprintf("[%s] วางไฟล์คำสั่งจ่ายเงิน (Payment File) และไฟล์ .ctrl เพื่อส่งไปยัง SCB\n", prefix)), 0644)
			_ = os.WriteFile(filepath.Join(toPtvn, fmt.Sprintf("README_%s_TO_PTVN.txt", spec.username)), []byte(fmt.Sprintf("[%s] วางไฟล์ส่งต่อไปยัง Partner/Vendor (PTVN) ระบบจะตรวจจับและเข้ารหัสส่งต่อทันที\n", prefix)), 0644)
			_ = os.WriteFile(filepath.Join(fromScb, fmt.Sprintf("README_%s_FROM_SCB.txt", spec.username)), []byte(fmt.Sprintf("[%s] โฟลเดอร์รับไฟล์รายงานขากลับจาก SCB (Return / Advice / Cheque)\nเมื่ออ่านเสร็จแล้วสามารถย้ายไฟล์ไปไว้ที่ archive/ ได้\n", prefix)), 0644)

			summary.DirectoriesCreated = append(summary.DirectoriesCreated, toScb, toPtvn, fromScb)
		}

		summary.Users = append(summary.Users, SeedUserSummary{
			ID:             spec.id,
			Username:       spec.username,
			RawPassword:    rawPass,
			HashedPassword: hashedPass,
			RootDir:        spec.rootDir,
			Role:           spec.role,
		})
	}

	// 5. Create Outbound Push Jobs
	odooDevToScb := filepath.Join(usersBaseDir, "1", "to_scb")
	odooProdToScb := filepath.Join(usersBaseDir, "3", "to_scb")

	devOutboundName := "[DEV] ส่งคำสั่งจ่ายเงินไป SCB UAT (Odoo DEV to SCB UAT)"
	_, err = d.conn.Exec(`
		INSERT INTO outbound_jobs (
			id, name, cron_expr, source_user_id, source_dir, file_pattern, protocol,
			remote_host, remote_port, remote_user, remote_password, remote_dir, post_action, archive_dir,
			enabled, scb_hash_enabled, scb_hash_mode, scb_hash_full_report,
			pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_file_extension,
			require_control_file, auto_generate_control_file, control_file_extension, strict_ordering, last_status
		) VALUES (
			1, ?, '0 0 6-20 * * *', 1, ?, '*.txt', 'sftp',
			'ctfsservice-uat.se.scb.co.th', 22, 'ctfssftpuat001.username', '', '/outbound/payment_transaction/',
			'archive', '', 0, 1, 'payment', 0,
			1, ?, ?, '', '.gpg', 0, 1, '.ctrl', 1, 'IDLE'
		)
	`, devOutboundName, odooDevToScb, SamplePGPPublicKey, SamplePGPPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to insert DEV outbound job: %w", err)
	}
	summary.OutboundJobs = append(summary.OutboundJobs, devOutboundName)

	prodOutboundName := "[PROD] ส่งคำสั่งจ่ายเงินไป SCB Production (Odoo PROD to SCB Production)"
	_, err = d.conn.Exec(`
		INSERT INTO outbound_jobs (
			id, name, cron_expr, source_user_id, source_dir, file_pattern, protocol,
			remote_host, remote_port, remote_user, remote_password, remote_dir, post_action, archive_dir,
			enabled, scb_hash_enabled, scb_hash_mode, scb_hash_full_report,
			pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_file_extension,
			require_control_file, auto_generate_control_file, control_file_extension, strict_ordering, last_status
		) VALUES (
			2, ?, '0 0 6-20 * * *', 3, ?, '*.txt', 'sftp',
			'ctfsservice.scb.co.th', 22, 'ctfssftpprd001.username', '', '/outbound/payment_transaction/',
			'archive', '', 0, 1, 'payment', 0,
			1, ?, ?, '', '.gpg', 0, 1, '.ctrl', 1, 'IDLE'
		)
	`, prodOutboundName, odooProdToScb, SamplePGPPublicKey, SamplePGPPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to insert PROD outbound job: %w", err)
	}
	summary.OutboundJobs = append(summary.OutboundJobs, prodOutboundName)

	// 6. Create Inbound Remote Pull Jobs
	odooDevFromScb := filepath.Join(usersBaseDir, "1", "from_scb")
	odooProdFromScb := filepath.Join(usersBaseDir, "3", "from_scb")

	pullJobs := []struct {
		id          int64
		name        string
		cron        string
		host        string
		user        string
		pass        string
		remoteDir   string
		localUserID int64
		localDir    string
	}{
		{1, "[DEV] SCB Return เช้า: ดึงไฟล์ Payment Return UAT (08:35 น.)", "0 35 8 * * *", "157.85.102.241", "scb_uat_user", "ScbDevPass!2026", "/NASHOME/ascendodoousr/inbound/payment_return_file/", 1, odooDevFromScb},
		{2, "[DEV] SCB Advice บ่าย: ดึงไฟล์ Cheque Status & Advice UAT (15:05 น.)", "0 5 15 * * *", "157.85.102.241", "scb_uat_user", "ScbDevPass!2026", "/NASHOME/ascendodoousr/inbound/advice_file/", 1, odooDevFromScb},
		{3, "[PROD] SCB Return เช้า: ดึงไฟล์ Payment Return Production (08:35 น.)", "0 35 8 * * *", "sftp.scb.co.th", "ascend_scb_prod", "ScbProdSecurePass!2026", "/NASHOME/ascendodoousr/inbound/payment_return_file/", 3, odooProdFromScb},
		{4, "[PROD] SCB Advice บ่าย: ดึงไฟล์ Cheque Status & Advice Production (15:05 น.)", "0 5 15 * * *", "sftp.scb.co.th", "ascend_scb_prod", "ScbProdSecurePass!2026", "/NASHOME/ascendodoousr/inbound/advice_file/", 3, odooProdFromScb},
	}

	for _, pj := range pullJobs {
		_, err = d.conn.Exec(`
			INSERT INTO inbound_pull_jobs (
				id, name, cron_expr, protocol, remote_host, remote_port, remote_user, remote_password,
				remote_dir, file_pattern, local_user_id, local_dir, require_control_file, control_file_extension,
				pgp_decrypt_enabled, pgp_private_key, pgp_passphrase, remote_post_action, enabled, last_status
			) VALUES (
				?, ?, ?, 'sftp', ?, 22, ?, ?,
				?, '*.*', ?, ?, 1, '.ctrl',
				1, ?, '', 'none', 0, 'IDLE'
			)
		`, pj.id, pj.name, pj.cron, pj.host, pj.user, pj.pass, pj.remoteDir, pj.localUserID, pj.localDir, SamplePGPPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to insert pull job %s: %w", pj.name, err)
		}
		summary.InboundPullJobs = append(summary.InboundPullJobs, pj.name)
	}

	// 7. Create Account Relay Bridges (with PGP Enabled by default)
	devBridgeName := "[DEV] ส่งต่อไฟล์ Odoo DEV ให้ PTVN DEV (Realtime Relay)"
	_, err = d.conn.Exec(`
		INSERT INTO account_bridges (
			id, name, source_user_id, source_subfolder, target_user_id, target_subfolder, file_pattern,
			pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_file_extension,
			post_action, enabled, last_status
		) VALUES (
			1, ?, 1, 'to_ptvn', 2, '', '*.*',
			1, ?, ?, '.gpg', 'archive', 1, 'IDLE'
		)
	`, devBridgeName, SamplePGPPublicKey, SamplePGPPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to insert DEV account bridge: %w", err)
	}
	summary.AccountBridges = append(summary.AccountBridges, devBridgeName)

	prodBridgeName := "[PROD] ส่งต่อไฟล์ Odoo PROD ให้ PTVN PROD (Realtime Relay)"
	_, err = d.conn.Exec(`
		INSERT INTO account_bridges (
			id, name, source_user_id, source_subfolder, target_user_id, target_subfolder, file_pattern,
			pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_file_extension,
			post_action, enabled, last_status
		) VALUES (
			2, ?, 3, 'to_ptvn', 4, '', '*.*',
			1, ?, ?, '.gpg', 'archive', 1, 'IDLE'
		)
	`, prodBridgeName, SamplePGPPublicKey, SamplePGPPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to insert PROD account bridge: %w", err)
	}
	summary.AccountBridges = append(summary.AccountBridges, prodBridgeName)

	// 8. Log Audit
	_, _ = d.conn.Exec(`
		INSERT INTO audit_logs (event_type, protocol, username, client_ip, file_name, status, details, timestamp)
		VALUES ('SYSTEM_SEED', 'SYSTEM', 'admin', '127.0.0.1', 'bridge.db', 'SUCCESS', 'Initialized default DEV and PROD workflows with secure auto-generated hashed passwords', CURRENT_TIMESTAMP)
	`)

	return summary, nil
}
