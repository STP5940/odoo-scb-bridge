package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"odoo-scb-bridge/internal/models"

	_ "modernc.org/sqlite"
)

type DB struct {
	conn    *sql.DB
	dataDir string
	mu      sync.RWMutex
}

var (
	instance *DB
	once     sync.Once
)

// Init initializes the SQLite database at dbPath and runs migrations
func Init(dbPath string) (*DB, error) {
	var err error
	once.Do(func() {
		var dsn string
		var dir string
		if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
			dsn = fmt.Sprintf("%s?_pragma=busy_timeout(5000)", dbPath)
			dir = "."
		} else {
			// Ensure parent directory exists
			dbPath, err = filepath.Abs(dbPath)
			if err != nil {
				return
			}
			dir = filepath.Dir(dbPath)
			if err = os.MkdirAll(dir, 0755); err != nil {
				return
			}
			dsn = fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)", dbPath)
		}
		var conn *sql.DB
		conn, err = sql.Open("sqlite", dsn)
		if err != nil {
			return
		}

		conn.SetMaxOpenConns(1) // SQLite works best with 1 open connection for writes

		d := &DB{conn: conn, dataDir: dir}
		if err = d.migrate(); err != nil {
			return
		}

		instance = d
	})

	if err != nil {
		return nil, fmt.Errorf("failed to init database: %w", err)
	}
	return instance, nil
}

// Get returns the singleton DB instance
func Get() *DB {
	return instance
}

// migrate creates tables if they don't exist and seeds defaults
func (d *DB) migrate() error {
	schema := `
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

	CREATE TABLE IF NOT EXISTS app_metadata (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS sftp_security_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		ip_mode TEXT NOT NULL DEFAULT 'allow_all',
		lockout_minutes INTEGER NOT NULL DEFAULT 60,
		max_failed_attempts INTEGER NOT NULL DEFAULT 5,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	INSERT OR IGNORE INTO sftp_security_settings (id, ip_mode) VALUES (1, 'allow_all');

	CREATE TABLE IF NOT EXISTS sftp_ip_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		cidr TEXT NOT NULL,
		action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
		expires_at DATETIME,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(cidr, action)
	);

	CREATE TABLE IF NOT EXISTS sftp_ip_failures (
		ip TEXT PRIMARY KEY,
		username TEXT NOT NULL DEFAULT '',
		failed_attempts INTEGER NOT NULL DEFAULT 0,
		window_started_at DATETIME,
		blocked_until DATETIME,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS mcp_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		enabled INTEGER NOT NULL DEFAULT 0,
		listen_addr TEXT NOT NULL DEFAULT '127.0.0.1:9528',
		allowed_cidrs TEXT NOT NULL DEFAULT '127.0.0.1/32,::1/128,100.64.0.0/10',
		allow_actions INTEGER NOT NULL DEFAULT 0,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	INSERT OR IGNORE INTO mcp_settings (id, enabled) VALUES (1, 0);

	CREATE TABLE IF NOT EXISTS mcp_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		token_hash TEXT UNIQUE NOT NULL,
		token_prefix TEXT NOT NULL,
		allow_actions INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_used_at DATETIME
	);
	CREATE INDEX IF NOT EXISTS idx_mcp_tokens_hash ON mcp_tokens(token_hash);

	CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs(event_type);
	CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);
	CREATE INDEX IF NOT EXISTS idx_audit_logs_username ON audit_logs(username);
	CREATE INDEX IF NOT EXISTS idx_sftp_ip_rules_cidr ON sftp_ip_rules(cidr);
	CREATE INDEX IF NOT EXISTS idx_sftp_ip_failures_blocked_until ON sftp_ip_failures(blocked_until);
	`

	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec(schema)
	if err != nil {
		return fmt.Errorf("migration error: %w", err)
	}
	if err := ensureOutboundSourceUserColumn(d.conn); err != nil {
		return fmt.Errorf("migrate outbound source user: %w", err)
	}
	if err := ensureOutboundPGPColumns(d.conn); err != nil {
		return fmt.Errorf("migrate outbound pgp columns: %w", err)
	}
	if err := ensureOutboundPairingColumns(d.conn); err != nil {
		return fmt.Errorf("migrate outbound pairing columns: %w", err)
	}
	if err := ensureOutboundSCBColumns(d.conn); err != nil {
		return fmt.Errorf("migrate outbound scb columns: %w", err)
	}
	if err := ensureAuditLogJobIDColumn(d.conn); err != nil {
		return fmt.Errorf("migrate audit log job id: %w", err)
	}
	if err := ensureInboundPullLocalUserColumn(d.conn); err != nil {
		return fmt.Errorf("migrate inbound pull local user: %w", err)
	}
	if err := ensureInboundPullSSHColumns(d.conn); err != nil {
		return fmt.Errorf("migrate inbound pull ssh columns: %w", err)
	}
	if err := ensureAccountBridgeSubfolderColumns(d.conn); err != nil {
		return fmt.Errorf("migrate account bridge subfolders: %w", err)
	}
	if err := backfillOutboundLogJobIDs(d.conn); err != nil {
		return fmt.Errorf("associate existing outbound logs with jobs: %w", err)
	}
	// Existing accounts retain their previous unrestricted behavior until an
	// administrator reviews their individual permissions in the UI.
	for _, column := range []string{"can_list", "can_read", "can_write", "can_delete", "can_mkdir", "can_rename"} {
		if err := ensureUserPermissionColumn(d.conn, column); err != nil {
			return fmt.Errorf("migrate user permission %s: %w", column, err)
		}
	}
	if err := ensureSFTPSecurityLockoutColumn(d.conn); err != nil {
		return fmt.Errorf("migrate sftp security lockout duration: %w", err)
	}
	if err := ensureSFTPSecurityMaxAttemptsColumn(d.conn); err != nil {
		return fmt.Errorf("migrate sftp security max attempts: %w", err)
	}
	if _, err := d.conn.Exec(`UPDATE users SET root_dir='users/' || id`); err != nil {
		return fmt.Errorf("migrate user home directories: %w", err)
	}

	// Seed default inbound config if not present
	var count int
	err = d.conn.QueryRow("SELECT COUNT(*) FROM inbound_configs").Scan(&count)
	if err == nil && count == 0 {
		targetDir := filepath.Join(d.dataDir, "inbound")
		tempDir := filepath.Join(d.dataDir, "temp")
		os.MkdirAll(targetDir, 0755)
		os.MkdirAll(tempDir, 0755)

		_, _ = d.conn.Exec(`
			INSERT INTO inbound_configs (protocol, sftp_port, ftp_port, target_dir, temp_dir, auto_move_enabled)
			VALUES ('sftp', 2222, 2121, ?, ?, 1)
		`, targetDir, tempDir)

		// Seed initial audit log event
		_, _ = d.conn.Exec(`
			INSERT INTO audit_logs (event_type, protocol, username, client_ip, file_name, status, details, timestamp)
			VALUES ('SYSTEM', 'INIT', 'admin', '127.0.0.1', 'system_init.db', 'SUCCESS', 'Database and service initialized', CURRENT_TIMESTAMP)
		`)
	}

	return d.repairWorkingDirectoryInboundPaths()
}

// repairWorkingDirectoryInboundPaths fixes defaults created by older versions
// while running as a Windows service, whose working directory is System32.
// Customized paths are preserved unless they exactly match that old default.
func (d *DB) repairWorkingDirectoryInboundPaths() error {
	workingDir, err := os.Getwd()
	if err != nil {
		return err
	}
	legacyTarget := filepath.Join(workingDir, "data", "inbound")
	legacyTemp := filepath.Join(workingDir, "data", "temp")
	correctTarget := filepath.Join(d.dataDir, "inbound")
	correctTemp := filepath.Join(d.dataDir, "temp")

	var id int64
	var targetDir, tempDir string
	err = d.conn.QueryRow("SELECT id, target_dir, temp_dir FROM inbound_configs LIMIT 1").Scan(&id, &targetDir, &tempDir)
	if err != nil {
		return err
	}
	changed := false
	if sameFilesystemPath(targetDir, legacyTarget) && !sameFilesystemPath(targetDir, correctTarget) {
		targetDir = correctTarget
		if err := os.MkdirAll(targetDir, 0755); err != nil {
			return fmt.Errorf("create inbound target folder: %w", err)
		}
		changed = true
	}
	if sameFilesystemPath(tempDir, legacyTemp) && !sameFilesystemPath(tempDir, correctTemp) {
		tempDir = correctTemp
		if err := os.MkdirAll(tempDir, 0755); err != nil {
			return fmt.Errorf("create inbound temp folder: %w", err)
		}
		changed = true
	}
	if !changed {
		return d.ensureUserHomeDirectories(targetDir)
	}
	if _, err = d.conn.Exec("UPDATE inbound_configs SET target_dir=?, temp_dir=? WHERE id=?", targetDir, tempDir, id); err != nil {
		return err
	}
	return d.ensureUserHomeDirectories(targetDir)
}

func (d *DB) ensureUserHomeDirectories(targetDir string) error {
	rows, err := d.conn.Query("SELECT root_dir FROM users")
	if err != nil {
		return err
	}
	var directories []string
	for rows.Next() {
		var rootDir string
		if err := rows.Scan(&rootDir); err != nil {
			rows.Close()
			return err
		}
		relative := filepath.Clean(filepath.FromSlash(rootDir))
		if relative == "." || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			rows.Close()
			return fmt.Errorf("invalid SFTP user home path %q", rootDir)
		}
		directories = append(directories, filepath.Join(targetDir, relative))
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0750); err != nil {
			return fmt.Errorf("create SFTP user home folder: %w", err)
		}
	}
	return nil
}

func sameFilesystemPath(first, second string) bool {
	first = filepath.Clean(first)
	second = filepath.Clean(second)
	if os.PathSeparator == '\\' {
		return strings.EqualFold(first, second)
	}
	return first == second
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func ensureUserPermissionColumn(conn *sql.DB, column string) error {
	rows, err := conn.Query("PRAGMA table_info(users)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == column {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = conn.Exec("ALTER TABLE users ADD COLUMN " + column + " INTEGER NOT NULL DEFAULT 1")
	return err
}

func ensureSFTPSecurityLockoutColumn(conn *sql.DB) error {
	rows, err := conn.Query("PRAGMA table_info(sftp_security_settings)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "lockout_minutes" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = conn.Exec("ALTER TABLE sftp_security_settings ADD COLUMN lockout_minutes INTEGER NOT NULL DEFAULT 60")
	return err
}

func ensureSFTPSecurityMaxAttemptsColumn(conn *sql.DB) error {
	rows, err := conn.Query("PRAGMA table_info(sftp_security_settings)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "max_failed_attempts" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = conn.Exec("ALTER TABLE sftp_security_settings ADD COLUMN max_failed_attempts INTEGER NOT NULL DEFAULT 5")
	return err
}

func ensureOutboundSourceUserColumn(conn *sql.DB) error {
	rows, err := conn.Query("PRAGMA table_info(outbound_jobs)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "source_user_id" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = conn.Exec("ALTER TABLE outbound_jobs ADD COLUMN source_user_id INTEGER NOT NULL DEFAULT 0")
	return err
}

func ensureOutboundPairingColumns(conn *sql.DB) error {
	cols := map[string]string{
		"require_control_file":       "INTEGER NOT NULL DEFAULT 0",
		"auto_generate_control_file": "INTEGER NOT NULL DEFAULT 0",
		"control_file_extension":     "TEXT DEFAULT '.ctrl'",
		"strict_ordering":            "INTEGER NOT NULL DEFAULT 1",
	}
	return ensureTableColumns(conn, "outbound_jobs", cols)
}

func ensureOutboundSCBColumns(conn *sql.DB) error {
	cols := map[string]string{
		"remote_ssh_private_key": "TEXT DEFAULT ''",
		"remote_ssh_passphrase":  "TEXT DEFAULT ''",
		"scb_hash_enabled":       "INTEGER NOT NULL DEFAULT 0",
		"scb_hash_mode":          "TEXT DEFAULT 'payment'",
		"scb_hash_full_report":   "INTEGER NOT NULL DEFAULT 0",
		"scb_hash_report_dir":    "TEXT DEFAULT ''",
		"scb_auto_rename":        "INTEGER NOT NULL DEFAULT 0",
		"scb_corp_group":         "TEXT DEFAULT ''",
		"scb_corp_id":            "TEXT DEFAULT ''",
	}
	return ensureTableColumns(conn, "outbound_jobs", cols)
}

func ensureInboundPullSSHColumns(conn *sql.DB) error {
	cols := map[string]string{
		"remote_ssh_private_key": "TEXT DEFAULT ''",
		"remote_ssh_passphrase":  "TEXT DEFAULT ''",
	}
	return ensureTableColumns(conn, "inbound_pull_jobs", cols)
}

func ensureTableColumns(conn *sql.DB, table string, cols map[string]string) error {
	existing := make(map[string]bool)
	rows, err := conn.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for col, colDef := range cols {
		if !existing[col] {
			if _, err := conn.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, col, colDef)); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureOutboundPGPColumns(conn *sql.DB) error {
	cols := map[string]string{
		"pgp_enabled":              "INTEGER NOT NULL DEFAULT 0",
		"pgp_recipient_public_key": "TEXT DEFAULT ''",
		"pgp_signer_private_key":   "TEXT DEFAULT ''",
		"pgp_signer_passphrase":   "TEXT DEFAULT ''",
		"pgp_our_public_key":       "TEXT DEFAULT ''",
		"pgp_file_extension":      "TEXT DEFAULT '.pgp'",
	}
	existing := make(map[string]bool)
	rows, err := conn.Query("PRAGMA table_info(outbound_jobs)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for col, colDef := range cols {
		if !existing[col] {
			if _, err := conn.Exec(fmt.Sprintf("ALTER TABLE outbound_jobs ADD COLUMN %s %s", col, colDef)); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureInboundPullLocalUserColumn(conn *sql.DB) error {
	rows, err := conn.Query("PRAGMA table_info(inbound_pull_jobs)")
	if err != nil {
		return err
	}
	defer rows.Close()

	hasCol := false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dfltValue interface{}
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return err
		}
		if strings.EqualFold(name, "local_user_id") {
			hasCol = true
			break
		}
	}
	if !hasCol {
		if _, err := conn.Exec("ALTER TABLE inbound_pull_jobs ADD COLUMN local_user_id INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	return nil
}

func ensureAccountBridgeSubfolderColumns(conn *sql.DB) error {
	rows, err := conn.Query("PRAGMA table_info(account_bridges)")
	if err != nil {
		return err
	}
	defer rows.Close()

	hasSourceSub := false
	hasTargetSub := false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dfltValue interface{}
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return err
		}
		if strings.EqualFold(name, "source_subfolder") {
			hasSourceSub = true
		}
		if strings.EqualFold(name, "target_subfolder") {
			hasTargetSub = true
		}
	}
	if !hasSourceSub {
		if _, err := conn.Exec("ALTER TABLE account_bridges ADD COLUMN source_subfolder TEXT DEFAULT ''"); err != nil {
			return err
		}
	}
	if !hasTargetSub {
		if _, err := conn.Exec("ALTER TABLE account_bridges ADD COLUMN target_subfolder TEXT DEFAULT ''"); err != nil {
			return err
		}
	}
	return nil
}

func ensureAuditLogJobIDColumn(conn *sql.DB) error {
	rows, err := conn.Query("PRAGMA table_info(audit_logs)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == "job_id" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = conn.Exec("ALTER TABLE audit_logs ADD COLUMN job_id INTEGER NOT NULL DEFAULT 0")
	return err
}

func backfillOutboundLogJobIDs(conn *sql.DB) error {
	rows, err := conn.Query(`SELECT id, protocol, remote_user, remote_host, remote_port, remote_dir FROM outbound_jobs`)
	if err != nil {
		return err
	}
	type outboundLogKey struct {
		protocol, username, host, remoteDir string
		port                                int
	}
	type outboundLogJob struct {
		id  int64
		key outboundLogKey
	}
	var jobs []outboundLogJob
	counts := make(map[outboundLogKey]int)
	for rows.Next() {
		var job outboundLogJob
		if err := rows.Scan(&job.id, &job.key.protocol, &job.key.username, &job.key.host, &job.key.port, &job.key.remoteDir); err != nil {
			rows.Close()
			return err
		}
		job.key.protocol = strings.ToLower(job.key.protocol)
		jobs = append(jobs, job)
		counts[job.key]++
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, job := range jobs {
		if counts[job.key] != 1 {
			continue
		}
		prefix := fmt.Sprintf("Pushed to %s:%d/%s", job.key.host, job.key.port, job.key.remoteDir)
		if _, err := conn.Exec(`UPDATE audit_logs SET job_id=? WHERE job_id=0 AND event_type='OUTBOUND_FILE' AND LOWER(protocol)=LOWER(?) AND username=? AND substr(details, 1, length(?))=?`, job.id, job.key.protocol, job.key.username, prefix, prefix); err != nil {
			return err
		}
	}
	return nil
}

// LogAudit inserts a new event record
func (d *DB) LogAudit(log models.AuditLog) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.internalLogAudit(log)
}

// RecordAppVersion logs the initial version or a version change once per version.
func (d *DB) RecordAppVersion(version string) error {
	return d.RecordAppVersionAt(version, time.Time{})
}

// RecordAppVersionAt uses installedAt for the audit timestamp when it is available.
func (d *DB) RecordAppVersionAt(version string, installedAt time.Time) error {
	if version == "" {
		return fmt.Errorf("application version is empty")
	}
	if installedAt.IsZero() {
		installedAt = time.Now()
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var previous string
	err = tx.QueryRow(`SELECT value FROM app_metadata WHERE key='app_version'`).Scan(&previous)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && previous == version {
		return tx.Commit()
	}

	details := "Current application version: " + version
	if previous != "" {
		details = "Application version changed from " + previous + " to " + version
	}
	now := time.Now()
	if _, err := tx.Exec(`INSERT INTO app_metadata (key, value, updated_at) VALUES ('app_version', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, version, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs (event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp)
		VALUES ('APP_VERSION', 'SYSTEM', 'system', '', '', 0, '', 'SUCCESS', ?, ?)`, details, installedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) internalLogAudit(log models.AuditLog) error {
	query := `
		INSERT INTO audit_logs (event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	ts := log.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	_, err := d.conn.Exec(query, log.EventType, log.Protocol, log.Username, log.ClientIP, log.FileName, log.FileSize, log.FileHash, log.Status, log.Details, ts, log.JobID)
	return err
}

// GetRecentLogs retrieves a page of audit logs with an optional event filter.
func (d *DB) GetRecentLogs(limit int, eventType string, offsets ...int) ([]models.AuditLog, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	offset := 0
	if len(offsets) > 0 && offsets[0] > 0 {
		offset = offsets[0]
	}

	var rows *sql.Rows
	var err error

	if eventType != "" {
		rows, err = d.conn.Query("SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs WHERE event_type = ? ORDER BY id DESC LIMIT ? OFFSET ?", eventType, limit, offset)
	} else {
		rows, err = d.conn.Query("SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?", limit, offset)
	}

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var l models.AuditLog
		if err := rows.Scan(&l.ID, &l.EventType, &l.Protocol, &l.Username, &l.ClientIP, &l.FileName, &l.FileSize, &l.FileHash, &l.Status, &l.Details, &l.Timestamp, &l.JobID); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, nil
}

// CountLogs returns the number of audit logs matching an optional event filter.
func (d *DB) CountLogs(eventType string) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var count int
	var err error
	if eventType != "" {
		err = d.conn.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE event_type = ?", eventType).Scan(&count)
	} else {
		err = d.conn.QueryRow("SELECT COUNT(*) FROM audit_logs").Scan(&count)
	}
	return count, err
}

// GetRecentLogsFiltered retrieves audit logs filtered by event type, username, search keyword, and optional search column.
func (d *DB) GetRecentLogsFiltered(limit int, eventType, username, search, searchColumn string, offset int) ([]models.AuditLog, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	query := `SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs WHERE 1=1`
	args := make([]interface{}, 0, 14)
	if eventType != "" {
		query += ` AND event_type = ?`
		args = append(args, eventType)
	}
	if username != "" {
		query += ` AND username = ?`
		args = append(args, username)
	}
	if search != "" {
		clause, searchArgs := buildSearchFilter(search, searchColumn)
		query += clause
		args = append(args, searchArgs...)
	}
	query += ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := d.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var item models.AuditLog
		if err := rows.Scan(&item.ID, &item.EventType, &item.Protocol, &item.Username, &item.ClientIP, &item.FileName, &item.FileSize, &item.FileHash, &item.Status, &item.Details, &item.Timestamp, &item.JobID); err != nil {
			return nil, err
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}

func (d *DB) CountLogsFiltered(eventType, username, search, searchColumn string) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	query := `SELECT COUNT(*) FROM audit_logs WHERE 1=1`
	args := make([]interface{}, 0, 12)
	if eventType != "" {
		query += ` AND event_type = ?`
		args = append(args, eventType)
	}
	if username != "" {
		query += ` AND username = ?`
		args = append(args, username)
	}
	if search != "" {
		clause, searchArgs := buildSearchFilter(search, searchColumn)
		query += clause
		args = append(args, searchArgs...)
	}
	var count int
	err := d.conn.QueryRow(query, args...).Scan(&count)
	return count, err
}

func buildSearchFilter(search, searchColumn string) (string, []interface{}) {
	term := "%" + search + "%"
	mappedStatus := mapThaiStatus(search)

	switch searchColumn {
	case "timestamp":
		return ` AND timestamp LIKE ?`, []interface{}{term}
	case "event_type":
		return ` AND event_type LIKE ?`, []interface{}{term}
	case "protocol":
		return ` AND protocol LIKE ?`, []interface{}{term}
	case "user_ip":
		return ` AND (username LIKE ? OR client_ip LIKE ?)`, []interface{}{term, term}
	case "file_details":
		return ` AND (file_name LIKE ? OR details LIKE ?)`, []interface{}{term, term}
	case "file_hash":
		return ` AND file_hash LIKE ?`, []interface{}{term}
	case "status":
		if mappedStatus != "" {
			return ` AND (status LIKE ? OR status LIKE ?)`, []interface{}{term, "%" + mappedStatus + "%"}
		}
		return ` AND status LIKE ?`, []interface{}{term}
	default:
		// Search across all columns (including timestamp, event_type, protocol, user, ip, file, details, hash, status)
		if mappedStatus != "" {
			return ` AND (timestamp LIKE ? OR event_type LIKE ? OR protocol LIKE ? OR username LIKE ? OR client_ip LIKE ? OR file_name LIKE ? OR details LIKE ? OR file_hash LIKE ? OR status LIKE ? OR status LIKE ?)`,
				[]interface{}{term, term, term, term, term, term, term, term, term, "%" + mappedStatus + "%"}
		}
		return ` AND (timestamp LIKE ? OR event_type LIKE ? OR protocol LIKE ? OR username LIKE ? OR client_ip LIKE ? OR file_name LIKE ? OR details LIKE ? OR file_hash LIKE ? OR status LIKE ?)`,
			[]interface{}{term, term, term, term, term, term, term, term, term}
	}
}

func mapThaiStatus(search string) string {
	s := strings.TrimSpace(strings.ToLower(search))
	switch s {
	case "สำเร็จ", "success":
		return "SUCCESS"
	case "คำเตือน", "เตือน", "warning":
		return "WARNING"
	case "ถูกล็อก", "ล็อก", "locked", "lock":
		return "LOCKED"
	case "ถูกบล็อก", "บล็อก", "blocked", "block":
		return "BLOCKED"
	case "ปลดบล็อก", "ปลดล็อค", "unblocked", "unblock":
		return "UNBLOCKED"
	case "ล้มเหลว", "failed", "fail":
		return "FAILED"
	case "ผิดพลาด", "error":
		return "ERROR"
	default:
		return ""
	}
}

// GetOutboundJobLogs returns transfer logs linked to one outbound job only.
func (d *DB) GetOutboundJobLogs(jobID int64, limit, offset int) ([]models.AuditLog, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.conn.Query(`SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs WHERE job_id = ? AND event_type = 'OUTBOUND_FILE' ORDER BY id DESC LIMIT ? OFFSET ?`, jobID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var item models.AuditLog
		if err := rows.Scan(&item.ID, &item.EventType, &item.Protocol, &item.Username, &item.ClientIP, &item.FileName, &item.FileSize, &item.FileHash, &item.Status, &item.Details, &item.Timestamp, &item.JobID); err != nil {
			return nil, err
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}

func (d *DB) CountOutboundJobLogs(jobID int64) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var count int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE job_id = ? AND event_type = 'OUTBOUND_FILE'`, jobID).Scan(&count)
	return count, err
}

// GetInboundPullJobLogs returns transfer logs linked to one inbound remote pull job.
func (d *DB) GetInboundPullJobLogs(jobID int64, limit, offset int) ([]models.AuditLog, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.conn.Query(`SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs WHERE job_id = ? AND event_type = 'INBOUND_FILE' ORDER BY id DESC LIMIT ? OFFSET ?`, jobID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var item models.AuditLog
		if err := rows.Scan(&item.ID, &item.EventType, &item.Protocol, &item.Username, &item.ClientIP, &item.FileName, &item.FileSize, &item.FileHash, &item.Status, &item.Details, &item.Timestamp, &item.JobID); err != nil {
			return nil, err
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}

func (d *DB) CountInboundPullJobLogs(jobID int64) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var count int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE job_id = ? AND event_type = 'INBOUND_FILE'`, jobID).Scan(&count)
	return count, err
}

// GetAccountBridgeLogs returns transfer logs linked to one account relay bridge.
func (d *DB) GetAccountBridgeLogs(bridgeID int64, limit, offset int) ([]models.AuditLog, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.conn.Query(`SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs WHERE job_id = ? AND event_type = 'ACCOUNT_BRIDGE' ORDER BY id DESC LIMIT ? OFFSET ?`, bridgeID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var item models.AuditLog
		if err := rows.Scan(&item.ID, &item.EventType, &item.Protocol, &item.Username, &item.ClientIP, &item.FileName, &item.FileSize, &item.FileHash, &item.Status, &item.Details, &item.Timestamp, &item.JobID); err != nil {
			return nil, err
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}

func (d *DB) CountAccountBridgeLogs(bridgeID int64) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var count int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE job_id = ? AND event_type = 'ACCOUNT_BRIDGE'`, bridgeID).Scan(&count)
	return count, err
}

func (d *DB) GetSFTPAccessControl() (models.SFTPSecuritySettings, []models.SFTPIPRule, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	settings := models.SFTPSecuritySettings{LockoutMinutes: 60, MaxFailedAttempts: 5}
	if err := d.conn.QueryRow(`SELECT ip_mode, lockout_minutes, max_failed_attempts FROM sftp_security_settings WHERE id=1`).Scan(&settings.IPMode, &settings.LockoutMinutes, &settings.MaxFailedAttempts); err != nil {
		return settings, nil, err
	}
	if settings.LockoutMinutes <= 0 {
		settings.LockoutMinutes = 60
	}
	if settings.MaxFailedAttempts < 0 {
		settings.MaxFailedAttempts = 5
	}
	rows, err := d.conn.Query(`SELECT id, cidr, action, expires_at, created_at FROM sftp_ip_rules WHERE expires_at IS NULL OR expires_at > ? ORDER BY id DESC`, time.Now())
	if err != nil {
		return settings, nil, err
	}
	defer rows.Close()
	rules := make([]models.SFTPIPRule, 0)
	for rows.Next() {
		var rule models.SFTPIPRule
		var expires sql.NullTime
		if err := rows.Scan(&rule.ID, &rule.CIDR, &rule.Action, &expires, &rule.CreatedAt); err != nil {
			return settings, nil, err
		}
		rule.Permanent = !expires.Valid
		if expires.Valid {
			t := expires.Time
			rule.ExpiresAt = &t
		}
		rules = append(rules, rule)
	}
	return settings, rules, rows.Err()
}

func (d *DB) SetSFTPIPMode(mode string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`UPDATE sftp_security_settings SET ip_mode=?, updated_at=CURRENT_TIMESTAMP WHERE id=1`, mode)
	return err
}

func (d *DB) SetSFTPSecuritySettings(mode string, lockoutMinutes, maxFailedAttempts int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if lockoutMinutes <= 0 {
		lockoutMinutes = 60
	}
	if maxFailedAttempts < 0 {
		maxFailedAttempts = 5
	}
	_, err := d.conn.Exec(`UPDATE sftp_security_settings SET ip_mode=?, lockout_minutes=?, max_failed_attempts=?, updated_at=CURRENT_TIMESTAMP WHERE id=1`, mode, lockoutMinutes, maxFailedAttempts)
	return err
}

func (d *DB) AddSFTPIPRule(cidr, action string, expiresAt *time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`INSERT INTO sftp_ip_rules (cidr, action, expires_at) VALUES (?, ?, ?)`, cidr, action, expiresAt)
	return err
}

func (d *DB) DeleteSFTPIPRule(id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	result, err := d.conn.Exec(`DELETE FROM sftp_ip_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (d *DB) GetSFTPIPBlockedUntil(ip string) (time.Time, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var blockedUntil sql.NullTime
	err := d.conn.QueryRow(`SELECT blocked_until FROM sftp_ip_failures WHERE ip=?`, ip).Scan(&blockedUntil)
	if err == sql.ErrNoRows || (err == nil && !blockedUntil.Valid) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return blockedUntil.Time, err
}

// RecordSFTPAuthFailure applies a per-IP threshold: failed attempts in fifteen minutes block the IP for the configured duration.
func (d *DB) RecordSFTPAuthFailure(ip, username string, now time.Time) (bool, bool, int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var failures int
	var windowStarted, blockedUntil sql.NullTime
	err := d.conn.QueryRow(`SELECT failed_attempts, window_started_at, blocked_until FROM sftp_ip_failures WHERE ip=?`, ip).Scan(&failures, &windowStarted, &blockedUntil)
	if err != nil && err != sql.ErrNoRows {
		return false, false, 0, err
	}
	if blockedUntil.Valid && blockedUntil.Time.After(now) {
		return true, false, int(blockedUntil.Time.Sub(now).Seconds() + 0.999), nil
	}
	if !windowStarted.Valid || now.Sub(windowStarted.Time) > 15*time.Minute || blockedUntil.Valid {
		failures = 0
		windowStarted = sql.NullTime{Time: now, Valid: true}
	}
	failures++

	var lockoutMinutes, maxAttempts int
	if err := d.conn.QueryRow(`SELECT lockout_minutes, max_failed_attempts FROM sftp_security_settings WHERE id=1`).Scan(&lockoutMinutes, &maxAttempts); err != nil {
		lockoutMinutes = 60
		maxAttempts = 5
	}
	if lockoutMinutes <= 0 {
		lockoutMinutes = 60
	}
	if maxAttempts < 0 {
		maxAttempts = 5
	}

	if maxAttempts == 0 {
		_, err = d.conn.Exec(`INSERT INTO sftp_ip_failures (ip, username, failed_attempts, window_started_at, blocked_until, updated_at)
			VALUES (?, ?, ?, ?, NULL, ?) ON CONFLICT(ip) DO UPDATE SET username=excluded.username, failed_attempts=excluded.failed_attempts,
			window_started_at=excluded.window_started_at, blocked_until=NULL, updated_at=excluded.updated_at`,
			ip, username, failures, windowStarted.Time, now)
		if err != nil {
			return false, false, 0, err
		}
		return false, false, 0, nil
	}

	lockoutDuration := time.Duration(lockoutMinutes) * time.Minute

	var nextBlock interface{}
	blocked := failures >= maxAttempts
	if blocked {
		until := now.Add(lockoutDuration)
		nextBlock = until
	}
	_, err = d.conn.Exec(`INSERT INTO sftp_ip_failures (ip, username, failed_attempts, window_started_at, blocked_until, updated_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET username=excluded.username, failed_attempts=excluded.failed_attempts,
		window_started_at=excluded.window_started_at, blocked_until=excluded.blocked_until, updated_at=excluded.updated_at`,
		ip, username, failures, windowStarted.Time, nextBlock, now)
	if err != nil {
		return false, false, 0, err
	}
	if blocked {
		return true, true, int(lockoutDuration.Seconds()), nil
	}
	remaining := maxAttempts - failures
	if remaining < 0 {
		remaining = 0
	}
	return false, false, remaining, nil
}

func (d *DB) ResetSFTPAuthFailures(ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`DELETE FROM sftp_ip_failures WHERE ip=?`, ip)
	return err
}

func (d *DB) ListSFTPBlockedIPs() ([]models.SFTPBlockedIP, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.conn.Query(`SELECT ip, username, failed_attempts, blocked_until FROM sftp_ip_failures WHERE blocked_until > ? ORDER BY blocked_until`, time.Now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]models.SFTPBlockedIP, 0)
	for rows.Next() {
		var item models.SFTPBlockedIP
		if err := rows.Scan(&item.IP, &item.Username, &item.FailedAttempts, &item.BlockedUntil); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) UnblockSFTPIP(ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`DELETE FROM sftp_ip_failures WHERE ip=?`, ip)
	return err
}

// GetInboundConfig retrieves the active inbound configuration
func (d *DB) GetInboundConfig() (*models.InboundConfig, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	row := d.conn.QueryRow("SELECT id, protocol, sftp_port, ftp_port, target_dir, temp_dir, host_key_path, tls_cert_path, tls_key_path, auto_move_enabled, updated_at FROM inbound_configs LIMIT 1")
	var cfg models.InboundConfig
	var autoMove int
	err := row.Scan(&cfg.ID, &cfg.Protocol, &cfg.SFTPPort, &cfg.FTPPort, &cfg.TargetDir, &cfg.TempDir, &cfg.HostKeyPath, &cfg.TLSCertPath, &cfg.TLSKeyPath, &autoMove, &cfg.UpdatedAt)
	if err != nil {
		return nil, err
	}
	cfg.AutoMoveEnabled = autoMove == 1
	return &cfg, nil
}

// UpdateInboundConfig updates inbound listener settings
func (d *DB) UpdateInboundConfig(cfg *models.InboundConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	autoMove := 0
	if cfg.AutoMoveEnabled {
		autoMove = 1
	}

	_, err := d.conn.Exec(`
		UPDATE inbound_configs 
		SET protocol=?, sftp_port=?, ftp_port=?, target_dir=?, temp_dir=?, host_key_path=?, tls_cert_path=?, tls_key_path=?, auto_move_enabled=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, cfg.Protocol, cfg.SFTPPort, cfg.FTPPort, cfg.TargetDir, cfg.TempDir, cfg.HostKeyPath, cfg.TLSCertPath, cfg.TLSKeyPath, autoMove, cfg.ID)
	return err
}

// GetUserByUsername checks credentials
func (d *DB) GetUserByUsername(username string) (*models.User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	row := d.conn.QueryRow(`SELECT id, username, password, root_dir, enabled, can_list, can_read, can_write, can_delete, can_mkdir, can_rename, created_at, updated_at FROM users WHERE username = ?`, username)
	var u models.User
	var enabled, canList, canRead, canWrite, canDelete, canMkdir, canRename int
	err := row.Scan(&u.ID, &u.Username, &u.Password, &u.RootDir, &enabled, &canList, &canRead, &canWrite, &canDelete, &canMkdir, &canRename, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.Enabled = enabled == 1
	u.CanList, u.CanRead, u.CanWrite = canList == 1, canRead == 1, canWrite == 1
	u.CanDelete, u.CanMkdir, u.CanRename = canDelete == 1, canMkdir == 1, canRename == 1
	return &u, nil
}

// GetUserByID retrieves a user by ID
func (d *DB) GetUserByID(id int64) (*models.User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	row := d.conn.QueryRow(`SELECT id, username, password, root_dir, enabled, can_list, can_read, can_write, can_delete, can_mkdir, can_rename, created_at, updated_at FROM users WHERE id = ?`, id)
	var u models.User
	var enabled, canList, canRead, canWrite, canDelete, canMkdir, canRename int
	err := row.Scan(&u.ID, &u.Username, &u.Password, &u.RootDir, &enabled, &canList, &canRead, &canWrite, &canDelete, &canMkdir, &canRename, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.Enabled = enabled == 1
	u.CanList, u.CanRead, u.CanWrite = canList == 1, canRead == 1, canWrite == 1
	u.CanDelete, u.CanMkdir, u.CanRename = canDelete == 1, canMkdir == 1, canRename == 1
	return &u, nil
}

// SaveUser creates or updates a user
func (d *DB) SaveUser(u *models.User) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	enabled := 0
	if u.Enabled {
		enabled = 1
	}

	var err error
	if u.Password != "" {
		_, err = d.conn.Exec(`
			INSERT INTO users (username, password, root_dir, enabled, can_list, can_read, can_write, can_delete, can_mkdir, can_rename, created_at, updated_at)
			VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			ON CONFLICT(username) DO UPDATE SET
				password=excluded.password,
				enabled=excluded.enabled,
				can_list=excluded.can_list, can_read=excluded.can_read, can_write=excluded.can_write,
				can_delete=excluded.can_delete, can_mkdir=excluded.can_mkdir, can_rename=excluded.can_rename,
				updated_at=CURRENT_TIMESTAMP
		`, u.Username, u.Password, enabled, boolInt(u.CanList), boolInt(u.CanRead), boolInt(u.CanWrite), boolInt(u.CanDelete), boolInt(u.CanMkdir), boolInt(u.CanRename))
	} else {
		_, err = d.conn.Exec(`
			INSERT INTO users (username, password, root_dir, enabled, can_list, can_read, can_write, can_delete, can_mkdir, can_rename, created_at, updated_at)
			VALUES (?, '', '', ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			ON CONFLICT(username) DO UPDATE SET
				enabled=excluded.enabled,
				can_list=excluded.can_list, can_read=excluded.can_read, can_write=excluded.can_write,
				can_delete=excluded.can_delete, can_mkdir=excluded.can_mkdir, can_rename=excluded.can_rename,
				updated_at=CURRENT_TIMESTAMP
		`, u.Username, enabled, boolInt(u.CanList), boolInt(u.CanRead), boolInt(u.CanWrite), boolInt(u.CanDelete), boolInt(u.CanMkdir), boolInt(u.CanRename))
	}
	if err == nil {
		var id int64
		err = d.conn.QueryRow("SELECT id FROM users WHERE username=?", u.Username).Scan(&id)
		if err == nil {
			u.ID = id
			u.RootDir = fmt.Sprintf("users/%d", id)
			_, err = d.conn.Exec("UPDATE users SET root_dir=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", u.RootDir, id)
		}
	}
	if err == nil {
		_ = d.internalLogAudit(models.AuditLog{
			EventType: "USER_MGMT",
			Protocol:  "ADMIN",
			Username:  u.Username,
			Status:    "SUCCESS",
			Details:   fmt.Sprintf("User account %q created/updated", u.Username),
			Timestamp: time.Now(),
		})
	}
	return err
}

// DeleteUser removes a user by ID
func (d *DB) DeleteUser(id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var username string
	_ = d.conn.QueryRow("SELECT username FROM users WHERE id = ?", id).Scan(&username)

	_, err := d.conn.Exec("DELETE FROM users WHERE id = ?", id)
	if err == nil && username != "" {
		_ = d.internalLogAudit(models.AuditLog{
			EventType: "USER_MGMT",
			Protocol:  "ADMIN",
			Username:  username,
			Status:    "SUCCESS",
			Details:   fmt.Sprintf("User account %q deleted", username),
			Timestamp: time.Now(),
		})
	}
	return err
}

// ListUsers retrieves all users
func (d *DB) ListUsers() ([]models.User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.conn.Query(`SELECT id, username, root_dir, enabled, can_list, can_read, can_write, can_delete, can_mkdir, can_rename, created_at, updated_at FROM users`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []models.User
	for rows.Next() {
		var u models.User
		var enabled, canList, canRead, canWrite, canDelete, canMkdir, canRename int
		if err := rows.Scan(&u.ID, &u.Username, &u.RootDir, &enabled, &canList, &canRead, &canWrite, &canDelete, &canMkdir, &canRename, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.Enabled = enabled == 1
		u.CanList, u.CanRead, u.CanWrite = canList == 1, canRead == 1, canWrite == 1
		u.CanDelete, u.CanMkdir, u.CanRename = canDelete == 1, canMkdir == 1, canRename == 1
		list = append(list, u)
	}
	return list, nil
}

// ListOutboundJobs gets all outbound push jobs
func (d *DB) ListOutboundJobs() ([]models.OutboundJob, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.conn.Query("SELECT id, name, cron_expr, source_user_id, source_dir, file_pattern, protocol, remote_host, remote_port, remote_user, remote_password, remote_ssh_private_key, remote_ssh_passphrase, remote_dir, post_action, archive_dir, enabled, scb_hash_enabled, scb_hash_mode, scb_hash_full_report, scb_hash_report_dir, scb_auto_rename, scb_corp_group, scb_corp_id, pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_our_public_key, pgp_file_extension, require_control_file, auto_generate_control_file, control_file_extension, strict_ordering, last_run_at, last_status, last_error, created_at, updated_at FROM outbound_jobs")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var jobs []models.OutboundJob
	for rows.Next() {
		var j models.OutboundJob
		var enabled, scbHashEnabled, scbHashFullReport, scbAutoRename, pgpEnabled, reqCtrl, autoGenCtrl, strictOrder int
		if err := rows.Scan(&j.ID, &j.Name, &j.CronExpr, &j.SourceUserID, &j.SourceDir, &j.FilePattern, &j.Protocol, &j.RemoteHost, &j.RemotePort, &j.RemoteUser, &j.RemotePassword, &j.RemoteSSHPrivateKey, &j.RemoteSSHPassphrase, &j.RemoteDir, &j.PostAction, &j.ArchiveDir, &enabled, &scbHashEnabled, &j.SCBHashMode, &scbHashFullReport, &j.SCBHashReportDir, &scbAutoRename, &j.SCBCorpGroup, &j.SCBCorpID, &pgpEnabled, &j.PGPRecipientPublicKey, &j.PGPSignerPrivateKey, &j.PGPSignerPassphrase, &j.PGPOurPublicKey, &j.PGPFileExtension, &reqCtrl, &autoGenCtrl, &j.ControlFileExtension, &strictOrder, &j.LastRunAt, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		j.Enabled = enabled == 1
		j.SCBHashEnabled = scbHashEnabled == 1
		j.SCBHashFullReport = scbHashFullReport == 1
		j.SCBAutoRename = scbAutoRename == 1
		j.PGPEnabled = pgpEnabled == 1
		j.RequireControlFile = reqCtrl == 1
		j.AutoGenerateControlFile = autoGenCtrl == 1
		j.StrictOrdering = strictOrder == 1
		jobs = append(jobs, j)
	}
	return jobs, nil
}

// SaveOutboundJob inserts or updates an outbound job
func (d *DB) SaveOutboundJob(j *models.OutboundJob) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	enabled := 0
	if j.Enabled {
		enabled = 1
	}
	scbHashEnabled := 0
	if j.SCBHashEnabled {
		scbHashEnabled = 1
	}
	if j.SCBHashMode == "" {
		j.SCBHashMode = "payment"
	}
	scbHashFullReport := 0
	if j.SCBHashFullReport {
		scbHashFullReport = 1
	}
	scbAutoRename := 0
	if j.SCBAutoRename {
		scbAutoRename = 1
	}
	pgpEnabled := 0
	if j.PGPEnabled {
		pgpEnabled = 1
	}
	if j.PGPFileExtension == "" {
		j.PGPFileExtension = ".gpg"
	}
	reqCtrl := 0
	if j.RequireControlFile {
		reqCtrl = 1
	}
	autoGenCtrl := 0
	if j.AutoGenerateControlFile {
		autoGenCtrl = 1
	}
	if j.ControlFileExtension == "" {
		j.ControlFileExtension = ".ctrl"
	}
	strictOrder := 0
	if j.StrictOrdering {
		strictOrder = 1
	}

	if j.ID == 0 {
		res, err := d.conn.Exec(`
			INSERT INTO outbound_jobs (name, cron_expr, source_user_id, source_dir, file_pattern, protocol, remote_host, remote_port, remote_user, remote_password, remote_ssh_private_key, remote_ssh_passphrase, remote_dir, post_action, archive_dir, enabled, scb_hash_enabled, scb_hash_mode, scb_hash_full_report, scb_hash_report_dir, scb_auto_rename, scb_corp_group, scb_corp_id, pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_our_public_key, pgp_file_extension, require_control_file, auto_generate_control_file, control_file_extension, strict_ordering)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, j.Name, j.CronExpr, j.SourceUserID, j.SourceDir, j.FilePattern, j.Protocol, j.RemoteHost, j.RemotePort, j.RemoteUser, j.RemotePassword, j.RemoteSSHPrivateKey, j.RemoteSSHPassphrase, j.RemoteDir, j.PostAction, j.ArchiveDir, enabled, scbHashEnabled, j.SCBHashMode, scbHashFullReport, j.SCBHashReportDir, scbAutoRename, j.SCBCorpGroup, j.SCBCorpID, pgpEnabled, j.PGPRecipientPublicKey, j.PGPSignerPrivateKey, j.PGPSignerPassphrase, j.PGPOurPublicKey, j.PGPFileExtension, reqCtrl, autoGenCtrl, j.ControlFileExtension, strictOrder)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		j.ID = id
		return nil
	}

	_, err := d.conn.Exec(`
		UPDATE outbound_jobs
		SET name=?, cron_expr=?, source_user_id=?, source_dir=?, file_pattern=?, protocol=?, remote_host=?, remote_port=?, remote_user=?, remote_password=?, remote_ssh_private_key=?, remote_ssh_passphrase=?, remote_dir=?, post_action=?, archive_dir=?, enabled=?, scb_hash_enabled=?, scb_hash_mode=?, scb_hash_full_report=?, scb_hash_report_dir=?, scb_auto_rename=?, scb_corp_group=?, scb_corp_id=?, pgp_enabled=?, pgp_recipient_public_key=?, pgp_signer_private_key=?, pgp_signer_passphrase=?, pgp_our_public_key=?, pgp_file_extension=?, require_control_file=?, auto_generate_control_file=?, control_file_extension=?, strict_ordering=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, j.Name, j.CronExpr, j.SourceUserID, j.SourceDir, j.FilePattern, j.Protocol, j.RemoteHost, j.RemotePort, j.RemoteUser, j.RemotePassword, j.RemoteSSHPrivateKey, j.RemoteSSHPassphrase, j.RemoteDir, j.PostAction, j.ArchiveDir, enabled, scbHashEnabled, j.SCBHashMode, scbHashFullReport, j.SCBHashReportDir, scbAutoRename, j.SCBCorpGroup, j.SCBCorpID, pgpEnabled, j.PGPRecipientPublicKey, j.PGPSignerPrivateKey, j.PGPSignerPassphrase, j.PGPOurPublicKey, j.PGPFileExtension, reqCtrl, autoGenCtrl, j.ControlFileExtension, strictOrder, j.ID)
	return err
}

// UpdateJobStatus updates the status and timestamp of a job execution
func (d *DB) UpdateJobStatus(id int64, status, lastError string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec(`
		UPDATE outbound_jobs
		SET last_run_at=CURRENT_TIMESTAMP, last_status=?, last_error=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, status, lastError, id)
	return err
}

// DeleteOutboundJob removes an outbound job
func (d *DB) DeleteOutboundJob(id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec("DELETE FROM outbound_jobs WHERE id = ?", id)
	return err
}

// ListInboundPullJobs gets all inbound remote pull jobs
func (d *DB) ListInboundPullJobs() ([]models.InboundPullJob, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.conn.Query("SELECT id, name, cron_expr, protocol, remote_host, remote_port, remote_user, remote_password, remote_ssh_private_key, remote_ssh_passphrase, remote_dir, file_pattern, local_user_id, local_dir, require_control_file, control_file_extension, pgp_decrypt_enabled, pgp_private_key, pgp_passphrase, remote_post_action, remote_archive_dir, enabled, last_run_at, last_status, last_error, created_at, updated_at FROM inbound_pull_jobs")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var jobs []models.InboundPullJob
	for rows.Next() {
		var j models.InboundPullJob
		var reqCtrl, decryptEnabled, enabled int
		if err := rows.Scan(&j.ID, &j.Name, &j.CronExpr, &j.Protocol, &j.RemoteHost, &j.RemotePort, &j.RemoteUser, &j.RemotePassword, &j.RemoteSSHPrivateKey, &j.RemoteSSHPassphrase, &j.RemoteDir, &j.FilePattern, &j.LocalUserID, &j.LocalDir, &reqCtrl, &j.ControlFileExtension, &decryptEnabled, &j.PGPPrivateKey, &j.PGPPassphrase, &j.RemotePostAction, &j.RemoteArchiveDir, &enabled, &j.LastRunAt, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		j.RequireControlFile = reqCtrl == 1
		j.PGPDecryptEnabled = decryptEnabled == 1
		j.Enabled = enabled == 1
		jobs = append(jobs, j)
	}
	return jobs, nil
}

// GetInboundPullJob retrieves a single inbound pull job by ID
func (d *DB) GetInboundPullJob(id int64) (*models.InboundPullJob, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var j models.InboundPullJob
	var reqCtrl, decryptEnabled, enabled int
	err := d.conn.QueryRow("SELECT id, name, cron_expr, protocol, remote_host, remote_port, remote_user, remote_password, remote_ssh_private_key, remote_ssh_passphrase, remote_dir, file_pattern, local_user_id, local_dir, require_control_file, control_file_extension, pgp_decrypt_enabled, pgp_private_key, pgp_passphrase, remote_post_action, remote_archive_dir, enabled, last_run_at, last_status, last_error, created_at, updated_at FROM inbound_pull_jobs WHERE id=?", id).Scan(&j.ID, &j.Name, &j.CronExpr, &j.Protocol, &j.RemoteHost, &j.RemotePort, &j.RemoteUser, &j.RemotePassword, &j.RemoteSSHPrivateKey, &j.RemoteSSHPassphrase, &j.RemoteDir, &j.FilePattern, &j.LocalUserID, &j.LocalDir, &reqCtrl, &j.ControlFileExtension, &decryptEnabled, &j.PGPPrivateKey, &j.PGPPassphrase, &j.RemotePostAction, &j.RemoteArchiveDir, &enabled, &j.LastRunAt, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		return nil, err
	}
	j.RequireControlFile = reqCtrl == 1
	j.PGPDecryptEnabled = decryptEnabled == 1
	j.Enabled = enabled == 1
	return &j, nil
}

// SaveInboundPullJob inserts or updates an inbound pull job
func (d *DB) SaveInboundPullJob(j *models.InboundPullJob) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	enabled := 0
	if j.Enabled {
		enabled = 1
	}
	reqCtrl := 0
	if j.RequireControlFile {
		reqCtrl = 1
	}
	decryptEnabled := 0
	if j.PGPDecryptEnabled {
		decryptEnabled = 1
	}
	if j.ControlFileExtension == "" {
		j.ControlFileExtension = ".ctrl"
	}
	if j.RemotePostAction == "" {
		j.RemotePostAction = "none"
	}

	if j.ID == 0 {
		res, err := d.conn.Exec(`
			INSERT INTO inbound_pull_jobs (name, cron_expr, protocol, remote_host, remote_port, remote_user, remote_password, remote_ssh_private_key, remote_ssh_passphrase, remote_dir, file_pattern, local_user_id, local_dir, require_control_file, control_file_extension, pgp_decrypt_enabled, pgp_private_key, pgp_passphrase, remote_post_action, remote_archive_dir, enabled)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, j.Name, j.CronExpr, j.Protocol, j.RemoteHost, j.RemotePort, j.RemoteUser, j.RemotePassword, j.RemoteSSHPrivateKey, j.RemoteSSHPassphrase, j.RemoteDir, j.FilePattern, j.LocalUserID, j.LocalDir, reqCtrl, j.ControlFileExtension, decryptEnabled, j.PGPPrivateKey, j.PGPPassphrase, j.RemotePostAction, j.RemoteArchiveDir, enabled)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		j.ID = id
		return nil
	}

	_, err := d.conn.Exec(`
		UPDATE inbound_pull_jobs
		SET name=?, cron_expr=?, protocol=?, remote_host=?, remote_port=?, remote_user=?, remote_password=?, remote_ssh_private_key=?, remote_ssh_passphrase=?, remote_dir=?, file_pattern=?, local_user_id=?, local_dir=?, require_control_file=?, control_file_extension=?, pgp_decrypt_enabled=?, pgp_private_key=?, pgp_passphrase=?, remote_post_action=?, remote_archive_dir=?, enabled=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, j.Name, j.CronExpr, j.Protocol, j.RemoteHost, j.RemotePort, j.RemoteUser, j.RemotePassword, j.RemoteSSHPrivateKey, j.RemoteSSHPassphrase, j.RemoteDir, j.FilePattern, j.LocalUserID, j.LocalDir, reqCtrl, j.ControlFileExtension, decryptEnabled, j.PGPPrivateKey, j.PGPPassphrase, j.RemotePostAction, j.RemoteArchiveDir, enabled, j.ID)
	return err
}

// UpdateInboundPullJobStatus updates status of a pull job execution
func (d *DB) UpdateInboundPullJobStatus(id int64, status, lastError string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec(`
		UPDATE inbound_pull_jobs
		SET last_run_at=CURRENT_TIMESTAMP, last_status=?, last_error=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, status, lastError, id)
	return err
}

// DeleteInboundPullJob removes an inbound pull job
func (d *DB) DeleteInboundPullJob(id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec("DELETE FROM inbound_pull_jobs WHERE id = ?", id)
	return err
}

// ListAccountBridges gets all account bridge jobs
func (d *DB) ListAccountBridges() ([]models.AccountBridgeJob, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.conn.Query("SELECT id, name, source_user_id, source_subfolder, target_user_id, target_subfolder, file_pattern, pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_file_extension, post_action, enabled, last_run_at, last_status, last_error, created_at, updated_at FROM account_bridges")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []models.AccountBridgeJob
	for rows.Next() {
		var j models.AccountBridgeJob
		var pgpEnabled, enabled int
		if err := rows.Scan(&j.ID, &j.Name, &j.SourceUserID, &j.SourceSubfolder, &j.TargetUserID, &j.TargetSubfolder, &j.FilePattern, &pgpEnabled, &j.PGPRecipientPublicKey, &j.PGPSignerPrivateKey, &j.PGPSignerPassphrase, &j.PGPFileExtension, &j.PostAction, &enabled, &j.LastRunAt, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		j.PGPEnabled = pgpEnabled == 1
		j.Enabled = enabled == 1
		list = append(list, j)
	}
	return list, nil
}

// GetAccountBridge retrieves a single account bridge job by ID
func (d *DB) GetAccountBridge(id int64) (*models.AccountBridgeJob, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var j models.AccountBridgeJob
	var pgpEnabled, enabled int
	err := d.conn.QueryRow("SELECT id, name, source_user_id, source_subfolder, target_user_id, target_subfolder, file_pattern, pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_file_extension, post_action, enabled, last_run_at, last_status, last_error, created_at, updated_at FROM account_bridges WHERE id=?", id).Scan(&j.ID, &j.Name, &j.SourceUserID, &j.SourceSubfolder, &j.TargetUserID, &j.TargetSubfolder, &j.FilePattern, &pgpEnabled, &j.PGPRecipientPublicKey, &j.PGPSignerPrivateKey, &j.PGPSignerPassphrase, &j.PGPFileExtension, &j.PostAction, &enabled, &j.LastRunAt, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		return nil, err
	}
	j.PGPEnabled = pgpEnabled == 1
	j.Enabled = enabled == 1
	return &j, nil
}

// GetAccountBridgesBySourceUser retrieves bridges triggered by an upload to sourceUserID
func (d *DB) GetAccountBridgesBySourceUser(sourceUserID int64) ([]models.AccountBridgeJob, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.conn.Query("SELECT id, name, source_user_id, source_subfolder, target_user_id, target_subfolder, file_pattern, pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_file_extension, post_action, enabled, last_run_at, last_status, last_error, created_at, updated_at FROM account_bridges WHERE source_user_id=? AND enabled=1", sourceUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []models.AccountBridgeJob
	for rows.Next() {
		var j models.AccountBridgeJob
		var pgpEnabled, enabled int
		if err := rows.Scan(&j.ID, &j.Name, &j.SourceUserID, &j.SourceSubfolder, &j.TargetUserID, &j.TargetSubfolder, &j.FilePattern, &pgpEnabled, &j.PGPRecipientPublicKey, &j.PGPSignerPrivateKey, &j.PGPSignerPassphrase, &j.PGPFileExtension, &j.PostAction, &enabled, &j.LastRunAt, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		j.PGPEnabled = pgpEnabled == 1
		j.Enabled = enabled == 1
		list = append(list, j)
	}
	return list, nil
}

// SaveAccountBridge inserts or updates an account bridge job
func (d *DB) SaveAccountBridge(j *models.AccountBridgeJob) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	enabled := 0
	if j.Enabled {
		enabled = 1
	}
	pgpEnabled := 0
	if j.PGPEnabled {
		pgpEnabled = 1
	}
	if j.PGPFileExtension == "" {
		j.PGPFileExtension = ".gpg"
	}
	if j.PostAction == "" {
		j.PostAction = "archive"
	}

	if j.ID == 0 {
		res, err := d.conn.Exec(`
			INSERT INTO account_bridges (name, source_user_id, source_subfolder, target_user_id, target_subfolder, file_pattern, pgp_enabled, pgp_recipient_public_key, pgp_signer_private_key, pgp_signer_passphrase, pgp_file_extension, post_action, enabled)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, j.Name, j.SourceUserID, j.SourceSubfolder, j.TargetUserID, j.TargetSubfolder, j.FilePattern, pgpEnabled, j.PGPRecipientPublicKey, j.PGPSignerPrivateKey, j.PGPSignerPassphrase, j.PGPFileExtension, j.PostAction, enabled)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		j.ID = id
		return nil
	}

	_, err := d.conn.Exec(`
		UPDATE account_bridges
		SET name=?, source_user_id=?, source_subfolder=?, target_user_id=?, target_subfolder=?, file_pattern=?, pgp_enabled=?, pgp_recipient_public_key=?, pgp_signer_private_key=?, pgp_signer_passphrase=?, pgp_file_extension=?, post_action=?, enabled=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, j.Name, j.SourceUserID, j.SourceSubfolder, j.TargetUserID, j.TargetSubfolder, j.FilePattern, pgpEnabled, j.PGPRecipientPublicKey, j.PGPSignerPrivateKey, j.PGPSignerPassphrase, j.PGPFileExtension, j.PostAction, enabled, j.ID)
	return err
}

// UpdateAccountBridgeStatus updates status of a bridge execution
func (d *DB) UpdateAccountBridgeStatus(id int64, status, lastError string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec(`
		UPDATE account_bridges
		SET last_run_at=CURRENT_TIMESTAMP, last_status=?, last_error=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?
	`, status, lastError, id)
	return err
}

// DeleteAccountBridge removes an account bridge job
func (d *DB) DeleteAccountBridge(id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	_, err := d.conn.Exec("DELETE FROM account_bridges WHERE id = ?", id)
	return err
}