package models

import "time"

// User represents an FTP/SFTP account
type User struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Password  string    `json:"password,omitempty"`
	RootDir   string    `json:"root_dir"`
	Enabled   bool      `json:"enabled"`
	CanList   bool      `json:"can_list"`
	CanRead   bool      `json:"can_read"`
	CanWrite  bool      `json:"can_write"`
	CanDelete bool      `json:"can_delete"`
	CanMkdir  bool      `json:"can_mkdir"`
	CanRename bool      `json:"can_rename"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// InboundConfig represents configuration for incoming file listeners
type InboundConfig struct {
	ID              int64     `json:"id"`
	Protocol        string    `json:"protocol"`      // "sftp", "ftps", "both"
	SFTPPort        int       `json:"sftp_port"`     // default 2222
	FTPPort         int       `json:"ftp_port"`      // default 2121
	TargetDir       string    `json:"target_dir"`    // Destination folder where files will be stored
	TempDir         string    `json:"temp_dir"`      // Temp upload staging area
	HostKeyPath     string    `json:"host_key_path"` // SSH Private key path for SFTP
	TLSCertPath     string    `json:"tls_cert_path"` // TLS Cert for FTPS
	TLSKeyPath      string    `json:"tls_key_path"`  // TLS Key for FTPS
	AutoMoveEnabled bool      `json:"auto_move_enabled"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// OutboundJob represents a scheduled push task to remote destinations
type OutboundJob struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	CronExpr       string     `json:"cron_expr"`      // e.g. "*/5 * * * *" or "@every 10m"
	SourceUserID   int64      `json:"source_user_id"` // Local SFTP account whose home directory is the source
	SourceDir      string     `json:"source_dir"`     // Folder to scan for files to push
	FilePattern    string     `json:"file_pattern"`   // e.g. "*.txt", "*.*"
	Protocol       string     `json:"protocol"`       // "sftp", "ftps", "ftp"
	RemoteHost              string     `json:"remote_host"`
	RemotePort              int        `json:"remote_port"`
	RemoteUser              string     `json:"remote_user"`
	RemotePassword          string     `json:"remote_password"`
	RemoteSSHPrivateKey     string     `json:"remote_ssh_private_key"`
	RemoteSSHPassphrase     string     `json:"remote_ssh_passphrase"`
	RemoteDir               string     `json:"remote_dir"`  // Target path on remote host
	PostAction              string     `json:"post_action"` // "delete", "archive", "none"
	ArchiveDir              string     `json:"archive_dir"` // If post_action is "archive"
	Enabled                 bool       `json:"enabled"`
	SCBHashEnabled          bool       `json:"scb_hash_enabled"`
	SCBHashMode             string     `json:"scb_hash_mode"` // "payment", "promptpay", "sha1only", "preregister", "directdebit"
	SCBHashFullReport       bool       `json:"scb_hash_full_report"`
	SCBHashReportDir        string     `json:"scb_hash_report_dir"`
	SCBAutoRename           bool       `json:"scb_auto_rename"`
	SCBCorpGroup            string     `json:"scb_corp_group"`
	SCBCorpID               string     `json:"scb_corp_id"`
	PGPEnabled              bool       `json:"pgp_enabled"`
	PGPRecipientPublicKey   string     `json:"pgp_recipient_public_key"`
	PGPSignerPrivateKey     string     `json:"pgp_signer_private_key"`
	PGPSignerPassphrase     string     `json:"pgp_signer_passphrase"`
	PGPOurPublicKey         string     `json:"pgp_our_public_key"`
	PGPFileExtension        string     `json:"pgp_file_extension"`
	RequireControlFile      bool       `json:"require_control_file"`
	AutoGenerateControlFile bool       `json:"auto_generate_control_file"`
	ControlFileExtension    string     `json:"control_file_extension"`
	StrictOrdering          bool       `json:"strict_ordering"`
	LastRunAt              *time.Time `json:"last_run_at"`
	LastStatus     string     `json:"last_status"`
	LastError      string     `json:"last_error"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// InboundPullJob represents a scheduled task to download files from remote servers (e.g. SCB Return Files)
type InboundPullJob struct {
	ID                   int64      `json:"id"`
	Name                 string     `json:"name"`
	CronExpr             string     `json:"cron_expr"`
	Protocol             string     `json:"protocol"` // "sftp", "ftps", "ftp"
	RemoteHost           string     `json:"remote_host"`
	RemotePort           int        `json:"remote_port"`
	RemoteUser           string     `json:"remote_user"`
	RemotePassword       string     `json:"remote_password"`
	RemoteSSHPrivateKey  string     `json:"remote_ssh_private_key"`
	RemoteSSHPassphrase  string     `json:"remote_ssh_passphrase"`
	RemoteDir            string     `json:"remote_dir"`
	FilePattern          string     `json:"file_pattern"`
	LocalUserID          int64      `json:"local_user_id"` // Local SFTP account to receive downloaded files
	LocalDir             string     `json:"local_dir"`     // Target folder on local machine (e.g. Odoo user home dir)
	RequireControlFile   bool       `json:"require_control_file"`
	ControlFileExtension string     `json:"control_file_extension"`
	PGPDecryptEnabled    bool       `json:"pgp_decrypt_enabled"`
	PGPPrivateKey        string     `json:"pgp_private_key"`
	PGPPassphrase        string     `json:"pgp_passphrase"`
	RemotePostAction     string     `json:"remote_post_action"` // "none", "delete", "archive"
	RemoteArchiveDir     string     `json:"remote_archive_dir"`
	Enabled              bool       `json:"enabled"`
	LastRunAt            *time.Time `json:"last_run_at"`
	LastStatus           string     `json:"last_status"`
	LastError            string     `json:"last_error"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// AccountBridgeJob represents an internal relay rule between two SFTP accounts (e.g. Odoo -> PTVN)
type AccountBridgeJob struct {
	ID                    int64      `json:"id"`
	Name                  string     `json:"name"`
	SourceUserID          int64      `json:"source_user_id"`  // Account Odoo drops files into
	SourceSubfolder       string     `json:"source_subfolder"` // Subfolder inside source user (e.g. "to_ptvn", "")
	TargetUserID          int64      `json:"target_user_id"`  // Account PTVN pulls files from
	TargetSubfolder       string     `json:"target_subfolder"` // Subfolder inside target user (e.g. "", "from_odoo")
	FilePattern           string     `json:"file_pattern"`   // e.g. "*.*" or "*.txt"
	PGPEnabled            bool       `json:"pgp_enabled"`    // Option: choose whether to encrypt or not
	PGPRecipientPublicKey string     `json:"pgp_recipient_public_key"`
	PGPSignerPrivateKey   string     `json:"pgp_signer_private_key"`
	PGPSignerPassphrase   string     `json:"pgp_signer_passphrase"`
	PGPFileExtension      string     `json:"pgp_file_extension"` // e.g. ".gpg"
	PostAction            string     `json:"post_action"`        // "archive" or "delete"
	Enabled               bool       `json:"enabled"`
	LastRunAt             *time.Time `json:"last_run_at"`
	LastStatus            string     `json:"last_status"`
	LastError             string     `json:"last_error"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// AuditLog represents historical events: logins, file transfers, job executions
type AuditLog struct {
	ID        int64     `json:"id"`
	JobID     int64     `json:"job_id,omitempty"`
	EventType string    `json:"event_type"` // "LOGIN", "INBOUND_FILE", "OUTBOUND_FILE", "JOB_RUN", "APP_VERSION"
	Protocol  string    `json:"protocol"`   // "SFTP", "FTPS", "FTP", "SYSTEM"
	Username  string    `json:"username"`
	ClientIP  string    `json:"client_ip"`
	FileName  string    `json:"file_name"`
	FileSize  int64     `json:"file_size"`
	FileHash  string    `json:"file_hash"` // SHA-256 Checksum
	Status    string    `json:"status"`    // "SUCCESS", "FAILED"
	Details   string    `json:"details"`
	Timestamp time.Time `json:"timestamp"`
}

type SFTPSecuritySettings struct {
	IPMode            string `json:"ip_mode"`
	LockoutMinutes    int    `json:"lockout_minutes"`
	MaxFailedAttempts int    `json:"max_failed_attempts"`
}

type SFTPIPRule struct {
	ID        int64      `json:"id"`
	CIDR      string     `json:"cidr"`
	Action    string     `json:"action"`
	Permanent bool       `json:"permanent"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type SFTPBlockedIP struct {
	IP             string    `json:"ip"`
	Username       string    `json:"username"`
	FailedAttempts int       `json:"failed_attempts"`
	BlockedUntil   time.Time `json:"blocked_until"`
}

// MCPSettings configures the embedded Remote MCP Server.
type MCPSettings struct {
	Enabled      bool   `json:"enabled"`
	ListenAddr   string `json:"listen_addr"`
	AllowedCIDRs string `json:"allowed_cidrs"`
	AllowActions bool   `json:"allow_actions"`
}

// MCPToken represents a revocable API token for the embedded MCP Server.
// Only the SHA-256 hash is stored in SQLite; plaintext is shown once on creation.
type MCPToken struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	TokenPrefix  string     `json:"token_prefix"`
	AllowActions bool       `json:"allow_actions"`
	Enabled      bool       `json:"enabled"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}
