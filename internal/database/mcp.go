package database

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"odoo-scb-bridge/internal/models"
)

// GetMCPSettings returns the current embedded MCP server configuration.
func (d *DB) GetMCPSettings() (*models.MCPSettings, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var s models.MCPSettings
	var enabled, allowActions int
	err := d.conn.QueryRow(`
		SELECT enabled, listen_addr, allowed_cidrs, allow_actions
		FROM mcp_settings WHERE id = 1
	`).Scan(&enabled, &s.ListenAddr, &s.AllowedCIDRs, &allowActions)
	if err != nil {
		return nil, err
	}
	s.Enabled = enabled == 1
	s.AllowActions = allowActions == 1
	if strings.TrimSpace(s.ListenAddr) == "" {
		s.ListenAddr = "127.0.0.1:9528"
	}
	if strings.TrimSpace(s.AllowedCIDRs) == "" {
		s.AllowedCIDRs = "127.0.0.1/32,::1/128,100.64.0.0/10"
	}
	return &s, nil
}

// SaveMCPSettings updates the embedded MCP server configuration.
func (d *DB) SaveMCPSettings(s *models.MCPSettings) error {
	if s == nil {
		return errors.New("mcp settings is nil")
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	enabled := 0
	if s.Enabled {
		enabled = 1
	}
	allowActions := 0
	if s.AllowActions {
		allowActions = 1
	}
	listenAddr := strings.TrimSpace(s.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:9528"
	}
	cidrs := strings.TrimSpace(s.AllowedCIDRs)
	if cidrs == "" {
		cidrs = "127.0.0.1/32,::1/128,100.64.0.0/10"
	}

	_, err := d.conn.Exec(`
		INSERT INTO mcp_settings (id, enabled, listen_addr, allowed_cidrs, allow_actions, updated_at)
		VALUES (1, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			listen_addr = excluded.listen_addr,
			allowed_cidrs = excluded.allowed_cidrs,
			allow_actions = excluded.allow_actions,
			updated_at = CURRENT_TIMESTAMP
	`, enabled, listenAddr, cidrs, allowActions)
	return err
}

// ListMCPTokens returns all MCP tokens (metadata only; hashes and plaintext are never exposed).
func (d *DB) ListMCPTokens() ([]models.MCPToken, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.conn.Query(`
		SELECT id, name, token_prefix, allow_actions, enabled, created_at, last_used_at
		FROM mcp_tokens
		ORDER BY created_at DESC, id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tokens := make([]models.MCPToken, 0)
	for rows.Next() {
		var t models.MCPToken
		var allowActions, enabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &allowActions, &enabled, &t.CreatedAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		t.AllowActions = allowActions == 1
		t.Enabled = enabled == 1
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// CreateMCPToken generates a 256-bit cryptographically random token, stores only its SHA-256 hash,
// and returns the metadata + one-time plaintext token.
func (d *DB) CreateMCPToken(name string, allowActions bool) (*models.MCPToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "MCP Client Token"
	}
	if len(name) > 80 {
		name = name[:80]
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, "", fmt.Errorf("generate random token: %w", err)
	}
	plaintext := "oscb_mcp_" + hex.EncodeToString(rawBytes)
	sum := sha256.Sum256([]byte(plaintext))
	tokenHash := hex.EncodeToString(sum[:])
	prefix := plaintext[:17] + "..."

	allowInt := 0
	if allowActions {
		allowInt = 1
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	res, err := d.conn.Exec(`
		INSERT INTO mcp_tokens (name, token_hash, token_prefix, allow_actions, enabled)
		VALUES (?, ?, ?, ?, 1)
	`, name, tokenHash, prefix, allowInt)
	if err != nil {
		return nil, "", err
	}
	id, _ := res.LastInsertId()

	var tok models.MCPToken
	var aa, en int
	err = d.conn.QueryRow(`
		SELECT id, name, token_prefix, allow_actions, enabled, created_at, last_used_at
		FROM mcp_tokens WHERE id = ?
	`, id).Scan(&tok.ID, &tok.Name, &tok.TokenPrefix, &aa, &en, &tok.CreatedAt, &tok.LastUsedAt)
	if err != nil {
		return nil, "", err
	}
	tok.AllowActions = aa == 1
	tok.Enabled = en == 1
	return &tok, plaintext, nil
}

// DeleteMCPToken permanently revokes and deletes an MCP token by ID.
func (d *DB) DeleteMCPToken(id int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`DELETE FROM mcp_tokens WHERE id = ?`, id)
	return err
}

// SetMCPTokenEnabled enables or disables an existing MCP token by ID.
func (d *DB) SetMCPTokenEnabled(id int64, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`UPDATE mcp_tokens SET enabled = ? WHERE id = ?`, en, id)
	return err
}

// VerifyMCPToken hashes the presented Bearer token with SHA-256 and checks it against active DB tokens.
// Returns (valid, allowActions, tokenName).
func (d *DB) VerifyMCPToken(plaintext string) (bool, bool, string) {
	plaintext = strings.TrimSpace(plaintext)
	if len(plaintext) < 32 {
		return false, false, ""
	}
	sum := sha256.Sum256([]byte(plaintext))
	tokenHash := hex.EncodeToString(sum[:])

	d.mu.Lock()
	defer d.mu.Unlock()

	var id int64
	var name string
	var allowActions, enabled int
	err := d.conn.QueryRow(`
		SELECT id, name, allow_actions, enabled
		FROM mcp_tokens
		WHERE token_hash = ?
	`, tokenHash).Scan(&id, &name, &allowActions, &enabled)
	if err != nil || enabled != 1 {
		return false, false, ""
	}
	_, _ = d.conn.Exec(`UPDATE mcp_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return true, allowActions == 1, name
}

// GetMCPLogsFiltered returns audit logs with protocol = 'MCP' filtered by optional tokenName, eventType, and search keyword/column.
func (d *DB) GetMCPLogsFiltered(limit int, tokenName, eventType, search, searchColumn string, offset int) ([]models.AuditLog, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	query := `SELECT id, event_type, protocol, username, client_ip, file_name, file_size, file_hash, status, details, timestamp, job_id FROM audit_logs WHERE protocol = 'MCP'`
	args := make([]interface{}, 0, 12)
	if tokenName != "" {
		query += ` AND (username = ? OR (event_type = 'MCP_SECURITY' AND details LIKE ?))`
		args = append(args, tokenName, "%\""+tokenName+"\"%")
	}
	if eventType != "" {
		query += ` AND event_type = ?`
		args = append(args, eventType)
	}
	if search != "" {
		clause, searchArgs := buildMCPLogSearchFilter(search, searchColumn)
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

// CountMCPLogsFiltered counts audit logs matching GetMCPLogsFiltered.
func (d *DB) CountMCPLogsFiltered(tokenName, eventType, search, searchColumn string) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	query := `SELECT COUNT(*) FROM audit_logs WHERE protocol = 'MCP'`
	args := make([]interface{}, 0, 10)
	if tokenName != "" {
		query += ` AND (username = ? OR (event_type = 'MCP_SECURITY' AND details LIKE ?))`
		args = append(args, tokenName, "%\""+tokenName+"\"%")
	}
	if eventType != "" {
		query += ` AND event_type = ?`
		args = append(args, eventType)
	}
	if search != "" {
		clause, searchArgs := buildMCPLogSearchFilter(search, searchColumn)
		query += clause
		args = append(args, searchArgs...)
	}

	var count int
	err := d.conn.QueryRow(query, args...).Scan(&count)
	return count, err
}

func buildMCPLogSearchFilter(search, searchColumn string) (string, []interface{}) {
	term := "%" + search + "%"
	mappedStatus := mapThaiStatus(search)
	switch searchColumn {
	case "timestamp":
		return ` AND timestamp LIKE ?`, []interface{}{term}
	case "event_type":
		return ` AND event_type LIKE ?`, []interface{}{term}
	case "tool":
		return ` AND file_name LIKE ?`, []interface{}{term}
	case "user_ip":
		return ` AND (username LIKE ? OR client_ip LIKE ?)`, []interface{}{term, term}
	case "details":
		return ` AND details LIKE ?`, []interface{}{term}
	case "status":
		if mappedStatus != "" {
			return ` AND (status LIKE ? OR status = ?)`, []interface{}{term, mappedStatus}
		}
		return ` AND status LIKE ?`, []interface{}{term}
	default:
		if mappedStatus != "" {
			return ` AND (timestamp LIKE ? OR event_type LIKE ? OR username LIKE ? OR client_ip LIKE ? OR file_name LIKE ? OR details LIKE ? OR status LIKE ? OR status = ?)`,
				[]interface{}{term, term, term, term, term, term, term, mappedStatus}
		}
		return ` AND (timestamp LIKE ? OR event_type LIKE ? OR username LIKE ? OR client_ip LIKE ? OR file_name LIKE ? OR details LIKE ? OR status LIKE ?)`,
			[]interface{}{term, term, term, term, term, term, term}
	}
}
