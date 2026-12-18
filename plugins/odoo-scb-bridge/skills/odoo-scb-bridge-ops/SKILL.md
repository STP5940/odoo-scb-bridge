---
name: odoo-scb-bridge-ops
description: Operate, monitor, and troubleshoot the Odoo SCB Data Bridge server via the odoo-scb-bridge-mcp server. Use when checking service health, diagnosing SCB payment transfer failures, SCBBCMHash validation errors, PGP encryption/decryption issues, .ctrl pairing problems, SFTP SSH Key connectivity, or IP lockouts.
---

# Odoo SCB Bridge Operations & Troubleshooting

Use the `odoo-scb-bridge-mcp` tools to inspect and troubleshoot the live Odoo SCB Bridge Windows Service running on the customer's server (typically connected over Tailscale).

## Connection Setup (No Manual JSON Editing)
- If only `open_bridge_setup` and `disconnect_bridge` are currently available (or the user asks to configure/switch server or token), call `open_bridge_setup` immediately. It opens a local browser setup page (`127.0.0.1`) where the user enters the Server IP/URL and Bearer Token securely without ever pasting secrets into chat.
- Once saved, the proxy immediately loads all 23 remote Odoo SCB Bridge tools. Use `disconnect_bridge` if the user wants to clear saved credentials.

## System Architecture & Pipeline
1. **Odoo -> Local Embedded SFTP (`:2222`)**: Odoo uploads raw payment `.txt` files (SCB V2 Fixed-Length, ANSI/Windows-874, CRLF) into its user home directory (e.g. `to_scb/` or `to_ptvn/`).
2. **File Guard**: Waits until files are not actively written and remain unchanged for 30 seconds (skips `.tmp` and `README*`).
3. **Outbound Push (to SCB CTFS `ctfsservice*.scb.co.th:22`)**:
   - **SCBBCMHash.jar** (if enabled): validates format/totals/dates using Java 8+ in a space-free staging dir (`C:\ProgramData\OdooSCBBridge\hash_work`), prepends 40-char SHA-1 hash on line 1, and saves PDF report. Validation failure stops dispatch and logs the exact `Record type / Line / Column` error.
   - **PGP Encryption**: encrypts to binary `.gpg` (or armored `.pgp`) using SCB's RSA-2048 public key.
   - **SFTP Push (SSH Private Key, Password=None)**: uploads `.txt.gpg` first, then uploads `.ctrl` (`<base>.ctrl` containing `<base>.txt.gpg\r\n`) strictly after the data file succeeds.
   - **Post-Action**: archives source file to `<SourceDir>\archive` (prevents duplicate sends).
4. **Inbound Pull (from SCB `/inbound/payment_return_file/`)**:
   - Pairs `<base>.txt.gpg` with `<base>.ctrl`, handles 0-byte no-transaction files cleanly, decrypts `.gpg` to `.txt` for Odoo.
5. **Account Relay Bridge**: relays files between local SFTP accounts (e.g., `odoo -> ptvn`) with optional PGP encryption.

## Diagnostic Playbooks

### 1. Health & Readiness Check
- Call `get_bridge_status` to check Windows Service state, SFTP listener, license activation, version, and `scb_hash` (`java_ready`, `jar_ready`, `config_ready`, `work_root`).
- Call `get_inbound_config` if SFTP port or folder paths are in question.

### 2. "Why wasn't a payment file sent to SCB?"
1. Call `list_outbound_jobs` to get the job ID, `enabled` state, `source_dir`, `file_pattern`, `scb_hash_enabled`, `pgp_enabled`, `auto_generate_control_file`, `has_ssh_private_key`, `last_status`, and `last_error`.
2. Call `get_outbound_job_logs` (with `job_id`) and/or `list_audit_logs` (`event_type: "OUTBOUND_FILE"`, `status: "FAILED"` or `"WAITING_CONTROL"`).
3. Common root causes:
   - **`SCB format validation failed: Record type ...`**: The `.txt` from Odoo violated SCB layout rules (e.g. past `Value Date`, invalid SCB account, wrong credit sum). Report the exact line/column/field from the log so the user can fix it in Odoo.
   - **`WAITING_CONTROL`**: Job has `require_control_file: true` and `auto_generate_control_file: false`, so it is waiting for Odoo to drop a `.ctrl` file.
   - **SSH auth failure**: Check `has_ssh_private_key` and run `test_outbound_connection` with `job_id`.
   - **Missing folder**: Call `list_user_folders` for `source_user_id` to verify `to_scb` exists.

### 3. "SCB Return Files are not arriving"
1. Call `list_inbound_pull_jobs` and `get_inbound_pull_job_logs` for the pull job ID.
2. Run `test_pull_connection` with `job_id`.
3. Check for `WAITING_CONTROL` (SCB hasn't placed `.ctrl` yet) or PGP decryption errors.

### 4. "Odoo / Partner cannot login to Local SFTP (`:2222`)"
1. Call `list_audit_logs` with `event_type: "LOGIN"` and `event_type: "SFTP_SECURITY"`.
2. Call `get_sftp_security` to check `ip_mode` (`allow_list` vs `allow_all`), permanent rules, and temporarily locked-out IPs.
3. If an IP is legitimately locked out and the user approves (and the token has Actions enabled), call `unblock_sftp_ip`.

## Security Boundaries
- MCP **cannot** change passwords, create/delete/toggle MCP tokens, deactivate licenses, or reset/seed the database. Those actions must always be performed directly in the Desktop Monitor App on the server.
- All credentials (`password`, `remote_password`, `remote_ssh_private_key`, `pgp_private_key`, passphrases) are redacted server-side.
- Before calling any Action tool (`trigger_outbound_job`, `trigger_pull_job`, `trigger_account_bridge`, `set_job_enabled`, `update_outbound_job_settings`, `update_inbound_pull_job_settings`, `update_account_bridge_settings`, `add_sftp_ip_rule`, `delete_sftp_ip_rule`, `unblock_sftp_ip`), clearly state what you are about to do and confirm with the user unless they explicitly asked you to execute it.
