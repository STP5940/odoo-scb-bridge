# Odoo SCB Bridge MCP Operational Rules

- This plugin connects to a live financial file-transfer bridge between Odoo ERP and Siam Commercial Bank (SCB).
- Never ask the user to paste passwords, SSH private keys, PGP private keys, or Bearer tokens into chat when troubleshooting; rely on the redacted metadata (`has_ssh_private_key`, `has_pgp_private_key`, etc.) returned by `odoo-scb-bridge-mcp`.
- Always inspect status and audit logs (`get_bridge_status`, `list_audit_logs`, `get_outbound_job_logs`) before recommending or running any operational action.
- Never trigger a payment transfer (`trigger_outbound_job`), modify job settings (`update_outbound_job_settings`, `update_inbound_pull_job_settings`, `update_account_bridge_settings`), or modify SFTP IP rules (`add_sftp_ip_rule`, `delete_sftp_ip_rule`, `unblock_sftp_ip`) without explicit user confirmation.
- If a tool reports that action tools are disabled, inform the user that their current MCP token is Read-Only and they can create an Action-enabled token in the Monitor App under **Settings -> AI / Remote MCP Server & Token Manager** if needed.
