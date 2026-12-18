import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outHtmlPath = path.resolve(__dirname, '..', 'setup-app.html');

const bundled = await esbuild.build({
  entryPoints: [path.join(__dirname, 'app.js')],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2020'],
  write: false,
});

const jsCode = bundled.outputFiles[0].text.replace(/<\/script>/gi, '<\\/script>');

const html = `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Odoo SCB Bridge — MCP Connection</title>
<style>
  :root {
    --bg: var(--color-background-primary, #0f172a);
    --surface: var(--color-background-secondary, #1e293b);
    --surface-2: var(--color-background-tertiary, #0b1220);
    --text: var(--color-text-primary, #f1f5f9);
    --text-muted: var(--color-text-secondary, #94a3b8);
    --border: var(--color-border-primary, rgba(148, 163, 184, 0.22));
    --ok-bg: var(--color-background-success, rgba(16, 185, 129, 0.14));
    --ok-text: var(--color-text-success, #34d399);
    --ok-border: var(--color-border-success, rgba(16, 185, 129, 0.35));
    --err-bg: var(--color-background-danger, rgba(244, 63, 94, 0.14));
    --err-text: var(--color-text-danger, #fb7185);
    --err-border: var(--color-border-danger, rgba(244, 63, 94, 0.35));
    --info-bg: var(--color-background-info, rgba(56, 189, 248, 0.14));
    --info-text: var(--color-text-info, #38bdf8);
    --info-border: var(--color-border-info, rgba(56, 189, 248, 0.35));
    --font: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    padding: 20px 16px;
    background: var(--bg);
    color: var(--text);
    font-family: var(--font);
    font-size: 13px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 580px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 20px;
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.16);
  }
  .header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 16px;
  }
  .header-text { min-width: 0; flex: 1; }
  .title { font-size: 15.5px; font-weight: 700; margin: 0; letter-spacing: -0.01em; }
  .subtitle { font-size: 12px; color: var(--text-muted); margin: 4px 0 0; }
  .pill {
    display: inline-flex; align-items: center; gap: 7px; flex-shrink: 0;
    padding: 5px 11px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
    border: 1px solid var(--border); white-space: nowrap;
  }
  .pill.ok { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
  .pill.off { background: var(--surface-2); color: var(--text-muted); }
  .dot { width: 7px; height: 7px; border-radius: 999px; flex-shrink: 0; }
  .dot.ok { background: #10b981; box-shadow: 0 0 8px rgba(16,185,129,0.75); }
  .dot.off { background: #64748b; }

  label { display: block; font-size: 12px; font-weight: 600; margin: 14px 0 6px; }
  .input-row { display: flex; gap: 8px; align-items: center; }
  input[type="text"], input[type="password"] {
    width: 100%;
    min-width: 0;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12.5px;
    outline: none;
    transition: border-color 0.15s;
  }
  input:focus { border-color: #38bdf8; }
  .hint { font-size: 11.5px; color: var(--text-muted); margin-top: 6px; }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip-btn {
    padding: 4px 10px; border-radius: 999px; font-size: 11px; cursor: pointer;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text-muted);
    transition: color 0.15s, border-color 0.15s;
  }
  .chip-btn:hover { color: var(--text); border-color: #38bdf8; }

  .summary-box {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 4px 14px;
  }
  .summary-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 10px 0;
    font-size: 12.5px;
    border-bottom: 1px solid var(--border);
  }
  .summary-row:last-child { border-bottom: none; }
  .summary-label { color: var(--text-muted); flex-shrink: 0; font-size: 12px; }
  .summary-val {
    min-width: 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    color: var(--text);
    text-align: right;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .summary-val.ok { color: var(--ok-text); font-family: var(--font); font-weight: 600; }

  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 16px; }
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    padding: 9px 14px; border-radius: 10px; font-size: 12.5px; font-weight: 600;
    cursor: pointer; border: 1px solid transparent; white-space: nowrap;
    transition: background-color 0.15s, border-color 0.15s, opacity 0.15s;
  }
  .btn:disabled { opacity: 0.55; cursor: wait; }
  .btn-primary { background: #10b981; color: #052e16; flex: 1; min-width: 180px; }
  .btn-primary:hover:not(:disabled) { background: #34d399; }
  .btn-secondary { background: var(--surface-2); color: var(--text); border-color: var(--border); }
  .btn-secondary:hover:not(:disabled) { border-color: #38bdf8; }
  .btn-danger { background: var(--err-bg); color: var(--err-text); border-color: var(--err-border); }
  .btn-danger:hover:not(:disabled) { filter: brightness(1.1); }
  .btn-small { padding: 8px 12px; font-size: 11.5px; }

  .msg { display: none; margin-top: 14px; padding: 10px 12px; border-radius: 10px; font-size: 12px; border: 1px solid transparent; word-break: break-word; }
  .msg.ok { display: block; background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
  .msg.err { display: block; background: var(--err-bg); color: var(--err-text); border-color: var(--err-border); }
  .msg.info { display: block; background: var(--info-bg); color: var(--info-text); border-color: var(--info-border); }
  .msg code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }

  .section-title {
    font-size: 12.5px; font-weight: 700; margin: 0 0 12px; color: var(--text);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }
  .quick-grid { display: flex; flex-wrap: wrap; gap: 8px; }
  .tools-list {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .tool-chip {
    padding: 4px 9px; border-radius: 8px; font-size: 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text-muted);
    max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .security-note {
    display: flex; align-items: center; gap: 7px;
    font-size: 11.5px; color: var(--text-muted);
    margin-top: 14px; padding-top: 12px;
    border-top: 1px solid var(--border);
  }
  .security-note span { min-width: 0; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="header">
        <div class="header-text">
          <h1 class="title">Odoo SCB Bridge — MCP Connection</h1>
          <p class="subtitle">เชื่อมต่อ AI เข้ากับเครื่อง Server ผ่าน Tailscale อย่างปลอดภัย</p>
        </div>
        <span id="status-pill" class="pill off">
          <span id="status-dot" class="dot off"></span>
          <span id="status-text">กำลังตรวจสอบ...</span>
        </span>
      </div>

      <!-- Connected Summary State (natural view when already connected) -->
      <div id="connected-view" style="display:none;">
        <div class="summary-box">
          <div class="summary-row">
            <span class="summary-label">Server Endpoint</span>
            <span id="summary-url" class="summary-val">-</span>
          </div>
          <div class="summary-row">
            <span class="summary-label">Bearer Token</span>
            <span id="summary-token" class="summary-val">-</span>
          </div>
          <div class="summary-row">
            <span class="summary-label">สถานะการเชื่อมต่อ</span>
            <span id="summary-latency" class="summary-val ok">ออนไลน์</span>
          </div>
        </div>
        <div class="actions">
          <button id="disconnect-btn" type="button" class="btn btn-danger" style="flex:1;min-width:150px;">ตัดการเชื่อมต่อ</button>
          <button id="test-btn" type="button" class="btn btn-secondary">ทดสอบการเชื่อมต่อ</button>
          <button id="edit-btn" type="button" class="btn btn-secondary">แก้ไข</button>
        </div>
      </div>

      <!-- Connect / Edit Form (shown only when disconnected or clicking Edit) -->
      <form id="setup-form">
        <label for="url-input">Server Tailscale IP หรือ URL</label>
        <input id="url-input" type="text" placeholder="เช่น 127.0.0.1 หรือ 100.99.122.125" autocomplete="off" required>
        <div class="presets">
          <button type="button" class="chip-btn" data-preset-ip="127.0.0.1">ใช้ 127.0.0.1 (เครื่องนี้)</button>
        </div>
        <div class="hint">ใส่แค่ IP ได้เลย ระบบจะเติม <code>:9528/mcp</code> ให้อัตโนมัติ</div>

        <label for="token-input">MCP Bearer Token</label>
        <div class="input-row">
          <input id="token-input" type="password" placeholder="oscb_mcp_..." autocomplete="off">
          <button id="toggle-token-btn" type="button" class="btn btn-secondary btn-small">แสดง</button>
        </div>
        <div id="token-hint" class="hint">คัดลอกได้จาก Monitor App → ตั้งค่า → AI / Remote MCP Server</div>

        <div class="actions">
          <button id="save-btn" type="submit" class="btn btn-primary">ทดสอบและเชื่อมต่อ (Test &amp; Connect)</button>
          <button id="cancel-edit-btn" type="button" class="btn btn-secondary" style="display:none;">ยกเลิก</button>
        </div>
      </form>

      <div id="msg-box" class="msg"></div>
      <div class="security-note" title="บันทึกไว้ที่ ~/.gemini/odoo-scb-bridge-mcp.json (mode 0600)">
        <span>🔒 บันทึก Token เฉพาะในเครื่องคุณแบบปลอดภัย ไม่ส่งผ่านแชต AI</span>
      </div>
    </div>

    <div id="quick-actions" class="card" style="display:none;">
      <div class="section-title">คำสั่งตรวจสอบด่วน (ส่งเข้าแชต)</div>
      <div class="quick-grid">
        <button type="button" class="btn btn-secondary btn-small" data-prompt="เช็กสถานะ Odoo SCB Bridge, SFTP, และ Java/SCBBCMHash บน Server ให้ที">เช็กสถานะระบบ</button>
        <button type="button" class="btn btn-secondary btn-small" data-prompt="ตรวจสอบ Audit Logs ล่าสุดว่ามีไฟล์ไหนส่งไป SCB ไม่ผ่าน หรือติด WAITING_CONTROL ไหม">ดู Audit Logs ล่าสุด</button>
        <button type="button" class="btn btn-secondary btn-small" data-prompt="ทดสอบการเชื่อมต่อ SCB sFTP ของ Outbound Job ทั้งหมดให้ที">ทดสอบ sFTP SCB</button>
      </div>
    </div>

    <div id="tools-box" class="card" style="display:none;">
      <div class="section-title">
        <span>เครื่องมือที่พร้อมใช้งานบน Server</span>
        <span id="tools-count" class="pill ok">0</span>
      </div>
      <div id="tools-list" class="tools-list"></div>
    </div>
  </div>

  <script>${jsCode}</script>
</body>
</html>
`;

fs.writeFileSync(outHtmlPath, html, 'utf8');
console.log(`Built ${outHtmlPath} (${(Buffer.byteLength(html, 'utf8') / 1024).toFixed(1)} KB)`);
