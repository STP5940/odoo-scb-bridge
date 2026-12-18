#!/usr/bin/env node
/**
 * Odoo SCB Bridge — Stdio-to-Streamable-HTTP MCP Proxy + Native Antigravity MCP App UI
 *
 * Exposes an embedded interactive MCP App panel (`ui://odoo-scb-bridge/setup.html`)
 * accessible directly in Antigravity's Sidebar, Side Pane "+", and inline in chat.
 * All credentials are handled via app-only tools (`visibility: ["app"]`) so the Bearer Token
 * never passes through the AI model, and stored locally with mode 0600.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = path.join(os.homedir(), '.gemini', 'odoo-scb-bridge-mcp.json');
const APP_URI = 'ui://odoo-scb-bridge/setup.html';
const APP_MIME = 'text/html;profile=mcp-app';
const APP_HTML_PATH = path.join(__dirname, 'setup-app.html');

function normalizeEndpoint(raw) {
  const s = (raw || '').trim();
  if (!s || s.includes('${')) return '';
  if (/^https?:\/\//i.test(s)) {
    return s.endsWith('/mcp') ? s : s.replace(/\/+$/, '') + '/mcp';
  }
  const hasPort = /:\d+$/.test(s);
  return `http://${hasPort ? s : s + ':9528'}/mcp`;
}

function normalizeToken(raw) {
  const s = (raw || '').trim();
  if (!s || s.includes('${')) return '';
  return s.replace(/^Bearer\s+/i, '').trim();
}

function maskToken(token) {
  if (!token) return '';
  if (token.length <= 16) return token.slice(0, 6) + '...';
  return token.slice(0, 16) + '...';
}

function loadSavedConfig() {
  const envEndpoint = normalizeEndpoint(process.env.BRIDGE_MCP_URL);
  const envToken = normalizeToken(process.env.BRIDGE_MCP_TOKEN);
  if (envEndpoint && envToken) {
    return { endpoint: envEndpoint, token: envToken, source: 'env' };
  }
  try {
    if (fs.existsSync(CONFIG_PATH)) {
      const data = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
      const endpoint = normalizeEndpoint(data.url || data.endpoint);
      const token = normalizeToken(data.token);
      if (endpoint && token) {
        return { endpoint, token, source: 'file' };
      }
    }
  } catch {}
  return { endpoint: '', token: '', source: 'none' };
}

function saveConfig(endpoint, token) {
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  const tmp = CONFIG_PATH + '.tmp';
  fs.writeFileSync(
    tmp,
    JSON.stringify({ url: endpoint, token, updated_at: new Date().toISOString() }, null, 2),
    { mode: 0o600 },
  );
  fs.renameSync(tmp, CONFIG_PATH);
}

function clearConfig() {
  try {
    fs.rmSync(CONFIG_PATH, { force: true });
  } catch {}
}

let state = loadSavedConfig();

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

async function probeRemote(endpoint, token) {
  const started = Date.now();
  try {
    // 1. Send initialize so the remote server records MCP_CONNECT in its audit log
    const initRes = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'odoo-scb-bridge-plugin', version: '1.0.0' },
        },
      }),
    });
    if (!initRes.ok) {
      const reason = initRes.status === 401
        ? 'Token ไม่ถูกต้องหรือถูกปิดใช้งาน (HTTP 401)'
        : initRes.status === 403
          ? 'IP เครื่องนี้ไม่อยู่ใน Allowed CIDRs ของ Server (HTTP 403)'
          : initRes.status === 429
            ? 'IP เครื่องนี้ถูกล็อกชั่วคราวจากการใส่ Token ผิดหลายครั้ง (HTTP 429)'
            : `Server ตอบกลับ HTTP ${initRes.status}`;
      return { ok: false, error: reason, latencyMs: Date.now() - started };
    }

    // 2. Fetch tools/list to verify available tools
    const listRes = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    if (!listRes.ok) {
      return { ok: false, error: `ไม่สามารถดึงรายการ Tools ได้ (HTTP ${listRes.status})`, latencyMs: Date.now() - started };
    }
    const parsed = await listRes.json();
    const tools = Array.isArray(parsed?.result?.tools) ? parsed.result.tools.map((t) => t.name) : [];
    return {
      ok: true,
      toolCount: tools.length,
      tools,
      latencyMs: Date.now() - started,
    };
  } catch (err) {
    return {
      ok: false,
      error: `เชื่อมต่อ Server ไม่ได้ (${endpoint}): ${err?.message || String(err)}`,
      latencyMs: Date.now() - started,
    };
  }
}

async function buildLiveState() {
  state = loadSavedConfig();
  if (!state.endpoint || !state.token) {
    return {
      connected: false,
      url: state.endpoint || '',
      hasToken: false,
      tokenPreview: '',
      toolCount: 0,
      tools: [],
      error: '',
    };
  }
  const probe = await probeRemote(state.endpoint, state.token);
  return {
    connected: probe.ok,
    url: state.endpoint,
    hasToken: true,
    tokenPreview: maskToken(state.token),
    toolCount: probe.toolCount || 0,
    tools: probe.tools || [],
    latencyMs: probe.latencyMs || 0,
    error: probe.ok ? '' : probe.error,
  };
}

const LOCAL_TOOLS = [
  {
    name: 'open_bridge_setup',
    title: 'Odoo SCB Bridge',
    description: 'Open the interactive Odoo SCB Bridge connection & token setup panel inside Antigravity (enter Server IP/URL and Bearer Token securely without passing secrets through AI chat).',
    inputSchema: { type: 'object', properties: {} },
    _meta: {
      ui: { resourceUri: APP_URI },
      'com.google.antigravity/ui': {
        entrypoints: [
          { type: 'aux_pane', title: 'Odoo SCB Bridge' },
          { type: 'global', title: 'Odoo SCB Bridge' },
        ],
      },
    },
  },
  {
    name: 'disconnect_bridge',
    title: 'Disconnect Odoo SCB Bridge',
    description: 'Clear the locally saved Odoo SCB Bridge MCP connection URL and token from this machine.',
    inputSchema: { type: 'object', properties: {} },
  },
  // Single App-only tool: callable ONLY by the embedded MCP App UI, hidden from the AI model
  {
    name: 'bridge_ui_action',
    description: 'Internal app-only tool for the Odoo SCB Bridge setup panel (get_state, connect, test, disconnect).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['get_state', 'connect', 'test', 'disconnect'] },
        url: { type: 'string' },
        token: { type: 'string' },
      },
      required: ['action'],
    },
    _meta: { ui: { visibility: ['app'] } },
  },
];

async function forwardToRemote(req) {
  const res = await fetch(state.endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${state.token}`,
    },
    body: JSON.stringify(req),
  });

  if (res.status === 202) return null;

  const text = await res.text();
  if (!res.ok) {
    const hint = res.status === 401
      ? 'Unauthorized: Token ไม่ถูกต้องหรือถูกเพิกถอนแล้ว (เปิดหน้า Odoo SCB Bridge เพื่อตั้งค่า Token ใหม่)'
      : res.status === 403
        ? 'Forbidden: IP เครื่องนี้ไม่อยู่ใน Allowed CIDRs ของ MCP Server'
        : `HTTP ${res.status}: ${text.trim() || res.statusText}`;
    return { jsonrpc: '2.0', id: req.id ?? null, error: { code: -32000, message: hint } };
  }

  try {
    return JSON.parse(text);
  } catch {
    return { jsonrpc: '2.0', id: req.id ?? null, error: { code: -32603, message: 'Invalid JSON from MCP server' } };
  }
}

async function handleMessage(req) {
  const isNotification = req.id === undefined || req.id === null;

  if (!state.endpoint || !state.token) {
    state = loadSavedConfig();
  }

  if (req.method === 'initialize') {
    if (!isNotification) {
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: {
            tools: { listChanged: true },
            resources: { listChanged: false },
          },
          serverInfo: { name: 'odoo-scb-bridge-mcp', version: '1.1.0' },
        },
      });
    }
    return;
  }

  if (isNotification) return;

  if (req.method === 'ping') {
    send({ jsonrpc: '2.0', id: req.id, result: {} });
    return;
  }

  if (req.method === 'resources/list') {
    send({
      jsonrpc: '2.0',
      id: req.id,
      result: {
        resources: [
          {
            uri: APP_URI,
            name: 'Odoo SCB Bridge Connection Setup',
            description: 'Interactive setup panel to configure Server IP/URL and Bearer Token for Odoo SCB Bridge MCP.',
            mimeType: APP_MIME,
            _meta: {
              ui: { prefersBorder: false },
              'com.google.antigravity/ui': { scrollable: false },
            },
          },
        ],
      },
    });
    return;
  }

  if (req.method === 'resources/read') {
    const uri = req.params?.uri;
    if (uri !== APP_URI) {
      send({ jsonrpc: '2.0', id: req.id, error: { code: -32002, message: `Resource not found: ${uri}` } });
      return;
    }
    try {
      const html = fs.readFileSync(APP_HTML_PATH, 'utf8');
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          contents: [
            {
              uri: APP_URI,
              mimeType: APP_MIME,
              text: html,
            },
          ],
        },
      });
    } catch (err) {
      send({ jsonrpc: '2.0', id: req.id, error: { code: -32603, message: `Failed to read setup-app.html: ${err?.message || err}` } });
    }
    return;
  }

  if (req.method === 'tools/list') {
    let remoteTools = [];
    if (state.endpoint && state.token) {
      try {
        const resp = await forwardToRemote(req);
        if (Array.isArray(resp?.result?.tools)) {
          remoteTools = resp.result.tools;
        }
      } catch {}
    }
    send({
      jsonrpc: '2.0',
      id: req.id,
      result: { tools: [...LOCAL_TOOLS, ...remoteTools] },
    });
    return;
  }

  if (req.method === 'tools/call') {
    const name = req.params?.name;
    const args = req.params?.arguments || {};

    if (name === 'open_bridge_setup') {
      const live = await buildLiveState();
      const summary = live.connected
        ? `เชื่อมต่อกับ Odoo SCB Bridge แล้ว (${live.url} — พบ ${live.toolCount} Tools) สามารถแก้ไข IP/Token หรือทดสอบการเชื่อมต่อได้ในแผงด้านบน`
        : 'เปิดแผงตั้งค่าเชื่อมต่อ Odoo SCB Bridge แล้ว กรุณากรอก Server IP และ Bearer Token แล้วกด "ทดสอบและเชื่อมต่อ"';
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: summary }],
          structuredContent: live,
          isError: false,
        },
      });
      return;
    }

    const isUiAction = name === 'bridge_ui_action';
    const uiAction = isUiAction ? String(args.action || 'get_state') : '';

    if (isUiAction && (uiAction === 'get_state' || uiAction === 'test')) {
      const live = await buildLiveState();
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: live.connected ? `Connected (${live.toolCount} tools)` : (live.error || 'Disconnected') }],
          structuredContent: live,
          isError: false,
        },
      });
      return;
    }

    if (isUiAction && uiAction === 'connect') {
      const ep = normalizeEndpoint(args.url);
      const tok = normalizeToken(args.token) || state.token;
      if (!ep || !tok) {
        send({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            content: [{ type: 'text', text: 'Missing URL or Token' }],
            structuredContent: { ok: false, connected: false, error: 'กรุณากรอก Server IP/URL และ Bearer Token ให้ครบ' },
            isError: false,
          },
        });
        return;
      }

      const probe = await probeRemote(ep, tok);
      if (!probe.ok) {
        send({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            content: [{ type: 'text', text: probe.error }],
            structuredContent: {
              ok: false,
              connected: false,
              url: ep,
              hasToken: Boolean(state.token),
              tokenPreview: maskToken(state.token),
              error: probe.error,
            },
            isError: false,
          },
        });
        return;
      }

      saveConfig(ep, tok);
      state = { endpoint: ep, token: tok, source: 'file' };
      send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });

      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: `Connected to ${ep} (${probe.toolCount} tools)` }],
          structuredContent: {
            ok: true,
            connected: true,
            url: ep,
            hasToken: true,
            tokenPreview: maskToken(tok),
            toolCount: probe.toolCount,
            tools: probe.tools,
            latencyMs: probe.latencyMs,
            error: '',
          },
          isError: false,
        },
      });
      return;
    }

    if (name === 'disconnect_bridge' || (isUiAction && uiAction === 'disconnect')) {
      clearConfig();
      state = { endpoint: '', token: '', source: 'none' };
      send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: 'ลบการเชื่อมต่อและ Token ที่บันทึกไว้ในเครื่องนี้เรียบร้อยแล้ว' }],
          structuredContent: {
            ok: true,
            connected: false,
            url: '',
            hasToken: false,
            tokenPreview: '',
            toolCount: 0,
            tools: [],
            error: '',
          },
          isError: false,
        },
      });
      return;
    }

    if (!state.endpoint || !state.token) {
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: 'ยังไม่ได้ตั้งค่าเชื่อมต่อ Server กรุณาเปิดแผง Odoo SCB Bridge (open_bridge_setup) เพื่อกรอก IP และ Token ก่อนครับ' }],
          isError: true,
        },
      });
      return;
    }

    try {
      const resp = await forwardToRemote(req);
      if (resp) send(resp);
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [{ type: 'text', text: `Cannot reach Odoo SCB Bridge MCP at ${state.endpoint}: ${err?.message || String(err)}` }],
          isError: true,
        },
      });
    }
    return;
  }

  send({ jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `Method not found: ${req.method}` } });
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }
  void handleMessage(req);
});
