import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'Odoo SCB Bridge', version: '1.0.0' }, {});

const $ = (id) => document.getElementById(id);

let isEditing = false;
let currentState = {
  connected: false,
  url: '',
  hasToken: false,
  tokenPreview: '',
  toolCount: 0,
  tools: [],
  latencyMs: 0,
  error: '',
};

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderState(data) {
  if (!data || typeof data !== 'object') return;
  currentState = { ...currentState, ...data };

  const pill = $('status-pill');
  const dot = $('status-dot');
  const pillText = $('status-text');
  const connectedView = $('connected-view');
  const formView = $('setup-form');
  const cancelEditBtn = $('cancel-edit-btn');
  const urlInput = $('url-input');
  const tokenInput = $('token-input');
  const tokenHint = $('token-hint');
  const toolsBox = $('tools-box');
  const toolsList = $('tools-list');
  const toolsCount = $('tools-count');

  const showConnectedCard = currentState.connected && !isEditing;

  if (currentState.connected) {
    pill.className = 'pill ok';
    dot.className = 'dot ok';
    pillText.textContent = `เชื่อมต่อแล้ว (${currentState.toolCount || 0} Tools)`;
  } else {
    pill.className = 'pill off';
    dot.className = 'dot off';
    pillText.textContent = 'ยังไม่เชื่อมต่อ';
  }

  // Toggle between clean Connected Summary Card and Connect/Edit Form
  connectedView.style.display = showConnectedCard ? 'block' : 'none';
  formView.style.display = showConnectedCard ? 'none' : 'block';
  cancelEditBtn.style.display = (currentState.connected && isEditing) ? 'inline-flex' : 'none';

  // Populate Connected Summary Card
  if (showConnectedCard) {
    $('summary-url').textContent = currentState.url || '-';
    $('summary-token').textContent = currentState.tokenPreview || 'oscb_mcp_...';
    $('summary-latency').textContent = currentState.latencyMs
      ? `ออนไลน์ (${currentState.latencyMs} ms)`
      : 'ออนไลน์';
  }

  // Populate Form fields when disconnected or editing
  if (currentState.url && !urlInput.dataset.dirty) {
    urlInput.value = currentState.url;
  }
  if (currentState.hasToken) {
    tokenInput.placeholder = `บันทึกไว้แล้ว (${currentState.tokenPreview || 'oscb_mcp_...'}) — เว้นว่างเพื่อใช้ตัวเดิม`;
    tokenHint.textContent = 'เว้นว่างไว้เพื่อใช้ Token เดิม หรือวาง Token ใหม่เพื่อเปลี่ยน';
  } else {
    tokenInput.placeholder = 'oscb_mcp_...';
    tokenHint.textContent = 'คัดลอกได้จาก Monitor App → ตั้งค่า → AI / Remote MCP Server';
  }

  // Available tools preview
  const tools = Array.isArray(currentState.tools) ? currentState.tools : [];
  if (tools.length > 0 && currentState.connected) {
    toolsBox.style.display = 'block';
    toolsCount.textContent = String(tools.length);
    toolsList.innerHTML = tools
      .map((name) => `<span class="tool-chip">${escapeHtml(name)}</span>`)
      .join('');
  } else {
    toolsBox.style.display = 'none';
  }

  // Show quick-prompt buttons only when connected and host supports sending messages
  const caps = app.getHostCapabilities?.();
  const quickBox = $('quick-actions');
  if (quickBox) {
    quickBox.style.display = currentState.connected && caps?.message ? 'block' : 'none';
  }
}

function showMessage(type, html) {
  const box = $('msg-box');
  box.className = `msg ${type}`;
  box.innerHTML = html;
}

function clearMessage() {
  const box = $('msg-box');
  box.className = 'msg';
  box.innerHTML = '';
}

function setBusy(busy, label) {
  const saveBtn = $('save-btn');
  const testBtn = $('test-btn');
  const editBtn = $('edit-btn');
  const disconnectBtn = $('disconnect-btn');
  const cancelEditBtn = $('cancel-edit-btn');
  if (saveBtn) {
    saveBtn.disabled = busy;
    saveBtn.textContent = busy ? (label || 'กำลังเชื่อมต่อ...') : (isEditing ? 'บันทึกและเชื่อมต่อใหม่' : 'ทดสอบและเชื่อมต่อ (Test & Connect)');
  }
  if (testBtn) testBtn.disabled = busy;
  if (editBtn) editBtn.disabled = busy;
  if (disconnectBtn) disconnectBtn.disabled = busy;
  if (cancelEditBtn) cancelEditBtn.disabled = busy;
}

async function refreshState() {
  try {
    const res = await app.callServerTool({
      name: 'bridge_ui_action',
      arguments: { action: 'get_state' },
    });
    if (res?.structuredContent) {
      if (res.structuredContent.connected) isEditing = false;
      renderState(res.structuredContent);
      if (!res.structuredContent.connected && res.structuredContent.error) {
        showMessage('err', escapeHtml(res.structuredContent.error));
      }
    }
  } catch (err) {
    showMessage('err', `โหลดสถานะไม่สำเร็จ: ${escapeHtml(err?.message || String(err))}`);
  }
}

async function handleSave(e) {
  e.preventDefault();
  clearMessage();
  const url = $('url-input').value.trim();
  const token = $('token-input').value.trim();
  if (!url) {
    showMessage('err', 'กรุณากรอก Server IP หรือ URL');
    return;
  }
  if (!token && !currentState.hasToken) {
    showMessage('err', 'กรุณากรอก MCP Bearer Token');
    return;
  }

  setBusy(true, 'กำลังทดสอบการเชื่อมต่อ...');
  try {
    const res = await app.callServerTool({
      name: 'bridge_ui_action',
      arguments: { action: 'connect', url, token },
    });
    const data = res?.structuredContent || {};
    if (!data.ok) {
      renderState(data);
      showMessage('err', escapeHtml(data.error || 'เชื่อมต่อไม่สำเร็จ'));
      return;
    }
    isEditing = false;
    $('url-input').dataset.dirty = '';
    $('token-input').value = '';
    renderState(data);
    showMessage(
      'ok',
      `<strong>เชื่อมต่อสำเร็จ!</strong> พบ <strong>${Number(data.toolCount || 0)} Tools</strong> (${Number(data.latencyMs || 0)} ms) — พร้อมใช้งานกับ AI ได้ทันที`,
    );
  } catch (err) {
    showMessage('err', escapeHtml(err?.message || String(err)));
  } finally {
    setBusy(false);
  }
}

async function handleTest() {
  clearMessage();
  setBusy(true, 'กำลังทดสอบ...');
  try {
    const res = await app.callServerTool({
      name: 'bridge_ui_action',
      arguments: { action: 'test' },
    });
    const data = res?.structuredContent || {};
    renderState(data);
    if (data.connected) {
      showMessage(
        'ok',
        `<strong>เชื่อมต่อปกติ!</strong> ตอบกลับใน ${Number(data.latencyMs || 0)} ms (พบ ${Number(data.toolCount || 0)} Tools)`,
      );
    } else {
      showMessage('err', escapeHtml(data.error || 'ไม่สามารถเชื่อมต่อกับ Server ได้'));
    }
  } catch (err) {
    showMessage('err', escapeHtml(err?.message || String(err)));
  } finally {
    setBusy(false);
  }
}

async function handleDisconnect() {
  clearMessage();
  setBusy(true, 'กำลังตัดการเชื่อมต่อ...');
  try {
    const res = await app.callServerTool({
      name: 'bridge_ui_action',
      arguments: { action: 'disconnect' },
    });
    const data = res?.structuredContent || {};
    isEditing = false;
    $('url-input').dataset.dirty = '';
    $('url-input').value = '';
    $('token-input').value = '';
    renderState({
      connected: false,
      url: '',
      hasToken: false,
      tokenPreview: '',
      toolCount: 0,
      tools: [],
      latencyMs: 0,
      ...data,
    });
    showMessage('info', 'ตัดการเชื่อมต่อและล้าง Token ออกจากเครื่องเรียบร้อยแล้ว');
  } catch (err) {
    showMessage('err', escapeHtml(err?.message || String(err)));
  } finally {
    setBusy(false);
  }
}

function wireUI() {
  $('setup-form').addEventListener('submit', handleSave);
  $('test-btn').addEventListener('click', handleTest);
  $('disconnect-btn').addEventListener('click', handleDisconnect);

  $('edit-btn').addEventListener('click', () => {
    clearMessage();
    isEditing = true;
    $('url-input').dataset.dirty = '';
    $('url-input').value = currentState.url || '';
    $('token-input').value = '';
    renderState(currentState);
    setBusy(false);
    $('url-input').focus();
  });

  $('cancel-edit-btn').addEventListener('click', () => {
    clearMessage();
    isEditing = false;
    $('url-input').dataset.dirty = '';
    $('token-input').value = '';
    renderState(currentState);
  });

  $('url-input').addEventListener('input', () => {
    $('url-input').dataset.dirty = '1';
  });

  $('toggle-token-btn').addEventListener('click', () => {
    const inp = $('token-input');
    const showing = inp.type === 'text';
    inp.type = showing ? 'password' : 'text';
    $('toggle-token-btn').textContent = showing ? 'แสดง' : 'ซ่อน';
  });

  document.querySelectorAll('[data-preset-ip]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('url-input').value = btn.getAttribute('data-preset-ip') || '';
      $('url-input').dataset.dirty = '1';
      $('url-input').focus();
    });
  });

  document.querySelectorAll('[data-prompt]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = btn.getAttribute('data-prompt');
      if (!text) return;
      try {
        await app.sendMessage({
          role: 'user',
          content: [{ type: 'text', text }],
        });
      } catch (err) {
        showMessage('err', escapeHtml(err?.message || String(err)));
      }
    });
  });
}

// Register MCP App handlers BEFORE connect() so no notification is missed
app.ontoolresult = (result) => {
  if (result?.structuredContent) {
    if (result.structuredContent.connected) isEditing = false;
    renderState(result.structuredContent);
  }
};

app.onhostcontextchanged = (ctx) => {
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function init() {
  wireUI();
  await app.connect();
  const ctx = app.getHostContext();
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
  await refreshState();
}

init().catch((err) => {
  showMessage('err', `ไม่สามารถเริ่มต้นหน้าตั้งค่าได้: ${escapeHtml(err?.message || String(err))}`);
});
