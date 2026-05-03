const invokeFn = (() => {
  if (window.__TAURI__?.core?.invoke) return window.__TAURI__.core.invoke;
  if (window.__TAURI__?.invoke) return window.__TAURI__.invoke;
  if (window.__TAURI__?.tauri?.invoke) return window.__TAURI__.tauri.invoke;
  return null;
})();

let scanButton = null;
let statusEl = null;
let summaryCountEl = null;
let summarySizeEl = null;
let resultsList = null;
let scanInfo = null;

function formatBytes(bytes) {
  if (bytes === 0) return '0B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** index).toFixed(2)}${units[index]}`;
}

function appIconForName(name) {
  const lower = name.toLowerCase();
  if (lower.includes('chrome') || lower.includes('chromium') || lower.includes('brave') || lower.includes('vivaldi') || lower.includes('arc')) return '🌐';
  if (lower.includes('edge')) return '🧊';
  if (lower.includes('electron')) return '⚡';
  if (lower.includes('wechat') || lower.includes('qq') || lower.includes('tencent')) return '💬';
  if (lower.includes('discord') || lower.includes('slack')) return '💬';
  if (lower.includes('dingtalk') || lower.includes('lark') || lower.includes('feishu') || lower.includes('telegram')) return '💬';
  if (lower.includes('code') || lower.includes('vscode') || lower.includes('cursor') || lower.includes('windsurf') || lower.includes('github')) return '💻';
  if (lower.includes('spotify') || lower.includes('music') || lower.includes('echo')) return '🎵';
  if (lower.includes('figma') || lower.includes('notion') || lower.includes('obsidian')) return '📝';
  if (lower.includes('cef')) return '🧩';
  return '🖥️';
}

function setStatus(text) {
  statusEl.textContent = text;
}

function renderResults(result) {
  summaryCountEl.textContent = result.items.length;
  summarySizeEl.textContent = formatBytes(result.total_size);
  scanInfo.textContent = `已扫描目录：${result.scanned_roots.join('，')}，用时 ${result.elapsed_ms} ms。`;
  resultsList.innerHTML = '';

  if (result.items.length === 0) {
    resultsList.innerHTML = '<div class="result-card"><div class="result-left"><div class="app-icon">🧩</div><div class="app-meta"><strong>未找到使用 CEF 的应用</strong><small>请确认系统内存在 CEF 相关程序，或稍后重试。</small></div></div></div>';
    return;
  }

  result.items.forEach((item) => {
    const card = document.createElement('div');
    card.className = 'result-card';
    const icon = appIconForName(item.name);
    card.innerHTML = `
      <div class="result-left">
        <div class="app-icon">${icon}</div>
        <div class="app-meta">
          <strong>${item.name}</strong>
          <small>${item.path}</small>
        </div>
      </div>
      <div class="result-right">
        <span>${formatBytes(item.size)}</span>
        <small>${item.kind === 'directory' ? '目录' : '文件'}</small>
      </div>
    `;
    resultsList.appendChild(card);

    // 尝试加载真实应用图标
    if (invokeFn) {
      loadRealIcon(item.path, card);
    }
  });
}

async function loadRealIcon(appPath, card) {
  try {
    const dataUrl = await invokeFn('get_app_icon', { appPath });
    const iconEl = card.querySelector('.app-icon');
    if (iconEl && dataUrl) {
      iconEl.innerHTML = `<img src="${dataUrl}" class="app-icon-img" alt="">`;
    }
  } catch {
    // 使用 emoji 回退
  }
}

async function scanCef() {
  if (!invokeFn) {
    setStatus('Tauri API 未就绪');
    return;
  }

  setStatus('正在扫描，请稍候...');
  scanButton.disabled = true;
  scanButton.textContent = '扫描中...';

  try {
    const result = await invokeFn('scan_cef_apps');
    renderResults(result);
    setStatus('扫描完成');
  } catch (error) {
    console.error(error);
    setStatus('扫描失败，请重启应用重试');
  } finally {
    scanButton.disabled = false;
    scanButton.textContent = '开始扫描';
  }
}

window.addEventListener('DOMContentLoaded', () => {
  scanButton = document.querySelector('#scan-button');
  statusEl = document.querySelector('#status');
  summaryCountEl = document.querySelector('#summary-count');
  summarySizeEl = document.querySelector('#summary-size');
  resultsList = document.querySelector('#results-list');
  scanInfo = document.querySelector('#scan-info');

  if (scanButton) {
    scanButton.addEventListener('click', scanCef);
  }
});
