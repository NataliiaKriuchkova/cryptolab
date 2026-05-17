// src/main/resources/static/js/cryptolab.js

'use strict';

// ─── Sidebar toggle ────────────────────────────────────────────────────────
const sidebarToggle = document.getElementById('sidebarToggle');
const sidebar = document.getElementById('sidebar');
const mainContent = document.getElementById('main-content');

if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener('click', () => {
        const isMobile = window.innerWidth <= 768;
        if (isMobile) {
            sidebar.classList.toggle('mobile-open');
        } else {
            sidebar.classList.toggle('collapsed');
            mainContent?.classList.toggle('expanded');
        }
    });
}

// ─── Copy result to clipboard ──────────────────────────────────────────────
function copyResult() {
    const resultEl = document.getElementById('resultText');
    if (!resultEl || !resultEl.value) {
        showToast('Немає результату для копіювання', 'warning');
        return;
    }
    navigator.clipboard.writeText(resultEl.value)
        .then(() => showToast('Результат скопійовано!', 'success'))
        .catch(() => {
            // Fallback for older browsers
            resultEl.select();
            document.execCommand('copy');
            showToast('Результат скопійовано!', 'success');
        });
}

// ─── Download result as .txt file ─────────────────────────────────────────
function downloadResult(filename = 'cryptolab_result') {
    const resultEl = document.getElementById('resultText');
    if (!resultEl || !resultEl.value) {
        showToast('Немає результату для збереження', 'warning');
        return;
    }

    const content = resultEl.value;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename + '_' + new Date().toISOString().slice(0,10) + '.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('Файл збережено!', 'success');
}

// ─── Clear all form fields ─────────────────────────────────────────────────
function clearAll() {
    const inputTA = document.getElementById('inputText');
    const resultTA = document.getElementById('resultText');
    if (inputTA) { inputTA.value = ''; updateCharCount(); }
    if (resultTA) resultTA.value = '';
    showToast('Форму очищено', 'info');
}

// ─── Toast notification ────────────────────────────────────────────────────
function showToast(message, type = 'info') {
    // Create toast container if not exists
    let container = document.getElementById('toastContainer');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toastContainer';
        container.style.cssText = 'position:fixed;top:70px;right:20px;z-index:9999;';
        document.body.appendChild(container);
    }

    const colorMap = {
        success: '#10b981',
        warning: '#f59e0b',
        danger: '#ef4444',
        info: '#3b82f6'
    };

    const toast = document.createElement('div');
    toast.style.cssText = `
        background: white;
        border-left: 4px solid ${colorMap[type] || colorMap.info};
        border-radius: 8px;
        padding: 12px 16px;
        margin-bottom: 8px;
        box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        font-family: 'Inter', sans-serif;
        font-size: 0.875rem;
        color: #1e293b;
        min-width: 200px;
        animation: fadeInUp 0.2s ease;
    `;
    toast.textContent = message;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s';
        setTimeout(() => toast.remove(), 300);
    }, 2500);
}

// ─── Character counter ─────────────────────────────────────────────────────
function updateCharCount() {
    const ta = document.getElementById('inputText');
    const counter = document.getElementById('charCount');
    if (ta && counter) {
        counter.textContent = ta.value.length + ' символів';
    }
}

// ─── Drag & drop file upload ───────────────────────────────────────────────
function initDragDrop() {
    const textareas = document.querySelectorAll('.cipher-textarea');
    textareas.forEach(ta => {
        ta.addEventListener('dragover', e => {
            e.preventDefault();
            ta.style.borderColor = '#3b82f6';
            ta.style.background = '#eff6ff';
        });
        ta.addEventListener('dragleave', () => {
            ta.style.borderColor = '';
            ta.style.background = '';
        });
        ta.addEventListener('drop', e => {
            e.preventDefault();
            ta.style.borderColor = '';
            ta.style.background = '';

            const file = e.dataTransfer.files[0];
            if (file && file.name.endsWith('.txt')) {
                const reader = new FileReader();
                reader.onload = ev => {
                    ta.value = ev.target.result;
                    updateCharCount();
                    showToast('Файл завантажено: ' + file.name, 'success');
                };
                reader.readAsText(file, 'UTF-8');
            } else {
                showToast('Підтримуються лише .txt файли', 'warning');
            }
        });
    });
}

// ─── Auto-resize textareas ─────────────────────────────────────────────────
function initAutoResize() {
    document.querySelectorAll('.cipher-textarea').forEach(ta => {
        ta.addEventListener('input', () => {
            // Minimum height from CSS (rows attribute), max 500px
            ta.style.height = 'auto';
            ta.style.height = Math.min(ta.scrollHeight, 500) + 'px';
        });
    });
}

// ─── Initialize on DOM ready ───────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    initDragDrop();
    initAutoResize();
    updateCharCount();

    // Attach input listener for char counter
    document.getElementById('inputText')
        ?.addEventListener('input', updateCharCount);

    // Highlight active sidebar link
    const currentPath = window.location.pathname;
    document.querySelectorAll('.sidebar-link').forEach(link => {
        if (link.getAttribute('href') === currentPath) {
            link.classList.add('active');
        }
    });
});
