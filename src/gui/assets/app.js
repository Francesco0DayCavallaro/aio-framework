// AIO Framework GUI - Frontend Application

const API_BASE = '/api';
let currentTab = 'dashboard';

// DOM Elements
const tabs = document.querySelectorAll('.tab');
const panels = document.querySelectorAll('.tab-panel');
const statusEl = document.getElementById('status');
const spinnerEl = document.getElementById('spinner');
const versionEl = document.getElementById('version');
const aboutVersionEl = document.getElementById('about-version');

// Initialize
document.addEventListener('DOMContentLoaded', async () => {
    await loadVersion();
    setupTabs();
    setupForms();
    setupSubTabs();
    loadSettings();
});

async function loadVersion() {
    try {
        const resp = await fetch(`${API_BASE}/version`);
        const data = await resp.json();
        versionEl.textContent = `v${data.version}`;
        aboutVersionEl.textContent = data.version;
    } catch (e) {
        console.warn('Could not load version:', e);
    }
}

function setupTabs() {
    tabs.forEach(tab => {
        tab.addEventListener('click', () => showTab(tab.dataset.tab));
    });
}

function showTab(tabName) {
    tabs.forEach(t => t.classList.toggle('active', t.dataset.tab === tabName));
    panels.forEach(p => p.classList.toggle('active', p.id === `panel-${tabName}`));
    currentTab = tabName;
}

function setupSubTabs() {
    document.querySelectorAll('.sub-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            const container = tab.closest('.card');
            container.querySelectorAll('.sub-tab').forEach(t => t.classList.remove('active'));
            container.querySelectorAll('.sub-panel').forEach(p => p.classList.remove('active'));
            tab.classList.add('active');
            container.querySelector(`#sc-${tab.dataset.subtab}`).classList.add('active');
        });
    });
}

function setupForms() {
    // ELF Stub
    document.getElementById('elf-stub-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            arch: document.getElementById('elf-arch').value,
            output: document.getElementById('elf-output').value,
            strip: document.getElementById('elf-strip').checked,
            inspect: document.getElementById('elf-inspect').checked
        };
        await runAPI('/api/elf-stub', payload, 'ELF Stub');
    });

    // Triage
    document.getElementById('triage-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            binary: document.getElementById('triage-binary').value,
            output_dir: document.getElementById('triage-output').value,
            ghidra_install: document.getElementById('triage-ghidra').value || undefined,
            timeout: parseInt(document.getElementById('triage-timeout').value)
        };
        await runAPI('/api/triage', payload, 'Ghidra Triage');
    });

    // Heap
    document.getElementById('heap-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const source = document.querySelector('input[name="source"]:checked').value;
        const allocator = document.getElementById('heap-allocator').value;
        const format = document.getElementById('heap-format').value;
        const output = document.getElementById('heap-output').value;

        const payload = {
            source: source,
            allocator: allocator,
            format: format,
            output_file: output || undefined,
            pretty: document.getElementById('heap-pretty').checked,
            include_data: document.getElementById('heap-include-data').checked
        };

        if (source === 'pid') {
            payload.pid = parseInt(document.getElementById('heap-pid').value);
        } else if (source === 'core') {
            payload.core_file = document.getElementById('heap-core').value;
        } else if (source === 'vmcore') {
            payload.vmcore_file = document.getElementById('heap-vmcore').value;
            const vmlinux = document.getElementById('heap-vmlinux').value;
            if (vmlinux) payload.vmlinux_file = vmlinux;
        }

        await runAPI('/api/heap', payload, 'Heap Analysis');
    });

    // Shellcode Generate
    document.getElementById('sc-gen-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const template = document.getElementById('sc-template').value;
        const payload = {
            action: 'generate',
            template: template,
            arch: document.getElementById('sc-arch').value,
            output: document.getElementById('sc-gen-output').value
        };
        if (template !== 'execve') payload.port = parseInt(document.getElementById('sc-port').value);
        if (template === 'reverse') payload.ip = document.getElementById('sc-ip').value;
        if (template === 'execve') payload.cmd = document.getElementById('sc-cmd').value;
        await runAPI('/api/shellcode', payload, 'Shellcode Generate');
    });

    // Shellcode Encode
    document.getElementById('sc-enc-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            action: 'encode',
            input_file: document.getElementById('sc-enc-input').value,
            encoder: document.getElementById('sc-encoder').value,
            key: parseKey(document.getElementById('sc-enc-key').value),
            bad_bytes: document.getElementById('sc-enc-bad').value,
            output_file: document.getElementById('sc-enc-output').value
        };
        await runAPI('/api/shellcode', payload, 'Shellcode Encode');
    });

    // Shellcode Decode
    document.getElementById('sc-dec-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            action: 'decode',
            input_file: document.getElementById('sc-dec-input').value,
            encoder: document.getElementById('sc-dec-encoder').value,
            key: parseKey(document.getElementById('sc-dec-key').value),
            output_file: document.getElementById('sc-dec-output').value
        };
        await runAPI('/api/shellcode', payload, 'Shellcode Decode');
    });

    // Shellcode Polymorphic
    document.getElementById('sc-poly-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            action: 'polymorphic',
            input_file: document.getElementById('sc-poly-input').value,
            bad_bytes: document.getElementById('sc-poly-bad').value,
            output_file: document.getElementById('sc-poly-output').value
        };
        await runAPI('/api/shellcode', payload, 'Shellcode Polymorphic');
    });

    // Shellcode Decoder Stub
    document.getElementById('sc-decoder-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            action: 'decoder_stub',
            arch: document.getElementById('sc-dec-arch').value,
            encoder: document.getElementById('sc-dec-encoder').value,
            key: parseKey(document.getElementById('sc-dec-key').value),
            output: document.getElementById('sc-decoder-output').value
        };
        await runAPI('/api/shellcode', payload, 'Decoder Stub');
    });

    // Shellcode Find Key
    document.getElementById('sc-findkey-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            action: 'find_key',
            input_file: document.getElementById('sc-fk-input').value,
            encoder: document.getElementById('sc-fk-encoder').value,
            bad_bytes: document.getElementById('sc-fk-bad').value
        };
        await runAPI('/api/shellcode', payload, 'Find Key');
    });

    // Template change handler
    document.getElementById('sc-template').addEventListener('change', (e) => {
        const val = e.target.value;
        document.getElementById('sc-port-group').style.display = val !== 'execve' ? 'block' : 'none';
        document.getElementById('sc-ip-group').style.display = val === 'reverse' ? 'block' : 'none';
        document.getElementById('sc-cmd-group').style.display = val === 'execve' ? 'block' : 'none';
    });
}

function parseKey(str) {
    const s = str.trim();
    if (s.startsWith('0x') || s.startsWith('0X')) {
        return parseInt(s, 16);
    }
    return parseInt(s, 10);
}

async function runAPI(endpoint, payload, label) {
    setLoading(true);
    setStatus(`Running ${label}...`);

    try {
        const resp = await fetch(`${API_BASE}${endpoint.replace('/api', '')}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        const data = await resp.json();
        if (resp.ok && data.status === 'ok') {
            showResult('success', formatResult(label, data));
            setStatus('Ready');
        } else {
            showResult('error', `[ERROR] ${data.message || data.error || 'Unknown error'}`);
            setStatus('Error');
        }
    } catch (e) {
        showResult('error', `Request failed: ${e.message}`);
        setStatus('Connection error');
    } finally {
        setLoading(false);
    }
}

function formatResult(label, data) {
    if (label === 'Find Key') {
        return `Key found: ${data.key} (decimal: ${data.key_decimal})`;
    }
    if (label === 'Decoder Stub') {
        return `Decoder stub generated: ${data.length} bytes${data.output_file ? `\nOutput: ${data.output_file}` : ''}`;
    }
    if (data.output_file) {
        return `[OK] ${label} completed\nOutput: ${data.output_file}${data.length ? `\nLength: ${data.length} bytes` : ''}${data.key !== undefined ? `\nKey: 0x${data.key.toString(16).padStart(2, '0')}` : ''}`;
    }
    if (data.metadata || data.segments || data.imports || data.call_sites || data.suspicious_strings) {
        // Triage result
        let out = `[OK] ${label} completed\n`;
        if (data.metadata) out += `Arch: ${data.metadata.architecture}, Entry: ${data.metadata.entry_point}\n`;
        if (data.segments) out += `Segments: ${data.segments.length}\n`;
        if (data.imports) out += `Imports: ${data.imports.length}\n`;
        if (data.call_sites) out += `Call sites: ${data.call_sites.length}\n`;
        if (data.suspicious_strings) out += `Suspicious strings: ${data.suspicious_strings.length}\n`;
        return out;
    }
    if (data.stats) {
        // Heap stats
        const s = data.stats;
        return `[OK] ${label} completed\nArenas: ${s.total_arenas}, Chunks: ${s.total_chunks} (${s.free_chunks} free)\nBytes: ${formatBytes(s.total_bytes)} (${formatBytes(s.free_bytes)} free)\nLargest free: ${formatBytes(s.largest_free)}`;
    }
    if (data.arenas) {
        return `[OK] ${label} completed\nArenas found: ${data.arenas.length}`;
    }
    if (data.caches) {
        return `[OK] ${label} completed\nCaches found: ${data.caches.length}`;
    }
    if (data.bin_chunks) {
        return `[OK] ${label} completed\nChunks in bin: ${data.bin_chunks.length}`;
    }
    if (data.output) {
        return `[OK] ${label} completed\n${data.output}`;
    }
    return `[OK] ${label} completed\n${JSON.stringify(data, null, 2)}`;
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
    return `${(bytes / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

function showResult(type, message) {
    const resultEl = document.getElementById(`${currentTab}-result`) || document.getElementById('sc-result') || document.getElementById('elf-stub-result');
    if (!resultEl) return;
    resultEl.className = `result ${type}`;
    resultEl.textContent = message;
    resultEl.classList.remove('hidden');
}

function setLoading(loading) {
    spinnerEl.classList.toggle('hidden', !loading);
    document.querySelectorAll('button[type="submit"], .btn').forEach(btn => {
        btn.disabled = loading;
    });
}

function setStatus(msg) {
    statusEl.textContent = msg;
}

function loadSettings() {
    const saved = localStorage.getItem('aio-gui-settings');
    if (saved) {
        const s = JSON.parse(saved);
        document.getElementById('settings-port').value = s.port || 8080;
        document.getElementById('settings-bind').value = s.bind || '127.0.0.1';
        document.getElementById('settings-browser').checked = s.openBrowser !== false;
        document.getElementById('settings-verbose').checked = s.verbose === true;
    }
}

function saveSettings() {
    const s = {
        port: parseInt(document.getElementById('settings-port').value),
        bind: document.getElementById('settings-bind').value,
        openBrowser: document.getElementById('settings-browser').checked,
        verbose: document.getElementById('settings-verbose').checked
    };
    localStorage.setItem('aio-gui-settings', JSON.stringify(s));
    showResult('info', 'Settings saved. Restart GUI to apply.');
}

// Utility: copy to clipboard
async function copyToClipboard(text) {
    await navigator.clipboard.writeText(text);
    showResult('info', 'Copied to clipboard!');
}

// Keyboard shortcuts
document.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey) {
        switch (e.key) {
            case '1': e.preventDefault(); showTab('dashboard'); break;
            case '2': e.preventDefault(); showTab('elf-stub'); break;
            case '3': e.preventDefault(); showTab('triage'); break;
            case '4': e.preventDefault(); showTab('heap'); break;
            case '5': e.preventDefault(); showTab('shellcode'); break;
            case '6': e.preventDefault(); showTab('settings'); break;
        }
    }
    if (e.key === 'Escape') {
        document.querySelectorAll('.result:not(.hidden)').forEach(el => el.classList.add('hidden'));
    }
});