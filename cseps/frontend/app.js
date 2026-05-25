/**
 * CSePS Frontend — App Controller
 * Vanilla JS SPA connecting to the Flask REST API
 */

const API = window.location.origin + '/api';

// ============================================================
// Utilities
// ============================================================

function formatLKR(amount) {
    if (amount == null) return '—';
    return 'LKR ' + Number(amount).toLocaleString('en-LK', {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2
    });
}

function formatTimestamp(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    return d.toLocaleString('en-GB', {
        year: 'numeric', month: 'short', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
}

function formatDate(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    return d.toLocaleString('en-GB', {
        year: 'numeric', month: 'short', day: '2-digit',
        hour: '2-digit', minute: '2-digit'
    });
}

function datetimeLocalToTimestamp(val) {
    // Add 59 seconds because the datetime-local input only provides minute precision.
    // This allows Opening bids submitted in the "current" minute without waiting.
    return Math.floor(new Date(val).getTime() / 1000) + 59;
}

async function apiCall(endpoint, options = {}) {
    try {
        const res = await fetch(`${API}${endpoint}`, {
            headers: { 'Content-Type': 'application/json' },
            ...options
        });
        return await res.json();
    } catch (err) {
        console.error(`API Error [${endpoint}]:`, err);
        return { status: 'error', message: err.message };
    }
}

// ============================================================
// Toast Notifications
// ============================================================

function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;

    const icons = { success: '✅', error: '❌', info: 'ℹ️' };
    toast.innerHTML = `<span>${icons[type] || ''}</span><span>${message}</span>`;

    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4000);
}

// ============================================================
// Tab Navigation
// ============================================================

document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => {
        // Deactivate all
        document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));

        // Activate clicked
        tab.classList.add('active');
        const tabId = tab.dataset.tab;
        document.getElementById(`tab-${tabId}`).classList.add('active');

        // Load data for each tab
        switch (tabId) {
            case 'dashboard': refreshDashboard(); break;
            case 'bids': loadBids(); break;
            case 'ledger': loadLedger(); break;
        }
    });
});

// ============================================================
// Health Check & Clock
// ============================================================

async function checkHealth() {
    const badge = document.getElementById('health-badge');
    const dot = badge.querySelector('.health-dot');
    const text = badge.querySelector('.health-text');

    dot.className = 'health-dot checking';
    text.textContent = 'Checking...';

    const data = await apiCall('/health');

    if (data.status === 'healthy') {
        dot.className = 'health-dot healthy';
        text.textContent = 'System Healthy';
        document.getElementById('stat-status').textContent = '✅ Healthy';
        document.getElementById('stat-status').style.color = 'var(--green)';
    } else if (data.status === 'unhealthy') {
        dot.className = 'health-dot unhealthy';
        text.textContent = 'Not Initialized';
        document.getElementById('stat-status').textContent = '⚠️ Not Init';
        document.getElementById('stat-status').style.color = 'var(--gold)';
    } else {
        dot.className = 'health-dot unhealthy';
        text.textContent = 'Error';
        document.getElementById('stat-status').textContent = '❌ Error';
        document.getElementById('stat-status').style.color = 'var(--red)';
    }
}

function updateClock() {
    const el = document.getElementById('server-time');
    const now = new Date();
    el.textContent = now.toLocaleTimeString('en-GB');
}

setInterval(updateClock, 1000);
updateClock();

// Auto-check health every 30s
setInterval(checkHealth, 30000);

// ============================================================
// Dashboard
// ============================================================

async function refreshDashboard() {
    checkHealth();
    loadStats();
    loadConfig();
    loadKeyStatus();
}

async function loadStats() {
    const data = await apiCall('/ledger/stats');
    if (data.status === 'success') {
        document.getElementById('stat-bids').textContent = data.total_bids || 0;
        document.getElementById('stat-bidders').textContent = data.unique_bidders || 0;
        document.getElementById('stat-ledger').textContent = data.total_entries || 0;
    }
}

async function loadConfig() {
    const data = await apiCall('/config');
    const el = document.getElementById('crypto-config');

    if (data.cryptography) {
        const c = data.cryptography;
        const t = data.threshold_scheme;
        el.innerHTML = `
            <div class="config-item"><span class="config-key">Signature</span><span class="config-val">${c.signature_algorithm}</span></div>
            <div class="config-item"><span class="config-key">Encryption</span><span class="config-val">${c.encryption_scheme}</span></div>
            <div class="config-item"><span class="config-key">Symmetric</span><span class="config-val">${c.symmetric_cipher}</span></div>
            <div class="config-item"><span class="config-key">Hash</span><span class="config-val">${c.hash_algorithm}</span></div>
            <div class="config-item"><span class="config-key">Threshold</span><span class="config-val">${t.threshold} (${t.name})</span></div>
        `;
    } else {
        el.innerHTML = '<div class="empty-state-text">Could not load config</div>';
    }
}

async function loadKeyStatus() {
    const data = await apiCall('/keys/status');
    const el = document.getElementById('key-status');

    if (data.status === 'success') {
        let html = '';

        // Gov key
        html += `<div class="key-item">
            <span class="key-dot ${data.government_public_key ? 'present' : 'missing'}"></span>
            <span class="key-name">Government Public Key</span>
        </div>`;

        // Shares
        const shares = data.shares || {};
        for (const [party, present] of Object.entries(shares)) {
            html += `<div class="key-item">
                <span class="key-dot ${present ? 'present' : 'missing'}"></span>
                <span class="key-name">Share: ${party}</span>
            </div>`;
        }

        // Bidders
        const bidders = data.bidders || {};
        for (const [bidder, keys] of Object.entries(bidders)) {
            const ok = keys.public_key && keys.private_key;
            html += `<div class="key-item">
                <span class="key-dot ${ok ? 'present' : 'missing'}"></span>
                <span class="key-name">Bidder: ${bidder}</span>
            </div>`;
        }

        // Ready?
        html += `<div class="key-item" style="padding-top:12px; border-top: 1px solid var(--border);">
            <span class="key-dot ${data.system_ready ? 'present' : 'missing'}"></span>
            <span class="key-name" style="font-weight:700;">${data.system_ready ? 'System Ready' : 'System Not Ready'}</span>
        </div>`;

        el.innerHTML = html;
    } else {
        el.innerHTML = '<div class="empty-state-text">Keys not initialized — click "Initialize System"</div>';
    }
}

// ============================================================
// Initialize System
// ============================================================

async function initSystem() {
    const btn = document.getElementById('btn-init');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Initializing...';

    const data = await apiCall('/init', { method: 'POST' });

    if (data.status === 'success') {
        showToast('System initialized! Keys & shares generated.', 'success');

        // Show government shares in modal for the user to copy
        if (data.details && data.details.government_shares) {
            const sharesContent = document.getElementById('shares-modal-content');
            let sharesHtml = Object.entries(data.details.government_shares)
                .map(([party, shareObj]) => {
                    return `
                        <div style="margin-bottom: 10px; padding: 10px; background: white; border-left: 4px solid var(--primary-color);">
                            <strong>${party.replace('_', ' ').toUpperCase()}</strong><br>
                            <code style="display: block; word-break: break-all; margin-top: 5px; color: #333;">${JSON.stringify(shareObj)}</code>
                        </div>
                    `;
                }).join('');
            sharesContent.innerHTML = sharesHtml;
            document.getElementById('shares-modal').showModal();
        }

        refreshDashboard();
    } else {
        showToast(`Init failed: ${data.message}`, 'error');
    }

    btn.disabled = false;
    btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg> Initialize System`;
}

// ============================================================
// Submit Bid
// ============================================================

async function submitBid(e) {
    e.preventDefault();

    const bidder = document.getElementById('bidder-id').value;
    const amount = parseFloat(document.getElementById('bid-amount').value);
    const description = document.getElementById('bid-description').value;

    if (!bidder || !amount) {
        showToast('Please fill in all required fields', 'error');
        return;
    }

    // Show pipeline
    const flow = document.getElementById('submission-flow');
    flow.style.display = 'block';
    const steps = ['step-encrypt', 'step-sign', 'step-ledger', 'step-done'];
    steps.forEach(s => {
        document.getElementById(s).classList.remove('active', 'done');
    });

    // Animate steps
    const btn = document.getElementById('btn-submit-bid');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Submitting...';

    // Step 1: Encrypt
    document.getElementById('step-encrypt').classList.add('active');
    await new Promise(r => setTimeout(r, 400));

    const data = await apiCall('/bids/submit', {
        method: 'POST',
        body: JSON.stringify({
            bidder: bidder,
            amount: amount,
            metadata: description ? { description } : {}
        })

    });

    if (data.status === 'success') {
        // Animate remaining steps
        document.getElementById('step-encrypt').classList.remove('active');
        document.getElementById('step-encrypt').classList.add('done');

        document.getElementById('step-sign').classList.add('active');
        await new Promise(r => setTimeout(r, 300));
        document.getElementById('step-sign').classList.remove('active');
        document.getElementById('step-sign').classList.add('done');

        document.getElementById('step-ledger').classList.add('active');
        await new Promise(r => setTimeout(r, 300));
        document.getElementById('step-ledger').classList.remove('active');
        document.getElementById('step-ledger').classList.add('done');

        document.getElementById('step-done').classList.add('done');

        showToast(`Bid ${data.bid_id} submitted: ${formatLKR(amount)}`, 'success');

        // Reset form
        document.getElementById('bid-form').reset();
    } else {
        showToast(`Submission failed: ${data.message}`, 'error');
        steps.forEach(s => {
            document.getElementById(s).classList.remove('active', 'done');
        });
    }

    btn.disabled = false;
    btn.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg> Encrypt & Submit Bid`;
}

// ============================================================
// Bids List
// ============================================================

async function loadBids() {
    const tbody = document.getElementById('bids-tbody');
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:20px;"><span class="spinner"></span></td></tr>';

    const data = await apiCall('/bids/list');

    if (data.status === 'success' && data.bids && data.bids.length > 0) {
        tbody.innerHTML = data.bids.map(bid => `
            <tr>
                <td class="mono">${bid.bid_id}</td>
                <td><strong>${bid.bidder}</strong></td>
                <td>${formatDate(bid.deadline)}</td>
                <td><span class="status-tag status-encrypted">🔒 Encrypted</span></td>
                <td><span class="status-tag status-encrypted">Hidden</span></td>
            </tr>
        `).join('');
    } else {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No bids submitted yet. Use the "Submit Bid" tab to create one.</td></tr>';
    }
}

async function resetBids() {
    if (!confirm('⚠️ This will delete ALL bids and reset the ledger. Are you sure?')) return;

    const data = await apiCall('/bids/reset', { method: 'POST' });

    if (data.status === 'success') {
        showToast('All bids cleared and ledger reset', 'success');
        loadBids();
        loadStats();
    } else {
        showToast(`Reset failed: ${data.message}`, 'error');
    }
}

// ============================================================
// Verification
// ============================================================

async function verifySignatures() {
    const el = document.getElementById('sig-results');
    el.innerHTML = '<div style="text-align:center;padding:20px;"><span class="spinner"></span> Verifying signatures...</div>';

    const data = await apiCall('/verify/signatures');

    if (data.status === 'success') {
        let html = '';

        // Summary bar
        const s = data.summary || {};
        html += `<div class="verification-summary">
            <div class="vs-item"><span class="vs-count">${s.total || 0}</span><span class="vs-label">Total</span></div>
            <div class="vs-item"><span class="vs-count" style="color:var(--green)">${s.valid || 0}</span><span class="vs-label">Valid</span></div>
            <div class="vs-item"><span class="vs-count" style="color:var(--red)">${s.invalid || 0}</span><span class="vs-label">Invalid</span></div>
            <div class="vs-item"><span class="vs-count" style="color:var(--gold)">${s.errors || 0}</span><span class="vs-label">Errors</span></div>
        </div>`;

        // Details
        const details = data.details || [];
        if (details.length > 0) {
            details.forEach(d => {
                const cls = d.status === 'VALID' ? 'valid' : d.status === 'INVALID' ? 'invalid' : 'error';
                const icon = d.status === 'VALID' ? '✅' : d.status === 'INVALID' ? '❌' : '⚠️';
                html += `<div class="verification-result ${cls}">
                    <span>${icon}</span>
                    <span><strong>${d.bid_id}</strong> — ${d.message}</span>
                </div>`;
            });
        } else {
            html += '<div class="empty-state-text">No bids to verify</div>';
        }

        el.innerHTML = html;

        if (s.invalid === 0 && s.errors === 0 && s.total > 0) {
            showToast(`All ${s.total} signatures verified ✅`, 'success');
        } else if (s.total === 0) {
            showToast('No bids to verify', 'info');
        } else {
            showToast(`${s.invalid} invalid, ${s.errors} errors`, 'error');
        }
    } else {
        el.innerHTML = `<div class="verification-result error">❌ ${data.message}</div>`;
        showToast(`Verification failed: ${data.message}`, 'error');
    }
}

async function auditLedger() {
    const el = document.getElementById('audit-results');
    el.innerHTML = '<div style="text-align:center;padding:20px;"><span class="spinner"></span> Auditing ledger...</div>';

    const data = await apiCall('/verify/ledger');

    if (data.status === 'success') {
        const valid = data.ledger_valid;
        el.innerHTML = `
            <div class="audit-box ${valid ? 'valid' : 'invalid'}">
                <div class="audit-icon">${valid ? '✅' : '❌'}</div>
                <div class="audit-status">${valid ? 'Chain Integrity: VALID' : 'Chain Integrity: CORRUPTED'}</div>
                <div class="audit-detail">${data.total_entries} entries · ${data.message}</div>
                ${data.chain_root ? `<div class="audit-detail mono" style="margin-top:8px;">Root: ${data.chain_root}</div>` : ''}
            </div>
        `;
        showToast(valid ? 'Ledger integrity verified ✅' : 'Ledger corrupted! ❌', valid ? 'success' : 'error');
    } else {
        el.innerHTML = `<div class="audit-box invalid">
            <div class="audit-icon">❌</div>
            <div class="audit-status">Audit Failed</div>
            <div class="audit-detail">${data.message}</div>
        </div>`;
        showToast(`Audit failed: ${data.message}`, 'error');
    }
}

// ============================================================
// Tamper Detection Demo
// ============================================================

async function simulateTamper() {
    if (!confirm('⚡ This will modify a ledger entry to simulate an attack. Continue?')) return;

    const btn = document.getElementById('btn-tamper');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Tampering...';

    const data = await apiCall('/demo/tamper', { method: 'POST' });
    const el = document.getElementById('tamper-result');

    if (data.status === 'success') {
        el.innerHTML = `
            <div class="verification-result invalid">
                <span>⚡</span>
                <span><strong>TAMPERED!</strong> ${data.message}</span>
            </div>
            <p style="color: var(--text-muted); font-size: 0.8rem; margin-top: 8px;">
                👆 Now click <strong>"Audit Ledger"</strong> above to see the hash chain detect this corruption!
            </p>
        `;
        showToast('Ledger tampered! Now run Audit to detect it.', 'error');
    } else {
        el.innerHTML = `<div class="verification-result error"><span>⚠️</span><span>${data.message}</span></div>`;
        showToast(data.message, 'error');
    }

    btn.disabled = false;
    btn.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg> Simulate Tamper Attack';
}

async function restoreLedger() {
    const btn = document.getElementById('btn-restore');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Restoring...';

    const data = await apiCall('/demo/restore', { method: 'POST' });
    const el = document.getElementById('tamper-result');

    if (data.status === 'success') {
        el.innerHTML = `
            <div class="verification-result valid">
                <span>✅</span>
                <span><strong>Restored!</strong> ${data.message}</span>
            </div>
        `;
        showToast('Ledger restored successfully', 'success');
    } else {
        el.innerHTML = `<div class="verification-result error"><span>⚠️</span><span>${data.message}</span></div>`;
        showToast(data.message, 'error');
    }

    btn.disabled = false;
    btn.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg> Restore Ledger';
}

// ============================================================
// Open Bids
// ============================================================

async function openBids() {
    const deadlineStr = document.getElementById('open-deadline').value;
    if (!deadlineStr) {
        showToast('Please select a deadline date/time', 'error');
        return;
    }
    const deadline = datetimeLocalToTimestamp(deadlineStr);
    await performOpenBids(deadline);
}

async function openBidsPast() {
    // Use current time as deadline (opens all past bids)
    const now = Math.floor(Date.now() / 1000);
    await performOpenBids(now);
}

async function performOpenBids(deadline) {
    const btn = document.getElementById('btn-open-bids');

    // Parse shares
    const shares = [];
    for (let i = 1; i <= 3; i++) {
        const val = document.getElementById(`share-${i}`).value.trim();
        if (val) {
            try {
                shares.push(JSON.parse(val));
            } catch (e) {
                showToast(`Share ${i} is not valid JSON`, 'error');
                return;
            }
        }
    }

    if (shares.length < 2) {
        showToast('Please provide at least 2 Shamir shares', 'error');
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Decrypting...';

    const data = await apiCall('/bids/open', {
        method: 'POST',
        body: JSON.stringify({ deadline, shares })
    });

    const resultsDiv = document.getElementById('open-results');
    const summaryDiv = document.getElementById('open-summary');
    const tbody = document.getElementById('open-tbody');
    const winnerCard = document.getElementById('winner-card');

    if (data.status === 'success') {
        resultsDiv.style.display = 'block';

        // Summary
        summaryDiv.innerHTML = `
            <div class="vs-item"><span class="vs-count">${data.bids_processed}</span><span class="vs-label">Processed</span></div>
            <div class="vs-item"><span class="vs-count" style="color:var(--green)">${data.bids_opened}</span><span class="vs-label">Opened</span></div>
            <div class="vs-item"><span class="vs-count" style="color:var(--red)">${data.bids_failed}</span><span class="vs-label">Failed</span></div>
        `;

        // Table
        const bids = data.decrypted_bids || [];
        if (bids.length > 0) {
            tbody.innerHTML = bids.map(b => {
                const statusClass = b.status === 'OPENED' ? 'status-opened' : 'status-failed';
                const sigIcon = b.signature_valid ? '✅' : '❌';
                return `<tr>
                    <td class="mono">${b.bid_id}</td>
                    <td><strong>${b.bidder}</strong></td>
                    <td><strong>${b.amount != null ? formatLKR(b.amount) : '—'}</strong></td>
                    <td>${sigIcon}
                        ${b.errors && b.errors.length > 0 ? `<div style="color:var(--red); font-size:11px; margin-top:4px;">${b.errors.join('<br>')}</div>` : ''}
                    </td>
                    <td><span class="status-tag ${statusClass}">${b.status}</span></td>
                </tr>`;
            }).join('');
        } else {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No bids eligible for opening</td></tr>';
        }

        // Winner
        if (data.winner) {
            winnerCard.style.display = 'block';
            document.getElementById('winner-details').innerHTML = `
                <div><strong>${data.winner.bidder}</strong> (${data.winner.bid_id})</div>
                <div class="winner-amount">${formatLKR(data.winner.amount)}</div>
                <div style="color:var(--text-muted);font-size:0.85rem;">Lowest Bid — Winner in Procurement</div>
            `;
        } else {
            winnerCard.style.display = 'none';
        }

        if (data.bids_opened > 0) {
            showToast(`${data.bids_opened} bid(s) decrypted successfully`, 'success');
        } else {
            showToast('No bids could be opened', 'info');
        }
    } else {
        resultsDiv.style.display = 'block';
        summaryDiv.innerHTML = `<div class="verification-result error">❌ ${data.message}</div>`;
        tbody.innerHTML = '';
        winnerCard.style.display = 'none';
        showToast(`Open failed: ${data.message}`, 'error');
    }

    btn.disabled = false;
    btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg> Decrypt & Open`;
}

// ============================================================
// Ledger
// ============================================================

async function loadLedger() {
    loadLedgerStats();
    loadLedgerEntries();
}

async function loadLedgerStats() {
    const data = await apiCall('/ledger/stats');
    if (data.status === 'success') {
        document.getElementById('ls-entries').textContent = data.total_entries || 0;
        document.getElementById('ls-bidders').textContent = data.unique_bidders || 0;
        document.getElementById('ls-integrity').textContent = data.ledger_valid ? '✅ Valid' : '❌ Invalid';
        document.getElementById('ls-integrity').style.color = data.ledger_valid ? 'var(--green)' : 'var(--red)';
        document.getElementById('ls-root').textContent = data.chain_root ? data.chain_root.substring(0, 24) + '...' : '—';
    }
}

async function loadLedgerEntries() {
    const tbody = document.getElementById('ledger-tbody');
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:20px;"><span class="spinner"></span></td></tr>';

    const data = await apiCall('/ledger/entries');

    if (data.status === 'success' && data.entries && data.entries.length > 0) {
        tbody.innerHTML = data.entries.map(e => `
            <tr>
                <td>${e.entry_id}</td>
                <td>${formatTimestamp(e.timestamp)}</td>
                <td class="mono">${e.bid_id}</td>
                <td><strong>${e.bidder}</strong></td>
                <td class="mono">${e.bid_hash}</td>
                <td class="mono">${e.entry_hash}</td>
            </tr>
        `).join('');
    } else {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No ledger entries. Submit a bid to create the first entry.</td></tr>';
    }
}

async function exportLedger() {
    const data = await apiCall('/export/ledger');
    if (data.status === 'success') {
        const blob = new Blob([JSON.stringify(data.ledger, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `cseps_ledger_export_${Date.now()}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast('Ledger exported as JSON', 'success');
    } else {
        showToast(`Export failed: ${data.message}`, 'error');
    }
}

// ============================================================
// Initialize on Load
// ============================================================

document.addEventListener('DOMContentLoaded', () => {
    // Helper: format a Date to datetime-local string in the user's local timezone
    function toLocalDatetimeString(date) {
        const offset = date.getTimezoneOffset();
        const local = new Date(date.getTime() - offset * 60000);
        return local.toISOString().slice(0, 16);
    }

    const now = new Date();

    // Set default open deadline to current time
    const openDeadline = document.getElementById('open-deadline');
    if (openDeadline) {
        openDeadline.value = toLocalDatetimeString(now);
    }

    // Load dashboard
    refreshDashboard();
});
