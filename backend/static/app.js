// ============================================================
// AeroShield — Dashboard JavaScript
// UNDERTAKER — CNISAI/AVSEC 2026
// ============================================================

const API_BASE = '';  // Same origin

// ============================================================
// State
// ============================================================

let targets = [];
let activeScanId = null;
let pollInterval = null;

// ============================================================
// Init
// ============================================================

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initClock();
    initScanForm();
    initClearReports();
    loadInitialData();
});

// ============================================================
// Navigation
// ============================================================

function initNavigation() {
    document.querySelectorAll('.sidebar__link').forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const view = link.dataset.view;
            switchView(view);
        });
    });
}

function switchView(viewName) {
    // Update nav links
    document.querySelectorAll('.sidebar__link').forEach(l => l.classList.remove('sidebar__link--active'));
    const activeLink = document.querySelector(`[data-view="${viewName}"]`);
    if (activeLink) activeLink.classList.add('sidebar__link--active');

    // Update views
    document.querySelectorAll('.view').forEach(v => v.classList.remove('view--active'));
    const activeView = document.getElementById(`view-${viewName}`);
    if (activeView) activeView.classList.add('view--active');

    // Update title
    const titles = { dashboard: 'Dashboard', targets: '🎯 Cibles Vulnérables', scan: '🔍 Scanner', reports: '📋 Rapports' };
    document.getElementById('page-title').textContent = titles[viewName] || viewName;

    // Refresh data for the view
    if (viewName === 'reports') loadReports();
    if (viewName === 'dashboard') loadStats();
}

// ============================================================
// Clock
// ============================================================

function initClock() {
    const clockEl = document.getElementById('clock');
    function update() {
        const now = new Date();
        clockEl.textContent = now.toLocaleString('fr-FR', {
            hour: '2-digit', minute: '2-digit', second: '2-digit',
            day: '2-digit', month: '2-digit', year: 'numeric'
        });
    }
    update();
    setInterval(update, 1000);
}

// ============================================================
// Data Loading
// ============================================================

async function loadInitialData() {
    try {
        const resp = await fetch(`${API_BASE}/health`);
        const health = await resp.json();

        // Update status indicator
        const dot = document.querySelector('.sidebar__status-dot');
        const text = document.querySelector('.sidebar__status-text');
        dot.classList.add('sidebar__status-dot--online');
        text.textContent = 'Backend connecté';

        // Load targets
        await loadTargets();
        await loadStats();
    } catch (err) {
        console.error('Backend not reachable:', err);
        document.querySelector('.sidebar__status-text').textContent = 'Backend hors ligne';
    }
}

async function loadTargets() {
    try {
        const resp = await fetch(`${API_BASE}/api/targets`);
        const data = await resp.json();
        targets = data.targets || [];

        renderTargets();
        renderNetworkMap();
        populateScanTargetSelect();
        document.getElementById('stat-targets').textContent = targets.length;
    } catch (err) {
        console.error('Failed to load targets:', err);
    }
}

async function loadStats() {
    try {
        const resp = await fetch(`${API_BASE}/api/stats`);
        const data = await resp.json();

        document.getElementById('stat-scans').textContent = data.total_scans || 0;
        document.getElementById('stat-ports').textContent = data.open_ports_found || 0;

        // Count total CVEs from targets
        const totalCves = targets.reduce((sum, t) => sum + (t.cves ? t.cves.length : 0), 0);
        document.getElementById('stat-vulns').textContent = totalCves;
    } catch (err) {
        console.error('Failed to load stats:', err);
    }
}

async function loadReports() {
    try {
        const resp = await fetch(`${API_BASE}/api/reports`);
        const data = await resp.json();
        renderReports(data.reports || []);
    } catch (err) {
        console.error('Failed to load reports:', err);
    }
}

// ============================================================
// Render Functions
// ============================================================

function renderTargets() {
    const grid = document.getElementById('targets-grid');
    if (!targets.length) {
        grid.innerHTML = '<p class="text-muted">Aucune cible chargée.</p>';
        return;
    }

    grid.innerHTML = targets.map(t => `
        <div class="target-card">
            <div class="target-card__header">
                <div>
                    <div class="target-card__id">${escHtml(t.id)}</div>
                    <div class="target-card__hostname">${escHtml(t.hostname)}</div>
                </div>
                <span class="badge badge--blue badge--mono">${escHtml(t.ip)}</span>
            </div>

            <div class="target-card__type">
                <span class="badge badge--dark">${escHtml(t.type)}</span>
            </div>

            <p class="target-card__desc">${escHtml(t.description)}</p>

            <div class="target-card__cves">
                ${(t.cves || []).map(c => `<span class="badge badge--red badge--mono">${escHtml(c)}</span>`).join('')}
            </div>

            <div class="target-card__services">
                ${(t.services_expected || []).map(s => `<span class="badge badge--dark badge--mono">${escHtml(s)}</span>`).join('')}
            </div>

            <div class="target-card__actions">
                <button class="btn btn--primary btn--sm" onclick="quickScan('${escHtml(t.ip)}')">⚡ Scan Rapide</button>
                <button class="btn btn--secondary btn--sm" onclick="fullScan('${escHtml(t.ip)}')">🔬 Scan Complet</button>
            </div>
        </div>
    `).join('');
}

function renderNetworkMap() {
    const map = document.getElementById('network-map');
    const icons = ['🚪', '🖥️', '📺', '🧳', '🎫'];

    map.innerHTML = targets.map((t, i) => `
        <div class="network-node">
            <div class="network-node__icon">${icons[i] || '📡'}</div>
            <div class="network-node__name">${escHtml(t.id)}</div>
            <div class="network-node__ip">${escHtml(t.ip)}</div>
        </div>
    `).join('');
}

function populateScanTargetSelect() {
    const select = document.getElementById('scan-target');
    // Keep the "all network" option, add individual targets
    targets.forEach(t => {
        const opt = document.createElement('option');
        opt.value = t.ip;
        opt.textContent = `${t.id} — ${t.ip} (${t.type})`;
        select.appendChild(opt);
    });
}

function renderReports(reports) {
    const list = document.getElementById('reports-list');
    if (!reports.length) {
        list.innerHTML = '<p class="text-muted">Aucun rapport disponible.</p>';
        return;
    }

    list.innerHTML = reports.map(r => `
        <div class="report-item" onclick="showReportDetail('${r.scan_id}')">
            <div class="report-item__info">
                <span class="badge badge--green">✅</span>
                <span class="report-item__target">${escHtml(r.target)}</span>
                <span class="report-item__meta">${r.hosts_up} host(s) up · ${r.duration_seconds.toFixed(1)}s</span>
            </div>
            <span class="report-item__meta">${new Date(r.timestamp).toLocaleString('fr-FR')}</span>
        </div>
    `).join('');
}

function renderScanResults(result) {
    const container = document.getElementById('scan-results');

    if (!result.hosts || !result.hosts.length) {
        container.innerHTML = '<p class="text-muted">Aucun hôte découvert.</p>';
        return;
    }

    container.innerHTML = result.hosts.map(host => `
        <div class="host-result">
            <div class="host-result__header">
                <span class="host-result__ip">${escHtml(host.ip)}</span>
                ${host.hostname ? `<span class="badge badge--dark">${escHtml(host.hostname)}</span>` : ''}
                <span class="badge badge--green">${escHtml(host.state)}</span>
            </div>

            ${host.services && host.services.length ? `
                <table class="services-table">
                    <thead>
                        <tr>
                            <th>Port</th>
                            <th>État</th>
                            <th>Service</th>
                            <th>Produit</th>
                            <th>Version</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${host.services.map(s => `
                            <tr>
                                <td><span class="port-number">${s.port}/${escHtml(s.protocol)}</span></td>
                                <td><span class="state-${s.state}">${escHtml(s.state)}</span></td>
                                <td>${escHtml(s.service)}</td>
                                <td>${escHtml(s.product)}</td>
                                <td>${escHtml(s.version)}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            ` : '<p class="text-muted">Aucun service détecté</p>'}
        </div>
    `).join('');

    // AI Analysis Block
    let aiHtml = '';
    if (result.ai_analysis) {
        const ai = result.ai_analysis;
        aiHtml = `
            <div class="ai-report ai-severity-${ai.severity.toLowerCase()}">
                <div class="ai-report__header">
                    <h3>🛡️ Analyse Heuristique Avancée</h3>
                    <span class="badge badge--${getSeverityColor(ai.severity)}">Sécurité: ${ai.severity}</span>
                </div>
                <div class="ai-report__body">
                    <h4>Résumé Exécutif</h4>
                    <p>${escHtml(ai.executive_summary_fr)}</p>
                    
                    <h4>Plan de Remédiation</h4>
                    <ul class="ai-remediation-list">
                        ${ai.remediation_plan.map(step => `
                            <li>
                                <span class="badge badge--dark">${escHtml(step.priority)}</span>
                                ${escHtml(step.step_fr)}
                            </li>
                        `).join('')}
                    </ul>

                    <h4>Commande Recommandée</h4>
                    <pre class="ai-command"><code>${escHtml(ai.recommended_scan_command)}</code></pre>
                </div>
            </div>
        `;
    } else if (result.scan_id && result.hosts_up > 0) {
        aiHtml = `
            <div class="ai-report-cta" id="ai-cta-container">
                <p>Détection approfondie via moteur de corrélation heuristique.</p>
                <button class="btn btn--primary" id="btn-ai-analyze" onclick="analyzeWithAI('${result.scan_id}')">
                    🛡️ Lancer l'Audit Avancé
                </button>
                <p id="ai-loading-text" style="display: none;" class="text-muted">⏳ Analyse heuristique en cours...</p>
            </div>
        `;
    }

    container.innerHTML += aiHtml;
}

function getSeverityColor(sev) {
    const map = { 'CRITICAL': 'red', 'HIGH': 'orange', 'MEDIUM': 'yellow', 'LOW': 'blue' };
    return map[sev] || 'dark';
}

async function analyzeWithAI(scanId) {
    const btn = document.getElementById('btn-ai-analyze');
    const loadingText = document.getElementById('ai-loading-text');
    
    if (btn) btn.style.display = 'none';
    if (loadingText) loadingText.style.display = 'block';

    try {
        const resp = await fetch(`${API_BASE}/api/scan/${scanId}/analyze`, { method: 'POST' });
        const data = await resp.json();

        if (!resp.ok) throw new Error(data.error || 'Erreur du moteur d\'analyse');

        // Reload report details
        showReportDetail(scanId);
    } catch (err) {
        console.error('AI Analysis failed:', err);
        if (loadingText) {
            loadingText.textContent = `❌ Erreur: ${err.message}`;
            loadingText.style.color = 'var(--c-danger)';
        }
        if (btn) btn.style.display = 'inline-block';
    }
}

// ============================================================
// Scan Logic
// ============================================================

function initScanForm() {
    document.getElementById('scan-form').addEventListener('submit', (e) => {
        e.preventDefault();
        const target = document.getElementById('scan-target').value;
        const scanType = document.getElementById('scan-type').value;
        const ports = document.getElementById('scan-ports').value.trim();
        startScan(target, scanType, ports || null);
    });
}

function quickScan(ip) {
    switchView('scan');
    document.getElementById('scan-target').value = ip;
    document.getElementById('scan-type').value = 'quick';
    startScan(ip, 'quick', null);
}

function fullScan(ip) {
    switchView('scan');
    document.getElementById('scan-target').value = ip;
    document.getElementById('scan-type').value = 'full';
    startScan(ip, 'full', null);
}

async function startScan(target, scanType, ports) {
    const btnScan = document.getElementById('btn-scan');
    btnScan.disabled = true;
    btnScan.textContent = '⏳ Scan en cours...';

    document.getElementById('scan-progress-panel').style.display = 'block';
    document.getElementById('scan-result-panel').style.display = 'none';
    document.getElementById('scan-progress').style.width = '10%';
    document.getElementById('scan-status-text').textContent = `Scan ${scanType} sur ${target}...`;

    try {
        const body = { target, scan_type: scanType };
        if (ports) body.ports = ports;

        const resp = await fetch(`${API_BASE}/api/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });

        const data = await resp.json();
        activeScanId = data.scan_id;

        // Poll for results
        document.getElementById('scan-progress').style.width = '30%';
        pollInterval = setInterval(() => pollScanStatus(activeScanId), 2000);
    } catch (err) {
        console.error('Scan failed:', err);
        document.getElementById('scan-status-text').textContent = `Erreur: ${err.message}`;
        btnScan.disabled = false;
        btnScan.textContent = '🚀 Lancer le Scan';
    }
}

async function pollScanStatus(scanId) {
    try {
        const resp = await fetch(`${API_BASE}/api/scan/${scanId}`);
        const result = await resp.json();

        if (result.status === 'completed') {
            clearInterval(pollInterval);
            pollInterval = null;

            document.getElementById('scan-progress').style.width = '100%';
            
            if (!result.ai_analysis && result.hosts_up > 0) {
                document.getElementById('scan-status-text').textContent = 
                    `Scan terminé. Exécution de l'analyse heuristique...`;
                analyzeWithAI(scanId);
                return; // Wait for analyzeWithAI to complete and render
            }

            document.getElementById('scan-status-text').textContent =
                `Terminé ! ${result.hosts_up} hôte(s) trouvé(s) en ${result.duration_seconds.toFixed(1)}s`;

            document.getElementById('scan-progress-panel').style.display = 'none';
            document.getElementById('scan-result-panel').style.display = 'block';
            renderScanResults(result);

            document.getElementById('btn-scan').disabled = false;
            document.getElementById('btn-scan').textContent = '🚀 Lancer le Scan';

            // Update stats
            loadStats();
            addActivity(`Scan terminé: ${result.target} — ${result.hosts_up} hôte(s)`);

        } else if (result.status === 'error') {
            clearInterval(pollInterval);
            pollInterval = null;

            document.getElementById('scan-status-text').textContent =
                `Erreur: ${result.error || 'Erreur inconnue'}`;
            document.getElementById('scan-progress').style.width = '0%';

            document.getElementById('btn-scan').disabled = false;
            document.getElementById('btn-scan').textContent = '🚀 Lancer le Scan';

        } else {
            // Still running, advance progress bar
            const bar = document.getElementById('scan-progress');
            const current = parseFloat(bar.style.width) || 30;
            if (current < 90) bar.style.width = (current + 5) + '%';
        }
    } catch (err) {
        console.error('Poll error:', err);
    }
}

// ============================================================
// Reports
// ============================================================

function initClearReports() {
    document.getElementById('btn-clear-reports').addEventListener('click', async () => {
        if (!confirm('Supprimer tous les rapports ?')) return;
        try {
            await fetch(`${API_BASE}/api/reports`, { method: 'DELETE' });
            loadReports();
            loadStats();
        } catch (err) {
            console.error('Failed to clear reports:', err);
        }
    });
}

async function showReportDetail(scanId) {
    try {
        const resp = await fetch(`${API_BASE}/api/reports/${scanId}`);
        const result = await resp.json();

        switchView('scan');
        document.getElementById('scan-progress-panel').style.display = 'none';
        document.getElementById('scan-result-panel').style.display = 'block';
        renderScanResults(result);
    } catch (err) {
        console.error('Failed to load report:', err);
    }
}

// ============================================================
// Activity Log
// ============================================================

function addActivity(message) {
    const log = document.getElementById('activity-log');
    const now = new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });

    // Remove "no scan" message if present
    const noScan = log.querySelector('.text-muted');
    if (noScan) noScan.remove();

    const item = document.createElement('div');
    item.className = 'activity-item';
    item.innerHTML = `
        <span class="activity-item__time">${now}</span>
        <span>${escHtml(message)}</span>
    `;
    log.prepend(item);
}

// ============================================================
// Utilities
// ============================================================

function escHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}
