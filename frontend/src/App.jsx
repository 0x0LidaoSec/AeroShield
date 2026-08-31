import React, { useState, useEffect, useCallback } from 'react';
import './App.css';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

/* ─── Risk helpers ─────────────────────────────────────────── */
const RISK_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'SECURE', 'UNKNOWN'];
const getRiskIcon = (level) => {
  switch (level?.toUpperCase()) {
    case 'CRITICAL': return '🔴';
    case 'HIGH':     return '🟠';
    case 'MEDIUM':   return '🟡';
    case 'LOW':      return '🟢';
    case 'SECURE':   return '✅';
    default:         return '⚪';
  }
};

/* ─── Main Component ────────────────────────────────────────── */
function App() {
  // System state
  const [healthStatus, setHealthStatus] = useState(null);
  const [healthError, setHealthError] = useState(null);
  const [healthLoading, setHealthLoading] = useState(true);

  // Dashboard stats
  const [stats, setStats] = useState(null);

  // Targets
  const [targets, setTargets] = useState([]);

  // Scan state
  const [scanTarget, setScanTarget] = useState('');
  const [scanPorts, setScanPorts] = useState('');
  const [scanType, setScanType] = useState('quick');
  const [scanRunning, setScanRunning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [selectedReport, setSelectedReport] = useState(null);

  // Zeek
  const [networkStatus, setNetworkStatus] = useState(null);

  // UI state
  const [expandedServices, setExpandedServices] = useState({});
  const [activeTab, setActiveTab] = useState('scanner'); // 'scanner' | 'network' | 'reports'

  /* ─── Health check ─── */
  useEffect(() => {
    const check = async () => {
      try {
        const res = await fetch(`${API_URL}/health`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setHealthStatus(await res.json());
        setHealthError(null);
      } catch (e) {
        setHealthError(e.message);
        setHealthStatus(null);
      } finally {
        setHealthLoading(false);
      }
    };
    check();
    const t = setInterval(check, 30000);
    return () => clearInterval(t);
  }, []);

  /* ─── Stats ─── */
  const fetchStats = useCallback(async () => {
    try {
      const res = await fetch(`${API_URL}/api/stats`);
      if (res.ok) setStats(await res.json());
    } catch {}
  }, []);

  /* ─── Targets ─── */
  useEffect(() => {
    if (!healthStatus) return;
    fetch(`${API_URL}/api/targets`)
      .then(r => r.json())
      .then(d => setTargets(d.targets || []))
      .catch(() => {});
    fetchStats();
  }, [healthStatus, fetchStats]);

  /* ─── Scan history ─── */
  const fetchHistory = useCallback(async () => {
    try {
      const res = await fetch(`${API_URL}/api/reports?limit=15`);
      if (res.ok) {
        const d = await res.json();
        setScanHistory(d.reports || []);
      }
    } catch {}
  }, []);

  useEffect(() => {
    if (healthStatus) fetchHistory();
  }, [healthStatus, fetchHistory]);

  /* ─── Zeek polling ─── */
  useEffect(() => {
    if (!healthStatus) return;
    const poll = async () => {
      try {
        const res = await fetch(`${API_URL}/api/network-status`);
        if (res.ok) setNetworkStatus(await res.json());
      } catch {}
    };
    poll();
    const t = setInterval(poll, 5000);
    return () => clearInterval(t);
  }, [healthStatus]);

  /* ─── Run scan ─── */
  const runScan = async (e) => {
    e.preventDefault();
    setScanRunning(true);
    setScanResult(null);
    setScanError(null);
    setExpandedServices({});
    setActiveTab('scanner');

    const body = { scan_type: scanType };
    if (scanTarget.trim()) body.target = scanTarget.trim();
    if (scanPorts.trim())  body.ports  = scanPorts.trim();

    try {
      const res = await fetch(`${API_URL}/api/scan/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      const data = await res.json();
      setScanResult(data);
      setSelectedReport(data);
      fetchHistory();
      fetchStats();
    } catch (err) {
      setScanError(err.message);
    } finally {
      setScanRunning(false);
    }
  };

  /* ─── Clear all reports ─── */
  const clearReports = async () => {
    await fetch(`${API_URL}/api/reports`, { method: 'DELETE' });
    setScanHistory([]);
    setScanResult(null);
    setSelectedReport(null);
    fetchStats();
  };

  /* ─── Export Report ─── */
  const exportReport = () => {
    if (!activeReport) return;
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(activeReport, null, 2));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute("href",     dataStr);
    downloadAnchorNode.setAttribute("download", `aeroshield_report_${activeReport.scan_id}.json`);
    document.body.appendChild(downloadAnchorNode); // required for firefox
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
  };

  /* ─── Helpers ─── */
  const toggleSvc = (key) =>
    setExpandedServices(prev => ({ ...prev, [key]: !prev[key] }));

  const countOpenPorts = (hosts) =>
    (hosts || []).reduce((a, h) =>
      a + h.services.filter(s => s.state === 'open').length, 0);

  const getServiceSeverity = (svc) => {
    if (svc.cves?.length) {
      if (svc.cves.some(c => c.severity === 'CRITICAL')) return 'critical';
      if (svc.cves.some(c => c.severity === 'HIGH'))     return 'high';
      return 'info';
    }
    if (['telnet', 'ftp', 'snmp'].includes(svc.service?.toLowerCase())) return 'warning';
    return 'info';
  };

  const getCvssClass = (sev) => {
    switch (sev?.toUpperCase()) {
      case 'CRITICAL': return 'cvss--critical';
      case 'HIGH':     return 'cvss--high';
      case 'MEDIUM':   return 'cvss--medium';
      case 'LOW':      return 'cvss--low';
      default:         return 'cvss--none';
    }
  };

  const activeReport = selectedReport || scanResult;

  /* ─────────────────────────────────────────────────────────── */
  return (
    <div className="app">
      {/* ── Animated background ── */}
      <div className="bg-grid" />
      <div className="bg-glow bg-glow--1" />
      <div className="bg-glow bg-glow--2" />
      <div className="bg-glow bg-glow--3" />

      {/* ── Header ── */}
      <header className="header">
        <div className="header__brand">
          <div className="header__icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
          </div>
          <div>
            <h1 className="header__title">AeroShield</h1>
            <p className="header__subtitle">IoT/OT Cybersecurity Audit Platform</p>
          </div>
        </div>

        {/* Status pills */}
        <div className="header__status-row">
          {healthLoading ? (
            <span className="status-pill status-pill--loading"><div className="spinner spinner--tiny" />Connecting</span>
          ) : healthError ? (
            <span className="status-pill status-pill--error">● Offline</span>
          ) : (
            <>
              <span className="status-pill status-pill--ok">● Backend v{healthStatus.version}</span>
              <span className={`status-pill ${healthStatus.ai_enabled ? 'status-pill--ai' : 'status-pill--dim'}`}>
                🤖 AI {healthStatus.ai_enabled ? 'Active' : 'Inactive'}
              </span>
            </>
          )}
        </div>

        <div className="header__badge">UNDERTAKER — CNISAI/AVSEC 2026</div>
      </header>

      {/* ── KPI Bar ── */}
      {stats && (
        <div className="kpi-bar">
          <div className="kpi-item">
            <span className="kpi-item__value">{stats.total_scans}</span>
            <span className="kpi-item__label">Scans Total</span>
          </div>
          <div className="kpi-divider" />
          <div className="kpi-item">
            <span className="kpi-item__value">{stats.hosts_audited}</span>
            <span className="kpi-item__label">Hôtes Audités</span>
          </div>
          <div className="kpi-divider" />
          <div className="kpi-item">
            <span className="kpi-item__value">{stats.total_open_ports}</span>
            <span className="kpi-item__label">Ports Ouverts</span>
          </div>
          <div className="kpi-divider" />
          <div className="kpi-item">
            <span className="kpi-item__value kpi-item__value--danger">{stats.total_vulnerabilities}</span>
            <span className="kpi-item__label">CVEs Trouvées</span>
          </div>
          <div className="kpi-divider" />
          <div className="kpi-item">
            <span className={`kpi-item__value kpi-item__value--risk kpi-item__value--risk-${stats.current_risk_level?.toLowerCase()}`}>
              {getRiskIcon(stats.current_risk_level)} {stats.current_risk_level}
            </span>
            <span className="kpi-item__label">Risque Actuel</span>
          </div>
        </div>
      )}

      {/* ── Tabs ── */}
      <div className="tabs-bar">
        {[
          { id: 'scanner', label: '🔍 Scanner', badge: null },
          { id: 'network', label: '📡 Réseau Live', badge: networkStatus?.anomalies?.length || null },
          { id: 'reports', label: '📋 Rapports', badge: scanHistory.length || null },
        ].map(tab => (
          <button
            key={tab.id}
            className={`tab-btn ${activeTab === tab.id ? 'tab-btn--active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
            {tab.badge ? <span className="tab-badge">{tab.badge}</span> : null}
          </button>
        ))}
      </div>

      {/* ── Main content ── */}
      <main className="main">

        {/* ════════════════════ TAB: SCANNER ════════════════════ */}
        {activeTab === 'scanner' && (
          <>
            {/* Top: Scan form + Targets */}
            <div className="top-grid">
              {/* Scan Form */}
              <section className="card card--scanner">
                <div className="card__header">
                  <h2 className="card__title">
                    <span className="card__title-icon">🔍</span>
                    Lancer un Audit
                  </h2>
                  {scanRunning && (
                    <div className="scan-badge scan-badge--running">
                      <div className="spinner spinner--small" />
                      Scan en cours...
                    </div>
                  )}
                </div>
                <div className="card__body">
                  <form className="scan-form" onSubmit={runScan}>
                    <div className="scan-form__fields">
                      <div className="form-group">
                        <label htmlFor="scan-target">Cible (IP / CIDR)</label>
                        <input
                          id="scan-target"
                          type="text"
                          placeholder="172.28.0.10 — vide = réseau entier"
                          value={scanTarget}
                          onChange={e => setScanTarget(e.target.value)}
                          disabled={scanRunning}
                        />
                      </div>
                      <div className="scan-form__row">
                        <div className="form-group">
                          <label htmlFor="scan-ports">Ports</label>
                          <input
                            id="scan-ports"
                            type="text"
                            placeholder="23,80,161 ou vide"
                            value={scanPorts}
                            onChange={e => setScanPorts(e.target.value)}
                            disabled={scanRunning}
                          />
                        </div>
                        <div className="form-group">
                          <label htmlFor="scan-type">Type</label>
                          <select
                            id="scan-type"
                            value={scanType}
                            onChange={e => setScanType(e.target.value)}
                            disabled={scanRunning}
                          >
                            <option value="quick">Quick (TCP)</option>
                            <option value="full">Full (TCP+UDP)</option>
                          </select>
                        </div>
                      </div>
                    </div>
                    <button
                      type="submit"
                      id="btn-launch-scan"
                      className="btn btn--primary btn--scan"
                      disabled={scanRunning || !healthStatus}
                    >
                      {scanRunning ? (
                        <><div className="spinner spinner--small spinner--white" />Scanning...</>
                      ) : (
                        <><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="btn__icon"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>Lancer l'audit</>
                      )}
                    </button>
                  </form>
                  {scanError && <div className="scan-error"><strong>⚠️</strong> {scanError}</div>}
                </div>
              </section>

              {/* Targets list */}
              <section className="card card--targets">
                <div className="card__header">
                  <h2 className="card__title">
                    <span className="card__title-icon">🎯</span>
                    Équipements Cibles
                  </h2>
                  <span className="card__count">{targets.length}</span>
                </div>
                <div className="card__body card__body--no-padding">
                  {targets.map(t => (
                    <div key={t.id} className="target-item" onClick={() => setScanTarget(t.ip)} role="button" tabIndex={0} title="Cliquer pour sélectionner">
                      <div className="target-item__icon">🖥️</div>
                      <div className="target-item__info">
                        <span className="target-item__name">{t.hostname}</span>
                        <span className="target-item__ip">{t.ip}</span>
                        <div className="target-item__tags">
                          <span className="tag tag--type">{t.type}</span>
                          {t.services_expected.map(s => (
                            <span key={s} className="tag tag--service">{s}</span>
                          ))}
                        </div>
                      </div>
                      <svg className="target-item__arrow" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <polyline points="9 18 15 12 9 6" />
                      </svg>
                    </div>
                  ))}
                </div>
              </section>
            </div>

            {/* ─── Scan Results ─── */}
            {activeReport && activeReport.hosts && (
              <section className="card card--results">
                <div className="card__header">
                  <h2 className="card__title">
                    <span className="card__title-icon">📊</span>
                    Résultats du Scan #{activeReport.scan_id}
                  </h2>
                  <div className="results-meta">
                    <span className="tag">{activeReport.hosts_up} hôte{activeReport.hosts_up !== 1 ? 's' : ''}</span>
                    <span className="tag tag--service">{countOpenPorts(activeReport.hosts)} port{countOpenPorts(activeReport.hosts) !== 1 ? 's' : ''} ouverts</span>
                    <span className="tag tag--outline">{activeReport.duration_seconds}s</span>
                    <button className="btn btn--secondary btn--sm" onClick={exportReport} style={{marginLeft: 'auto'}}>
                      💾 Exporter JSON
                    </button>
                  </div>
                </div>
                <div className="card__body">
                  {activeReport.hosts.length === 0 ? (
                    <p className="empty-state">Aucun hôte découvert dans ce scan.</p>
                  ) : (
                    <div className="host-list">
                      {activeReport.hosts.map(host => (
                        <div key={host.ip} className="host-card">
                          <div className="host-card__header">
                            <div className="host-card__identity">
                              <span className="host-card__ip">{host.ip}</span>
                              {host.hostname && <span className="host-card__hostname">{host.hostname}</span>}
                            </div>
                            <span className={`tag tag--state tag--${host.state}`}>{host.state}</span>
                          </div>

                          {host.services.length > 0 && (
                            <div className="services-table-wrap">
                              <table className="services-table">
                                <thead>
                                  <tr>
                                    <th>Port</th><th>Proto</th><th>État</th>
                                    <th>Service</th><th>Version</th><th>CVEs</th><th></th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {host.services.map(svc => {
                                    const svcKey = `${host.ip}-${svc.port}-${svc.protocol}`;
                                    const expanded = expandedServices[svcKey];
                                    const hasCves = svc.cves?.length > 0;
                                    return (
                                      <React.Fragment key={svcKey}>
                                        <tr
                                          className={`svc-row svc-row--${getServiceSeverity(svc)} ${hasCves ? 'svc-row--expandable' : ''}`}
                                          onClick={() => hasCves && toggleSvc(svcKey)}
                                        >
                                          <td className="svc-port">{svc.port}</td>
                                          <td className="svc-proto">{svc.protocol}</td>
                                          <td><span className={`svc-state svc-state--${svc.state}`}>{svc.state}</span></td>
                                          <td className="svc-name">{svc.service}</td>
                                          <td className="svc-version">{svc.version || '—'}</td>
                                          <td>
                                            {hasCves
                                              ? <span className="tag tag--cve-count">{svc.cves.length} CVE{svc.cves.length > 1 ? 's' : ''}</span>
                                              : <span className="text-muted text-small">—</span>}
                                          </td>
                                          <td className="svc-action">
                                            {hasCves && (
                                              <svg className={`chevron ${expanded ? 'chevron--up' : ''}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                                <polyline points="6 9 12 15 18 9" />
                                              </svg>
                                            )}
                                          </td>
                                        </tr>
                                        {expanded && hasCves && (
                                          <tr className="cve-row">
                                            <td colSpan="7">
                                              <div className="cve-list">
                                                {svc.cves.map(cve => (
                                                  <div key={cve.id} className="cve-item">
                                                    <div className="cve-item__header">
                                                      <a href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" rel="noreferrer" className="cve-item__id">
                                                        {cve.id}
                                                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="external-icon">
                                                          <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>
                                                          <polyline points="15 3 21 3 21 9"/>
                                                          <line x1="10" y1="14" x2="21" y2="3"/>
                                                        </svg>
                                                      </a>
                                                      <div className={`cve-item__cvss ${getCvssClass(cve.severity)}`}>
                                                        <span className="cvss-score">{cve.cvss_score.toFixed(1)}</span>
                                                        <span className="cvss-severity">{cve.severity}</span>
                                                      </div>
                                                    </div>
                                                    <p className="cve-item__desc">{cve.description}</p>
                                                  </div>
                                                ))}
                                              </div>
                                            </td>
                                          </tr>
                                        )}
                                      </React.Fragment>
                                    );
                                  })}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {activeReport.nmap_command && (
                    <div className="nmap-command">
                      <span className="nmap-command__label">$</span>
                      <code>{activeReport.nmap_command}</code>
                    </div>
                  )}
                </div>
              </section>
            )}

            {/* ─── AI Risk Analysis ─── */}
            {activeReport && (
              <section className="card card--ai">
                <div className="card__header">
                  <h2 className="card__title">
                    <span className="card__title-icon">🤖</span>
                    AI Risk Analysis
                  </h2>
                  {activeReport.ai_analysis?.status === 'success' && (
                    <div className={`risk-badge risk-badge--${activeReport.ai_analysis.risk_level?.toLowerCase()}`}>
                      {getRiskIcon(activeReport.ai_analysis.risk_level)} {activeReport.ai_analysis.risk_level}
                    </div>
                  )}
                </div>
                <div className="card__body">
                  {!activeReport.ai_analysis ? (
                    <div className="ai-loading"><div className="spinner" /><span>Analyse IA en cours...</span></div>
                  ) : activeReport.ai_analysis.status === 'disabled' ? (
                    <div className="ai-disabled">
                      <span className="ai-disabled__icon">🔑</span>
                      <div>
                        <p className="ai-disabled__title">Analyse IA désactivée</p>
                        <p className="ai-disabled__desc">Configurez <code>DEEPSEEK_API_KEY</code> dans votre <code>.env</code> pour activer cette fonctionnalité.</p>
                      </div>
                    </div>
                  ) : activeReport.ai_analysis.status === 'error' ? (
                    <div className="scan-error"><strong>⚠️ AI Error:</strong> {activeReport.ai_analysis.error}</div>
                  ) : (
                    <div className="ai-report">
                      <div className="ai-section">
                        <h3 className="ai-section__title">Résumé Exécutif</h3>
                        <p className="ai-summary">{activeReport.ai_analysis.executive_summary}</p>
                      </div>
                      {activeReport.ai_analysis.remediations?.length > 0 && (
                        <div className="ai-section">
                          <h3 className="ai-section__title">Plan de Remédiation</h3>
                          <div className="remediation-list">
                            {activeReport.ai_analysis.remediations.map((rem, idx) => (
                              <div key={idx} className={`remediation-item remediation-item--${rem.priority?.toLowerCase()}`}>
                                <div className="remediation-item__header">
                                  <span className="remediation-item__num">{idx + 1}</span>
                                  <span className="remediation-item__title">{rem.title}</span>
                                  <span className={`tag tag--priority tag--priority-${rem.priority?.toLowerCase()}`}>{rem.priority}</span>
                                </div>
                                <p className="remediation-item__desc">{rem.description}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      {activeReport.ai_analysis.recommended_scan_command && (
                        <div className="ai-section">
                          <h3 className="ai-section__title">🔍 Commande Nmap Recommandée (Deep Scan)</h3>
                          <div className="nmap-command" style={{marginTop: '0.5rem', background: '#0a0a0a', border: '1px solid #333'}}>
                            <span className="nmap-command__label">$</span>
                            <code>{activeReport.ai_analysis.recommended_scan_command}</code>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </section>
            )}
          </>
        )}

        {/* ════════════════════ TAB: NETWORK ════════════════════ */}
        {activeTab === 'network' && (
          <section className="card card--zeek card--full">
            <div className="card__header">
              <h2 className="card__title">
                <span className="card__title-icon">📡</span>
                Zeek — Analyse Réseau en Direct
              </h2>
              {networkStatus?.is_active && (
                <div className="pulse-indicator"><div className="pulse-dot" />Live</div>
              )}
            </div>
            <div className="card__body">
              {!networkStatus || !networkStatus.is_active ? (
                <div className="empty-state-centered">
                  <p className="empty-state-icon">📡</p>
                  <p>Zeek est inactif ou en démarrage...</p>
                  <p className="text-small text-muted">Le conteneur Zeek doit être démarré via Docker Compose.</p>
                </div>
              ) : (
                <div className="zeek-full-layout">
                  <div className="zeek-stat-row">
                    <div className="zeek-stat-card">
                      <span className="zeek-stat-card__value">{networkStatus.total_connections}</span>
                      <span className="zeek-stat-card__label">Connexions</span>
                    </div>
                    <div className="zeek-stat-card zeek-stat-card--alert">
                      <span className="zeek-stat-card__value">{networkStatus.anomalies.length}</span>
                      <span className="zeek-stat-card__label">Alertes</span>
                    </div>
                    <div className="zeek-stat-card">
                      <span className="zeek-stat-card__value">{networkStatus.recent_connections?.length || 0}</span>
                      <span className="zeek-stat-card__label">Récentes</span>
                    </div>
                  </div>

                  <div className="zeek-panels">
                    {/* Anomalies */}
                    <div className="zeek-panel">
                      <h3 className="zeek-panel__title">🚨 Anomalies Détectées</h3>
                      {networkStatus.anomalies.length === 0 ? (
                        <div className="zeek-alerts-empty">
                          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="M9 12l2 2 4-4" /></svg>
                          <p>Aucune anomalie détectée</p>
                        </div>
                      ) : (
                        <div className="zeek-alert-list">
                          {networkStatus.anomalies.map((a, i) => (
                            <div key={i} className={`zeek-alert zeek-alert--${a.severity?.toLowerCase()}`}>
                              <div className="zeek-alert__header">
                                <span className="zeek-alert__note">{a.note}</span>
                                <span className="zeek-alert__time">{a.ts ? new Date(a.ts * 1000).toLocaleTimeString() : '—'}</span>
                              </div>
                              <p className="zeek-alert__msg">{a.msg}</p>
                              <div className="zeek-alert__ips">
                                {a.src_ip && <span className="zeek-ip">SRC: {a.src_ip}</span>}
                                {a.dst_ip && <span className="zeek-ip">DST: {a.dst_ip}</span>}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Recent connections */}
                    <div className="zeek-panel">
                      <h3 className="zeek-panel__title">🔗 Connexions Récentes</h3>
                      {!networkStatus.recent_connections?.length ? (
                        <div className="empty-state text-muted text-small">Aucune connexion enregistrée.</div>
                      ) : (
                        <div className="conn-table-wrap">
                          <table className="conn-table">
                            <thead>
                              <tr><th>Source</th><th>Destination</th><th>Proto</th><th>Service</th><th>État</th></tr>
                            </thead>
                            <tbody>
                              {networkStatus.recent_connections.slice(0, 20).map((c, i) => (
                                <tr key={i}>
                                  <td className="conn-ip">{c.src_ip}:{c.src_port}</td>
                                  <td className="conn-ip">{c.dst_ip}:{c.dst_port}</td>
                                  <td className="conn-proto">{c.proto}</td>
                                  <td>{c.service || '—'}</td>
                                  <td><span className={`conn-state conn-state--${c.state?.toLowerCase()}`}>{c.state}</span></td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </section>
        )}

        {/* ════════════════════ TAB: REPORTS ════════════════════ */}
        {activeTab === 'reports' && (
          <section className="card card--full">
            <div className="card__header">
              <h2 className="card__title">
                <span className="card__title-icon">📋</span>
                Historique des Audits
              </h2>
              {scanHistory.length > 0 && (
                <button className="btn btn--danger btn--sm" onClick={clearReports} id="btn-clear-reports">
                  🗑️ Effacer tout
                </button>
              )}
            </div>
            <div className="card__body card__body--no-padding">
              {scanHistory.length === 0 ? (
                <div className="empty-state-centered">
                  <p className="empty-state-icon">📋</p>
                  <p>Aucun rapport disponible. Lancez un scan pour commencer.</p>
                </div>
              ) : (
                <div className="reports-table-wrap">
                  <table className="reports-table">
                    <thead>
                      <tr><th>#ID</th><th>Cible</th><th>Hôtes</th><th>Ports</th><th>CVEs</th><th>Risque IA</th><th>Durée</th><th>Heure</th><th></th></tr>
                    </thead>
                    <tbody>
                      {scanHistory.map(report => {
                        const totalCves = (report.hosts || []).reduce((a, h) =>
                          a + h.services.reduce((b, s) => b + (s.cves?.length || 0), 0), 0);
                        const ai = report.ai_analysis;
                        return (
                          <tr key={report.scan_id} className={`report-row ${selectedReport?.scan_id === report.scan_id ? 'report-row--active' : ''}`} onClick={() => { setSelectedReport(report); setActiveTab('scanner'); }}>
                            <td className="report-id">#{report.scan_id}</td>
                            <td className="report-target">{report.target}</td>
                            <td>{report.hosts_up}</td>
                            <td>{countOpenPorts(report.hosts)}</td>
                            <td>{totalCves > 0 ? <span className="tag tag--cve-count">{totalCves}</span> : '—'}</td>
                            <td>
                              {ai?.status === 'success'
                                ? <span className={`risk-badge risk-badge--${ai.risk_level?.toLowerCase()}`}>{ai.risk_level}</span>
                                : <span className="text-muted text-small">—</span>}
                            </td>
                            <td className="text-muted text-small">{report.duration_seconds}s</td>
                            <td className="text-muted text-small">{new Date(report.timestamp).toLocaleTimeString()}</td>
                            <td>
                              <svg className="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="9 18 15 12 9 6"/></svg>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>
        )}
      </main>

      {/* ── Footer ── */}
      <footer className="footer">
        <p>AeroShield v1.0.0 — UNDERTAKER Team — CNISAI/AVSEC 2026 (ANAC-Togo)</p>
      </footer>
    </div>
  );
}

export default App;
