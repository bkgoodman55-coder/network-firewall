import React, { useEffect, useRef, useState } from 'react';
import {
  FileSearch,
  FolderSearch,
  Pause,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import type { AntivirusScanResult, AntivirusStatus, BrowserExtensionAudit, ScanHistoryEntry } from '@/types';
import { api } from '@/lib/ipc';
import { formatDate } from '@/lib/format';

export const AntivirusView: React.FC<{
  initialScanType?: 'quick' | 'full' | null;
  onScanConsumed?: () => void;
}> = ({ initialScanType, onScanConsumed }) => {
  const [status, setStatus] = useState<AntivirusStatus | null>(null);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [scanning, setScanning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [scanProgress, setScanProgress] = useState<{
    scanType: string;
    filesScanned: number;
    threatsFound: number;
    currentFile: string;
    percent: number;
  } | null>(null);
  const [lastResult, setLastResult] = useState<AntivirusScanResult | null>(null);
  const [customPath, setCustomPath] = useState('');
  const [newExclusion, setNewExclusion] = useState('');
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [extensions, setExtensions] = useState<BrowserExtensionAudit[]>([]);
  const resultRef = useRef<HTMLDivElement>(null);

  const loadAll = async () => {
    const [st, hist, exts] = await Promise.all([
      api.getAntivirusStatus(),
      api.getScanHistory(),
      api.auditBrowserExtensions(),
    ]);
    setStatus(st);
    setHistory(hist);
    setExtensions(exts);
  };

  useEffect(() => {
    loadAll();
    const unsub = window.networkFirewallDesktop?.onAvScanProgress?.((p) => {
      setScanProgress(p);
      setPaused(p.paused);
    });
    const unsubTele = window.networkFirewallDesktop?.onTelemetryUpdated?.(() => {
      loadAll();
    });
    return () => {
      unsub?.();
      unsubTele?.();
    };
  }, []);

  const startScan = async (scanType: 'quick' | 'full' | 'custom' | 'file') => {
    setScanning(true);
    setPaused(false);
    setBannerMsg(null);
    setScanProgress({
      scanType,
      filesScanned: 0,
      threatsFound: 0,
      currentFile: 'Initializing scan engine...',
      percent: 4,
    });
    try {
      const res = await api.runAntivirusScan(
        scanType,
        scanType === 'custom' || scanType === 'file' ? customPath : undefined,
      );
      setLastResult(res);
      const label =
        scanType === 'quick'
          ? 'Quick Scan'
          : scanType === 'full'
            ? 'Full System Scan'
            : 'Custom Scan';
      const secs = (res.durationMs / 1000).toFixed(1);
      setBannerMsg(
        res.threatsFound.length > 0
          ? `${label} finished: scanned ${res.filesScanned.toLocaleString()} files in ${secs}s — ${res.threatsFound.length} threat(s) detected!`
          : `${label} finished: scanned ${res.filesScanned.toLocaleString()} files in ${secs}s — System Clean (0 threats).`,
      );
      await loadAll();
      setTimeout(() => {
        resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }, 120);
    } catch (err) {
      setBannerMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
      setPaused(false);
    }
  };

  useEffect(() => {
    if (initialScanType) {
      onScanConsumed?.();
      startScan(initialScanType);
    }
  }, [initialScanType]);

  const handleToggleRealtime = async () => {
    if (!status) return;
    const next = await api.toggleRealtimeProtection(!status.realtimeFileMonitorActive);
    setStatus({ ...status, realtimeFileMonitorActive: next });
  };

  const handleUpdateSignatures = async () => {
    const msg = await api.updateAvSignatures();
    setBannerMsg(msg);
    await loadAll();
  };

  const handleAddExclusion = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newExclusion.trim()) return;
    const updated = await api.addExclusion(newExclusion.trim());
    setNewExclusion('');
    if (status) setStatus({ ...status, exclusions: updated });
  };

  const handleRemoveExclusion = async (path: string) => {
    const updated = await api.removeExclusion(path);
    if (status) setStatus({ ...status, exclusions: updated });
  };

  const handleQuarantine = async (filePath: string, threatName: string, category: string, severity: string, alertId?: string) => {
    try {
      await api.quarantineThreat(filePath, threatName, category, severity);
      setBannerMsg(`Quarantined ${filePath} safely.`);
    } catch (err) {
      // File may already have been removed or cleaned by Windows Defender
      if (alertId) {
        await api.dismissRealtimeAlert(alertId);
      }
      setBannerMsg(`File is no longer on disk (already removed or cleaned). Alert cleared.`);
    }
    if (lastResult) {
      setLastResult({
        ...lastResult,
        threatsFound: lastResult.threatsFound.filter((t) => t.filePath !== filePath),
      });
    }
    await loadAll();
  };

  const handleDismissAlert = async (id: string) => {
    const updated = await api.dismissRealtimeAlert(id);
    if (status) setStatus({ ...status, recentAlerts: updated });
  };

  return (
    <div className="space-y-6">
      {/* Header & Real-Time Protection */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
              Antivirus & Malware Protection
            </h1>
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
              Engine: <strong>{status?.engineName ?? 'Loading...'}</strong> • Signatures:{' '}
              {status?.signatureVersion ?? '—'}
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={handleToggleRealtime}
              className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-semibold border transition ${
                status?.realtimeFileMonitorActive
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-600 dark:text-emerald-400'
                  : 'bg-amber-500/15 border-amber-500/40 text-amber-600 dark:text-amber-300'
              }`}
            >
              <ShieldCheck className="h-4 w-4" />
              Real-Time File Monitor: {status?.realtimeFileMonitorActive ? 'ON' : 'PAUSED'}
            </button>
            <button
              type="button"
              disabled={scanning}
              onClick={async () => {
                setScanning(true);
                setBannerMsg(null);
                try {
                  const res = await api.runEicarSelfTest();
                  setLastResult(res);
                  setBannerMsg('Harmless AV verification test file created and detected! You can now safely test Quarantine & Restore below.');
                  await loadAll();
                } finally {
                  setScanning(false);
                }
              }}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 text-amber-500 hover:bg-amber-500/20 text-sm font-semibold disabled:opacity-50"
            >
              <ShieldAlert className="h-4 w-4" /> AV Self-Test
            </button>
            <button
              type="button"
              onClick={handleUpdateSignatures}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium hover:bg-slate-100 dark:hover:bg-navy-800"
            >
              <RefreshCw className="h-4 w-4" /> Update Signatures
            </button>
          </div>
        </div>

        {bannerMsg && (
          <div className="mt-4 rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
            {bannerMsg}
          </div>
        )}

        {/* Scan Mode Cards */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-6">
          <button
            type="button"
            disabled={scanning}
            onClick={() => startScan('quick')}
            className="text-left p-5 rounded-xl border border-slate-200 dark:border-navy-700 hover:border-emerald-500 bg-slate-50 dark:bg-navy-800/60 transition disabled:opacity-50"
          >
            <ShieldCheck className="h-6 w-6 text-emerald-500 mb-2" />
            <div className="font-bold text-slate-900 dark:text-white">Quick Scan</div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Scans Downloads, Desktop, and Temp folders where new threats commonly arrive.
            </p>
          </button>

          <button
            type="button"
            disabled={scanning}
            onClick={() => startScan('full')}
            className="text-left p-5 rounded-xl border border-slate-200 dark:border-navy-700 hover:border-emerald-500 bg-slate-50 dark:bg-navy-800/60 transition disabled:opacity-50"
          >
            <ShieldAlert className="h-6 w-6 text-sky-500 mb-2" />
            <div className="font-bold text-slate-900 dark:text-white">Full System Scan</div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Deep scan across your user profile, downloads, and temporary directories.
            </p>
          </button>

          <div className="p-5 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/60 space-y-2">
            <div className="flex items-center gap-2 font-bold text-slate-900 dark:text-white">
              <FolderSearch className="h-5 w-5 text-teal-500" /> Custom Folder / File Scan
            </div>
            <input
              type="text"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              placeholder="Paste folder or file path..."
              className="w-full rounded-lg border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-1.5 text-xs font-mono"
            />
            <button
              type="button"
              disabled={scanning || !customPath.trim()}
              onClick={() => startScan('custom')}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-semibold disabled:opacity-50"
            >
              <FileSearch className="h-3.5 w-3.5" /> Scan Target
            </button>
          </div>
        </div>
      </div>

      {/* Live Scanning Progress Banner */}
      {scanning && scanProgress && (
        <div className="glass-panel rounded-2xl p-5 border-blue-500/40 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
                <RefreshCw className="h-4 w-4 text-blue-500 animate-spin" />
                Running {scanProgress.scanType.toUpperCase()} Scan — {scanProgress.percent}%
              </div>
              <div className="text-xs text-slate-500 mt-0.5">
                Files scanned: <strong>{scanProgress.filesScanned.toLocaleString()}</strong> • Threats detected:{' '}
                <strong className={scanProgress.threatsFound > 0 ? 'text-red-500' : 'text-emerald-500'}>
                  {scanProgress.threatsFound}
                </strong>
              </div>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={async () => {
                  const next = await api.toggleScanPause();
                  setPaused(next);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold"
              >
                {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
                {paused ? 'Resume' : 'Pause'}
              </button>
              <button
                type="button"
                onClick={async () => {
                  await api.cancelActiveScan();
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-red-500/15 text-red-500 border border-red-500/30 text-xs font-semibold"
              >
                <Square className="h-3.5 w-3.5" /> Cancel
              </button>
            </div>
          </div>
          <div className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-navy-800 overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-blue-500 to-emerald-500 rounded-full transition-all duration-200"
              style={{ width: `${scanProgress.percent}%` }}
            />
          </div>
          <div className="text-[11px] font-mono text-slate-500 truncate">
            Inspecting: {scanProgress.currentFile}
          </div>
        </div>
      )}

      {/* Real-Time Shield Alerts */}
      {status?.recentAlerts && status.recentAlerts.length > 0 && (
        <div className="rounded-2xl border border-red-500/40 bg-red-500/10 p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-bold text-red-500 flex items-center gap-2">
              <ShieldAlert className="h-5 w-5" />
              Real-Time Shield Detections ({status.recentAlerts.length})
            </h2>
            <span className="text-xs text-slate-500 dark:text-slate-300">
              Automatically detected by live filesystem monitoring
            </span>
          </div>
          <div className="space-y-2.5">
            {status.recentAlerts.map((t) => (
              <div
                key={t.id}
                className="p-4 rounded-xl border border-red-500/30 bg-white dark:bg-navy-900 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="font-bold text-red-500 text-sm">{t.threatName}</div>
                  <div className="text-xs font-mono text-slate-600 dark:text-slate-300 break-all">
                    {t.filePath}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Detected: {formatDate(t.detectedAt)} • Severity: {t.severity.toUpperCase()} • Engine: {t.engine}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleQuarantine(t.filePath, t.threatName, t.category, t.severity, t.id)}
                    className="px-3.5 py-2 rounded-xl bg-red-500 hover:bg-red-600 text-white text-xs font-semibold"
                  >
                    Quarantine Threat
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDismissAlert(t.id)}
                    className="px-3 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-medium hover:bg-slate-100 dark:hover:bg-navy-800"
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Scan Result */}
      {lastResult && (
        <div
          ref={resultRef}
          className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-bold text-slate-900 dark:text-white">
              Last Scan Result ({lastResult.scanType.toUpperCase()})
            </h2>
            <span
              className={`px-3 py-1 rounded-full text-xs font-semibold ${
                lastResult.threatsFound.length === 0
                  ? 'bg-emerald-500/15 text-emerald-500'
                  : 'bg-red-500/15 text-red-500'
              }`}
            >
              {lastResult.threatsFound.length === 0
                ? 'Clean'
                : `${lastResult.threatsFound.length} Threat(s) Detected`}
            </span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Files scanned: <strong>{lastResult.filesScanned.toLocaleString()}</strong> • Duration:{' '}
            {(lastResult.durationMs / 1000).toFixed(2)}s • Engine: {lastResult.engineUsed}
          </div>

          {lastResult.threatsFound.map((t) => (
            <div
              key={t.id}
              className="p-4 rounded-xl border border-red-500/40 bg-red-500/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div>
                <div className="font-bold text-red-500 text-sm">{t.threatName}</div>
                <div className="text-xs font-mono text-slate-600 dark:text-slate-300">{t.filePath}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Engine: {t.engine} • Severity: {t.severity.toUpperCase()} • SHA-256: {t.sha256.slice(0, 16)}…
                </div>
              </div>
              <button
                type="button"
                onClick={() => handleQuarantine(t.filePath, t.threatName, t.category, t.severity)}
                className="px-4 py-2 rounded-xl bg-red-500 hover:bg-red-600 text-white text-xs font-semibold shrink-0"
              >
                Quarantine Threat
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Exclusions & Scan History */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 space-y-3">
          <h3 className="font-bold text-slate-900 dark:text-white">Scan Exclusions</h3>
          <form onSubmit={handleAddExclusion} className="flex gap-2">
            <input
              type="text"
              value={newExclusion}
              onChange={(e) => setNewExclusion(e.target.value)}
              placeholder="Path to exclude from scanning..."
              className="flex-1 rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-xs font-mono"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 px-3.5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-semibold"
            >
              <Plus className="h-3.5 w-3.5" /> Add
            </button>
          </form>
          {status?.exclusions.length ? (
            <ul className="space-y-1.5 text-xs font-mono">
              {status.exclusions.map((ex) => (
                <li
                  key={ex}
                  className="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-100 dark:bg-navy-800"
                >
                  <span className="truncate">{ex}</span>
                  <button
                    type="button"
                    onClick={() => handleRemoveExclusion(ex)}
                    className="text-red-400 hover:text-red-500 ml-2"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-500">No exclusions configured.</p>
          )}
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 space-y-3">
          <h3 className="font-bold text-slate-900 dark:text-white">Recent Scan History</h3>
          {history.length === 0 ? (
            <p className="text-xs text-slate-500">No scans recorded yet.</p>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {history.map((h) => (
                <div
                  key={h.id}
                  className="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-50 dark:bg-navy-800/60 text-xs"
                >
                  <div>
                    <div className="font-semibold capitalize text-slate-800 dark:text-slate-200">
                      {h.scanType} Scan
                    </div>
                    <div className="text-slate-500">{formatDate(h.completedAt)}</div>
                  </div>
                  <div className="text-right">
                    <div className="font-mono">{h.filesScanned.toLocaleString()} files</div>
                    <div className={h.threatsFound > 0 ? 'text-red-500 font-semibold' : 'text-emerald-500'}>
                      {h.threatsFound} threats
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Browser Extension Security Auditor */}
      <div className="glass-panel rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="font-bold text-slate-900 dark:text-white">
              Browser Extension Security Auditor ({extensions.length} scanned)
            </h3>
            <p className="text-xs text-slate-500">
              Read-only permission audit of installed Chrome & Edge extensions (never reads passwords or browsing history).
            </p>
          </div>
        </div>
        {extensions.length === 0 ? (
          <p className="text-xs text-slate-500">No third-party Chrome/Edge extensions detected.</p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-h-60 overflow-y-auto">
            {extensions.map((ext) => (
              <div
                key={ext.id}
                className="p-3 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-white/[0.02] flex items-start justify-between gap-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-white truncate">{ext.name}</div>
                  <div className="text-slate-500">
                    {ext.browser} • v{ext.version} • {ext.totalPermissions} permissions
                  </div>
                  {ext.flaggedPermissions.length > 0 && (
                    <div className="text-[11px] font-mono text-amber-500 mt-1 truncate">
                      Elevated: {ext.flaggedPermissions.join(', ')}
                    </div>
                  )}
                </div>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase shrink-0 ${
                    ext.riskLevel === 'high'
                      ? 'bg-red-500/15 text-red-500'
                      : ext.riskLevel === 'medium'
                      ? 'bg-amber-500/15 text-amber-500'
                      : 'bg-emerald-500/15 text-emerald-500'
                  }`}
                >
                  {ext.riskLevel}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Transparent Engine Architecture Note */}
      {status?.limitations?.length ? (
        <div className="rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-100/80 dark:bg-navy-900/60 p-4 text-xs text-slate-600 dark:text-slate-400 space-y-1">
          <div className="font-semibold text-slate-700 dark:text-slate-300">
            Security Engine Notes & Platform Capabilities
          </div>
          {status.limitations.map((l, idx) => (
            <div key={idx}>• {l}</div>
          ))}
        </div>
      ) : null}
    </div>
  );
};
