import React, { useEffect, useState } from 'react';
import { CheckCircle2, Pause, Play, ShieldCheck, Sparkles, Square, Wrench } from 'lucide-react';
import { listen } from '@tauri-apps/api/event';
import type { SmartScanIssue, SmartScanProgress, SmartScanResult } from '@/types';
import { api, isTauriRuntime } from '@/lib/ipc';
import { formatBytes } from '@/lib/format';
import { CircularGauge } from '@/components/CircularGauge';

const CATEGORIES_16 = [
  'Malware & Viruses',
  'Potentially Unwanted Applications',
  'Temporary Files',
  'Application Cache',
  'Browser Cache',
  'Unnecessary Log Files',
  'Startup Applications',
  'Background Processes',
  'Storage Utilization',
  'Firewall Configuration',
  'OS Security Updates',
  'Network Configuration',
  'Connected Network Devices',
  'Resource-Intensive Applications',
  'Suspicious Browser Extensions',
  'System Security Settings',
];

export const SmartScanView: React.FC<{ autoStart?: boolean; onAutoStartConsumed?: () => void }> = ({
  autoStart,
  onAutoStartConsumed,
}) => {
  const [scanning, setScanning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [progress, setProgress] = useState<SmartScanProgress | null>(null);
  const [result, setResult] = useState<SmartScanResult | null>(null);
  const [issues, setIssues] = useState<SmartScanIssue[]>([]);
  const [cancelled, setCancelled] = useState(false);
  const [applying, setApplying] = useState(false);
  const [fixSummary, setFixSummary] = useState<string[] | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (window.networkFirewallDesktop?.onSmartScanProgress) {
      return window.networkFirewallDesktop.onSmartScanProgress((payload) => {
        setProgress(payload);
      });
    }
    if (!('__TAURI_INTERNALS__' in window)) return;
    let unlisten: (() => void) | undefined;
    listen<SmartScanProgress>('smart-scan-progress', (ev) => {
      setProgress(ev.payload);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  const startScan = async () => {
    setScanning(true);
    setPaused(false);
    setCancelled(false);
    setFixSummary(null);
    setResult(null);
    setProgress({
      scanId: 'starting',
      percent: 5,
      currentCategory: CATEGORIES_16[0],
      categoryIndex: 1,
      totalCategories: 16,
      itemsChecked: 0,
      issuesFound: 0,
      paused: false,
      cancelled: false,
      completed: false,
    });
    try {
      const res = await api.runSmartScan();
      setResult(res);
      setIssues(res.issues);
      setProgress({
        scanId: res.scanId,
        percent: 100,
        currentCategory: 'Completed',
        categoryIndex: 16,
        totalCategories: 16,
        itemsChecked: res.totalItemsChecked,
        issuesFound: res.issues.length,
        paused: false,
        cancelled: false,
        completed: true,
      });
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    if (autoStart) {
      onAutoStartConsumed?.();
      startScan();
    }
  }, [autoStart]);

  const handleTogglePause = async () => {
    const next = await api.toggleScanPause();
    setPaused(next);
  };

  const handleCancel = async () => {
    setCancelled(true);
    await api.cancelActiveScan();
    setScanning(false);
  };

  const toggleIssue = (id: string) => {
    setIssues((prev) => prev.map((i) => (i.id === id ? { ...i, selected: !i.selected } : i)));
  };

  const handleApplyFixes = async () => {
    setApplying(true);
    try {
      const msgs = await api.applySmartScanFixes(issues);
      setFixSummary(msgs);
      // Remove fixed items from the pending issues list so user clearly sees them resolved
      setIssues((prev) => prev.filter((i) => !(i.fixable && i.selected)));
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6">
        <div className="flex flex-col md:flex-row items-center gap-8">
          <CircularGauge
            percent={progress?.percent ?? (result ? 100 : 0)}
            size={168}
            strokeWidth={12}
            label={`${progress?.percent ?? (result ? 100 : 0)}%`}
            sublabel={scanning ? progress?.currentCategory : result ? 'Scan Complete' : 'Ready'}
          />
          <div className="flex-1">
            <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
              One-Click 16-Point Smart Scan
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
              Comprehensive check of malware, caches, startup apps, storage, firewall, OS updates, and connected network devices. You always review proposed fixes before anything changes.
            </p>
            <div className="flex flex-wrap gap-3 mt-5">
              {!scanning ? (
                <button
                  type="button"
                  onClick={startScan}
                  className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white font-semibold text-sm shadow-lg shadow-emerald-500/20"
                >
                  <Sparkles className="h-4 w-4" /> {result ? 'Run Smart Scan Again' : 'Start Smart Scan'}
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={handleTogglePause}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium"
                  >
                    {paused ? <Play className="h-4 w-4" /> : <Pause className="h-4 w-4" />}
                    {paused ? 'Resume' : 'Pause'}
                  </button>
                  <button
                    type="button"
                    onClick={handleCancel}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-red-500/15 text-red-500 border border-red-500/30 text-sm font-medium"
                  >
                    <Square className="h-4 w-4" /> Cancel
                  </button>
                </>
              )}
            </div>
          </div>
        </div>

        {/* 16 Category Checklist */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 mt-6 pt-5 border-t border-slate-200 dark:border-navy-700/80">
          {CATEGORIES_16.map((cat, idx) => {
            const done = !cancelled && ((progress?.categoryIndex ?? 0) > idx || !!result);
            const current = scanning && (progress?.categoryIndex ?? 0) === idx + 1;
            return (
              <div
                key={cat}
                className={`px-3 py-2 rounded-xl border text-xs flex items-center gap-2 ${
                  current
                    ? 'border-emerald-500 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300 font-semibold'
                    : done
                    ? 'border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/60 text-slate-700 dark:text-slate-200'
                    : 'border-slate-200/60 dark:border-navy-800 text-slate-400'
                }`}
              >
                <CheckCircle2
                  className={`h-3.5 w-3.5 shrink-0 ${
                    done ? 'text-emerald-500' : current ? 'text-emerald-400 animate-pulse' : 'text-slate-400/50'
                  }`}
                />
                <span className="truncate">{cat}</span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Results & Review & Fix */}
      {result && (
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Scan Results — {result.totalItemsChecked.toLocaleString()} Items Checked
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Completed in {(result.durationMs / 1000).toFixed(1)}s • {issues.length} item(s) for review •{' '}
                {formatBytes(result.totalRecoverableBytes)} recoverable
              </p>
            </div>
            {issues.some((i) => i.fixable && i.selected) && (
              <button
                type="button"
                disabled={applying}
                onClick={handleApplyFixes}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20 disabled:opacity-50"
              >
                <Wrench className="h-4 w-4" /> {applying ? 'Applying Fixes...' : 'Review & Fix Selected'}
              </button>
            )}
          </div>

          {fixSummary && (
            <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 p-4 text-sm text-emerald-700 dark:text-emerald-300 space-y-1">
              <div className="font-semibold">Fixes Applied:</div>
              {fixSummary.map((m, idx) => (
                <div key={idx}>• {m}</div>
              ))}
            </div>
          )}

          {issues.length === 0 ? (
            <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-6 text-center">
              <ShieldCheck className="h-10 w-10 text-emerald-500 mx-auto mb-2" />
              <div className="font-bold text-slate-900 dark:text-white">No Issues Detected</div>
              <p className="text-sm text-slate-500 dark:text-slate-400">
                All 16 system security and performance categories passed cleanly.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5">
              {issues.map((issue) => (
                <label
                  key={issue.id}
                  className="flex items-start gap-3 p-4 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/50 cursor-pointer"
                >
                  <input
                    type="checkbox"
                    disabled={!issue.fixable}
                    checked={issue.selected}
                    onChange={() => toggleIssue(issue.id)}
                    className="mt-1 h-4 w-4 rounded accent-emerald-500"
                  />
                  <div className="flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm text-slate-900 dark:text-white">
                        {issue.title}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[11px] font-semibold uppercase ${
                          issue.severity === 'critical'
                            ? 'bg-red-500/20 text-red-500'
                            : issue.severity === 'high'
                            ? 'bg-orange-500/20 text-orange-400'
                            : issue.severity === 'medium'
                            ? 'bg-amber-500/20 text-amber-500'
                            : 'bg-sky-500/20 text-sky-400'
                        }`}
                      >
                        {issue.severity}
                      </span>
                      {issue.recoverableBytes > 0 && (
                        <span className="text-xs font-mono text-emerald-500">
                          {formatBytes(issue.recoverableBytes)}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      {issue.description} — <strong>Action:</strong> {issue.recommendedAction}
                    </p>
                  </div>
                </label>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
