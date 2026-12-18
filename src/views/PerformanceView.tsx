import React, { useEffect, useState } from 'react';
import {
  Activity,
  Battery,
  Camera,
  CheckCircle2,
  Cpu,
  Gauge,
  Globe,
  HardDrive,
  Lock,
  MemoryStick,
  Power,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  XCircle,
  Zap,
} from 'lucide-react';
import type { OptimizationActionResult, PerformanceOverview } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate, formatUptime } from '@/lib/format';

const PROTECTED_PROCESSES = new Set([
  'system',
  'idle',
  'registry',
  'smss',
  'csrss',
  'wininit',
  'winlogon',
  'services',
  'lsass',
  'svchost',
  'dwm',
  'explorer',
  'fontdrvhost',
  'memory compression',
  'spoolsv',
  'searchindexer',
  'securityhealthservice',
  'msmpeng',
  'nissrv',
  'network firewall',
  'electron',
  'conhost',
  'sihost',
  'taskhostw',
  'ctfmon',
  'runtimebroker',
  'audiodg',
  'wudfhost',
  'lsaiso',
  'ntoskrnl',
]);

function isProtectedProcess(name: string, pid: number): boolean {
  if (pid <= 100) return true;
  const clean = name.toLowerCase().replace(/\.exe$/i, '').trim();
  return PROTECTED_PROCESSES.has(clean);
}

export const PerformanceView: React.FC = () => {
  const [data, setData] = useState<PerformanceOverview | null>(null);
  const [loading, setLoading] = useState(false);
  const [optimizing, setOptimizing] = useState(false);
  const [flushingDns, setFlushingDns] = useState(false);
  const [switchingPlan, setSwitchingPlan] = useState<string | null>(null);
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null);
  const [killingPid, setKillingPid] = useState<number | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastOptResult, setLastOptResult] = useState<OptimizationActionResult | null>(null);

  // Real optimization options
  const [optFlushDns, setOptFlushDns] = useState(true);
  const [optCleanTemp, setOptCleanTemp] = useState(true);
  const [optCleanBrowser, setOptCleanBrowser] = useState(true);
  const [optCleanThumbs, setOptCleanThumbs] = useState(true);
  const [optEmptyRecycle, setOptEmptyRecycle] = useState(false);

  // Smart UI controls
  const [liveMode, setLiveMode] = useState(false);
  const [procSearch, setProcSearch] = useState('');
  const [procSort, setProcSort] = useState<'ram' | 'cpu'>('ram');
  const [optimizingStartups, setOptimizingStartups] = useState(false);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      setData(await api.getPerformanceOverview());
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!liveMode) return;
    const id = setInterval(() => {
      load(true);
    }, 3000);
    return () => clearInterval(id);
  }, [liveMode]);

  const clearBanners = () => {
    setStatusMsg(null);
    setErrorMsg(null);
  };

  const handleRunOptimization = async () => {
    if (!optFlushDns && !optCleanTemp && !optCleanBrowser && !optCleanThumbs && !optEmptyRecycle) {
      setErrorMsg('Please select at least one optimization task to run.');
      return;
    }
    clearBanners();
    setOptimizing(true);
    try {
      const res = await api.runPerformanceOptimization({
        flushDns: optFlushDns,
        cleanUserTemp: optCleanTemp,
        cleanBrowserCache: optCleanBrowser,
        cleanThumbnailCache: optCleanThumbs,
        emptyRecycleBin: optEmptyRecycle,
      });
      setLastOptResult(res);
      setStatusMsg(
        `Optimization complete: ${res.actionsCompleted.length} task(s) executed` +
          (res.bytesRecovered > 0 ? ` — ${formatBytes(res.bytesRecovered)} reclaimed.` : '.'),
      );
      await load();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setOptimizing(false);
    }
  };

  const handleOptimizeStartups = async () => {
    clearBanners();
    setOptimizingStartups(true);
    try {
      const res = await api.optimizeHighImpactStartups();
      setStatusMsg(res.message);
      await load();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setOptimizingStartups(false);
    }
  };

  const handleFlushDnsOnly = async () => {
    clearBanners();
    setFlushingDns(true);
    try {
      const msg = await api.flushDnsCache();
      setStatusMsg(msg);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setFlushingDns(false);
    }
  };

  const handleSwitchPowerPlan = async (guid: string) => {
    clearBanners();
    setSwitchingPlan(guid);
    try {
      const msg = await api.setPowerPlan(guid);
      setStatusMsg(msg);
      await load();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setSwitchingPlan(null);
    }
  };

  const handleTerminateProcess = async (pid: number, name: string) => {
    clearBanners();
    setKillingPid(pid);
    try {
      const msg = await api.terminateProcess(pid, name);
      setStatusMsg(msg);
      setConfirmKillPid(null);
      await load();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setKillingPid(null);
    }
  };

  const captureSnapshot = async (kind: 'before' | 'after') => {
    clearBanners();
    await api.capturePerformanceSnapshot(kind);
    setStatusMsg(`Captured actual "${kind}" performance baseline snapshot.`);
    await load();
  };

  const handleToggleStartup = async (id: string, currentlyEnabled: boolean) => {
    clearBanners();
    try {
      const msg = await api.toggleStartupItem(id, !currentlyEnabled);
      setStatusMsg(msg);
      await load();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  if (!data) {
    return <div className="p-8 text-slate-400">Measuring real-time system performance...</div>;
  }

  const beforeSnap = data.lastBeforeSnapshot;
  const afterSnap = data.lastAfterSnapshot;
  const diskDelta =
    beforeSnap && afterSnap ? afterSnap.diskAvailableBytes - beforeSnap.diskAvailableBytes : null;
  const ramDelta =
    beforeSnap && afterSnap ? beforeSnap.ramUsedBytes - afterSnap.ramUsedBytes : null;

  const perfScore = data.performanceScore ?? 90;
  const highImpactCount = data.startupItems.filter(
    (s) => s.enabled && s.location === 'HKCU Run' && s.impact === 'high' && !/network firewall/i.test(s.name),
  ).length;
  const filteredProcesses = [...data.topProcesses]
    .filter((p) => !procSearch.trim() || p.name.toLowerCase().includes(procSearch.trim().toLowerCase()) || String(p.pid).includes(procSearch.trim()))
    .sort((a, b) => (procSort === 'cpu' ? b.cpuPercent - a.cpuPercent : b.memoryBytes - a.memoryBytes));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
                Performance Optimization
              </h1>
              <span
                className={`px-2.5 py-0.5 rounded-full text-xs font-bold ${
                  perfScore >= 80
                    ? 'bg-emerald-500/15 text-emerald-500'
                    : perfScore >= 60
                      ? 'bg-amber-500/15 text-amber-500'
                      : 'bg-rose-500/15 text-rose-500'
                }`}
              >
                Health Score: {perfScore}/100
              </span>
            </div>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Genuine Windows speed optimization: DNS flush, safe cache cleanup, power plan tuning, startup control & live process manager.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setLiveMode((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border text-xs font-semibold transition ${
              liveMode
                ? 'border-emerald-500 bg-emerald-500/15 text-emerald-500'
                : 'border-slate-300 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-800'
            }`}
          >
            <Activity className={`h-3.5 w-3.5 ${liveMode ? 'animate-pulse' : ''}`} />
            {liveMode ? 'Live 3s: ON' : 'Live 3s: OFF'}
          </button>
          <button
            type="button"
            onClick={handleFlushDnsOnly}
            disabled={flushingDns || optimizing}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800 disabled:opacity-50"
          >
            <Globe className={`h-3.5 w-3.5 text-sky-500 ${flushingDns ? 'animate-spin' : ''}`} />
            {flushingDns ? 'Flushing DNS...' : 'Flush DNS Cache'}
          </button>
          <button
            type="button"
            onClick={handleRunOptimization}
            disabled={optimizing}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold shadow-lg shadow-emerald-500/20 disabled:opacity-60"
          >
            <Zap className={`h-3.5 w-3.5 ${optimizing ? 'animate-pulse' : ''}`} />
            {optimizing ? 'Optimizing System...' : 'Optimize System Now'}
          </button>
          <button
            type="button"
            onClick={() => load()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-medium"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="flex items-center gap-2 rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center gap-2 rounded-xl bg-rose-500/15 border border-rose-500/30 px-4 py-2.5 text-sm text-rose-700 dark:text-rose-300">
          <XCircle className="h-4 w-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Telemetry Summary */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>CPU Utilization</span>
            <Cpu className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-bold mt-1">{data.cpuPercent.toFixed(1)}%</div>
          <div className="text-xs text-slate-500 mt-1">Uptime: {formatUptime(data.uptimeSeconds)}</div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Memory Usage</span>
            <MemoryStick className="h-4 w-4 text-sky-500" />
          </div>
          <div className="text-2xl font-bold mt-1">{data.ramPercent.toFixed(1)}%</div>
          <div className="text-xs text-slate-500 mt-1">
            {formatBytes(data.ramUsedBytes)} / {formatBytes(data.ramTotalBytes)}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Primary Disk</span>
            <HardDrive className="h-4 w-4 text-teal-500" />
          </div>
          <div className="text-2xl font-bold mt-1">
            {data.disks[0] ? `${data.disks[0].usagePercent.toFixed(1)}%` : '—'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {data.disks[0] ? `${formatBytes(data.disks[0].availableBytes)} free` : ''}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Power / Battery</span>
            <Battery className="h-4 w-4 text-amber-500" />
          </div>
          <div className="text-2xl font-bold mt-1">
            {data.battery.present && data.battery.chargePercent != null
              ? `${Math.round(data.battery.chargePercent)}%`
              : 'AC Power'}
          </div>
          <div className="text-xs text-slate-500 mt-1 truncate">
            {data.activePowerPlan ? `Plan: ${data.activePowerPlan}` : data.battery.status}
          </div>
        </div>
      </div>

      {/* One-Click Optimization Workbench + Power Plan Switcher */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-2xl border border-emerald-500/30 bg-white dark:bg-navy-900 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <h2 className="font-bold text-slate-900 dark:text-white flex items-center gap-2">
                <Zap className="h-4 w-4 text-emerald-500" /> One-Click System Optimizer
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Select real Windows maintenance actions below. Automatically captures Before & After measurements.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRunOptimization}
              disabled={optimizing}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold disabled:opacity-60"
            >
              <Gauge className="h-3.5 w-3.5" />
              {optimizing ? 'Running...' : 'Run Selected Optimizations'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-4">
            <label className="flex items-start gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700 cursor-pointer">
              <input
                type="checkbox"
                checked={optFlushDns}
                onChange={(e) => setOptFlushDns(e.target.checked)}
                className="mt-1 accent-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  Flush DNS Resolver Cache
                </div>
                <div className="text-[11px] text-slate-500">
                  Clears stale DNS records via <code className="font-mono">ipconfig /flushdns</code> for faster browsing.
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700 cursor-pointer">
              <input
                type="checkbox"
                checked={optCleanTemp}
                onChange={(e) => setOptCleanTemp(e.target.checked)}
                className="mt-1 accent-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  Clean User Temporary Files
                </div>
                <div className="text-[11px] text-slate-500">
                  Safely deletes unlocked temporary files in <code className="font-mono">%TEMP%</code>.
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700 cursor-pointer">
              <input
                type="checkbox"
                checked={optCleanBrowser}
                onChange={(e) => setOptCleanBrowser(e.target.checked)}
                className="mt-1 accent-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  Clear Browser Web Cache
                </div>
                <div className="text-[11px] text-slate-500">
                  Frees Chrome & Edge cache assets (bookmarks, logins & passwords stay untouched).
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700 cursor-pointer">
              <input
                type="checkbox"
                checked={optCleanThumbs}
                onChange={(e) => setOptCleanThumbs(e.target.checked)}
                className="mt-1 accent-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  Refresh Windows Thumbnail Cache
                </div>
                <div className="text-[11px] text-slate-500">
                  Clears stale <code className="font-mono">thumbcache_*.db</code> for snappier File Explorer browsing.
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700 cursor-pointer sm:col-span-2">
              <input
                type="checkbox"
                checked={optEmptyRecycle}
                onChange={(e) => setOptEmptyRecycle(e.target.checked)}
                className="mt-1 accent-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                  <Trash2 className="h-3 w-3 text-amber-500" /> Empty Windows Recycle Bin
                </div>
                <div className="text-[11px] text-slate-500">
                  Permanently removes already-deleted files sitting in Recycle Bin.
                </div>
              </div>
            </label>
          </div>

          {lastOptResult && (
            <div className="mt-4 p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs space-y-1.5">
              <div className="font-bold text-emerald-600 dark:text-emerald-400">
                Last Optimization Run ({formatDate(lastOptResult.executedAt)})
              </div>
              <ul className="space-y-1 text-slate-700 dark:text-slate-200">
                {lastOptResult.actionsCompleted.map((act, idx) => (
                  <li key={idx} className="flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                    <span>{act}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {/* Windows Power Plan Switcher */}
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <h2 className="font-bold text-slate-900 dark:text-white flex items-center gap-2 mb-1">
            <Power className="h-4 w-4 text-amber-500" /> Windows Power Plan
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
            Switch native OS power profile for peak CPU speed or battery efficiency.
          </p>
          {data.powerPlans && data.powerPlans.length > 0 ? (
            <div className="space-y-2">
              {data.powerPlans.map((plan) => (
                <button
                  key={plan.guid}
                  type="button"
                  disabled={plan.active || switchingPlan === plan.guid}
                  onClick={() => handleSwitchPowerPlan(plan.guid)}
                  className={`w-full flex items-center justify-between gap-2 p-3 rounded-xl border text-left transition ${
                    plan.active
                      ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/60 hover:border-emerald-500/40 text-slate-700 dark:text-slate-200'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{plan.name}</div>
                    <div className="text-[10px] font-mono text-slate-500 truncate">{plan.guid.slice(0, 18)}…</div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-md text-[10px] font-bold shrink-0 ${
                      plan.active
                        ? 'bg-emerald-500 text-white'
                        : 'bg-slate-200 dark:bg-navy-700 text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    {plan.active ? 'Active' : switchingPlan === plan.guid ? 'Applying...' : 'Activate'}
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Power plan profiles unavailable on this device or managed by Modern Standby.
            </p>
          )}
        </div>
      </div>

      {/* Before / After Actual Measurement Report */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div>
            <h2 className="font-bold text-slate-900 dark:text-white">
              Before & After Measured Performance Comparison
            </h2>
            <p className="text-xs text-slate-500">
              Real OS measurements captured automatically during optimization or manually on demand.
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => captureSnapshot('before')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
            >
              <Camera className="h-3.5 w-3.5" /> Record Before
            </button>
            <button
              type="button"
              onClick={() => captureSnapshot('after')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-emerald-500/40 text-emerald-600 dark:text-emerald-400 text-xs font-semibold hover:bg-emerald-500/10"
            >
              <Gauge className="h-3.5 w-3.5" /> Record After
            </button>
          </div>
        </div>

        {(beforeSnap || afterSnap) ? (
          <>
            {diskDelta !== null && ramDelta !== null && (
              <div className="flex flex-wrap gap-2 mb-3 text-xs">
                <span className="px-2.5 py-1 rounded-lg bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 font-semibold">
                  Disk Space Change: {diskDelta >= 0 ? `+${formatBytes(diskDelta)}` : `-${formatBytes(Math.abs(diskDelta))}`}
                </span>
                <span className="px-2.5 py-1 rounded-lg bg-sky-500/15 text-sky-600 dark:text-sky-300 font-semibold">
                  RAM Freed: {ramDelta >= 0 ? `${formatBytes(ramDelta)}` : `-${formatBytes(Math.abs(ramDelta))}`}
                </span>
              </div>
            )}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              {(['before', 'after'] as const).map((k) => {
                const snap = k === 'before' ? beforeSnap : afterSnap;
                return (
                  <div
                    key={k}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700"
                  >
                    <div className="font-bold uppercase text-emerald-500 mb-2">
                      {k === 'before' ? 'Before Optimization' : 'After Optimization'}
                    </div>
                    {snap ? (
                      <div className="space-y-1 text-slate-600 dark:text-slate-300">
                        <div>Captured: {formatDate(snap.capturedAt)}</div>
                        <div>
                          CPU: {snap.cpuPercent.toFixed(1)}% • Processes: {snap.processCount}
                        </div>
                        <div>RAM Used: {formatBytes(snap.ramUsedBytes)}</div>
                        <div>Disk Free: {formatBytes(snap.diskAvailableBytes)}</div>
                        <div>Enabled Startup Apps: {snap.startupEnabledCount}</div>
                      </div>
                    ) : (
                      <div className="text-slate-500">Not captured yet.</div>
                    )}
                  </div>
                );
              })}
            </div>
          </>
        ) : (
          <p className="text-xs text-slate-500">
            Click <strong>Optimize System Now</strong> above to automatically record and compare Before vs After measurements.
          </p>
        )}
      </div>

      {/* Recommendations */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
        <h2 className="font-bold text-slate-900 dark:text-white mb-2">System Recommendations</h2>
        <ul className="space-y-1.5 text-sm text-slate-600 dark:text-slate-300">
          {data.recommendations.map((r, i) => (
            <li key={i}>• {r}</li>
          ))}
        </ul>
      </div>

      {/* Startup Apps & Top Processes */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h3 className="font-bold text-slate-900 dark:text-white">
              Startup Applications ({data.startupItems.length})
            </h3>
            {highImpactCount > 0 && (
              <button
                type="button"
                disabled={optimizingStartups}
                onClick={handleOptimizeStartups}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-600 dark:text-emerald-300 text-[11px] font-bold disabled:opacity-50"
              >
                <Sparkles className="h-3 w-3" />
                {optimizingStartups ? 'Optimizing...' : `Optimize ${highImpactCount} High-Impact`}
              </button>
            )}
          </div>
          {data.startupItems.length === 0 ? (
            <p className="text-xs text-slate-500">No user login startup items detected.</p>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto">
              {data.startupItems.map((item) => {
                const isGuarded = /network firewall/i.test(item.name) || item.location !== 'HKCU Run';
                return (
                  <div
                    key={item.id}
                    className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-sm text-slate-900 dark:text-white truncate">
                          {item.name}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                            item.impact === 'high'
                              ? 'bg-rose-500/15 text-rose-500'
                              : item.impact === 'medium'
                                ? 'bg-amber-500/15 text-amber-500'
                                : 'bg-emerald-500/15 text-emerald-500'
                          }`}
                        >
                          {item.impact}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 truncate">{item.location}</div>
                    </div>
                    {isGuarded ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-200/70 dark:bg-navy-700 text-[10px] font-semibold text-slate-500 shrink-0">
                        <Lock className="h-2.5 w-2.5" /> Protected
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => handleToggleStartup(item.id, item.enabled)}
                        className={`px-3 py-1.5 rounded-lg text-xs font-semibold shrink-0 ${
                          item.enabled
                            ? 'bg-emerald-500/15 text-emerald-500 hover:bg-amber-500/15 hover:text-amber-500'
                            : 'bg-slate-200 dark:bg-navy-700 text-slate-500 hover:bg-emerald-500/15 hover:text-emerald-500'
                        }`}
                      >
                        {item.enabled ? 'Enabled' : 'Disabled'}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="font-bold text-slate-900 dark:text-white">
              Top Processes ({filteredProcesses.length})
            </h3>
            <div className="flex items-center gap-1.5">
              <div className="relative">
                <Search className="h-3 w-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={procSearch}
                  onChange={(e) => setProcSearch(e.target.value)}
                  placeholder="Filter..."
                  className="pl-7 pr-2 py-1 rounded-lg border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 text-[11px] w-28"
                />
              </div>
              <button
                type="button"
                onClick={() => setProcSort((s) => (s === 'ram' ? 'cpu' : 'ram'))}
                className="px-2 py-1 rounded-lg border border-slate-300 dark:border-navy-600 text-[10px] font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
              >
                Sort: {procSort === 'ram' ? 'RAM' : 'CPU'}
              </button>
            </div>
          </div>
          <div className="overflow-x-auto max-h-80 overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-500 border-b border-slate-200 dark:border-navy-700">
                <tr>
                  <th className="py-2">Process</th>
                  <th className="py-2">PID</th>
                  <th className="py-2 text-right">CPU</th>
                  <th className="py-2 text-right">Memory</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-navy-800">
                {filteredProcesses.map((p) => {
                  const locked = isProtectedProcess(p.name, p.pid);
                  return (
                    <tr key={p.pid}>
                      <td className="py-2 font-medium text-slate-900 dark:text-slate-200 max-w-[140px] truncate">
                        {p.name}
                      </td>
                      <td className="py-2 font-mono text-slate-500">{p.pid}</td>
                      <td className="py-2 text-right font-mono">{p.cpuPercent.toFixed(1)}%</td>
                      <td className="py-2 text-right font-mono text-emerald-500">
                        {formatBytes(p.memoryBytes)}
                      </td>
                      <td className="py-2 text-right">
                        {locked ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-200/70 dark:bg-navy-800 text-[10px] text-slate-500">
                            <Lock className="h-2.5 w-2.5" /> System
                          </span>
                        ) : confirmKillPid === p.pid ? (
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={killingPid === p.pid}
                              onClick={() => handleTerminateProcess(p.pid, p.name)}
                              className="px-2 py-0.5 rounded bg-rose-500 hover:bg-rose-600 text-white text-[10px] font-bold"
                            >
                              {killingPid === p.pid ? '...' : 'Confirm'}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmKillPid(null)}
                              className="px-1.5 py-0.5 rounded bg-slate-200 dark:bg-navy-700 text-[10px]"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmKillPid(p.pid)}
                            className="px-2 py-0.5 rounded bg-rose-500/10 hover:bg-rose-500/20 text-rose-500 text-[10px] font-semibold"
                          >
                            End Task
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
