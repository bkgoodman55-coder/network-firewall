import React, { useEffect, useState } from 'react';
import { Battery, Camera, Cpu, Gauge, HardDrive, MemoryStick, RefreshCw } from 'lucide-react';
import type { PerformanceOverview } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate, formatUptime } from '@/lib/format';

export const PerformanceView: React.FC = () => {
  const [data, setData] = useState<PerformanceOverview | null>(null);
  const [loading, setLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      setData(await api.getPerformanceOverview());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const captureSnapshot = async (kind: 'before' | 'after') => {
    await api.capturePerformanceSnapshot(kind);
    setStatusMsg(`Captured actual "${kind}" performance baseline snapshot.`);
    await load();
  };

  const handleToggleStartup = async (id: string, currentlyEnabled: boolean) => {
    try {
      const msg = await api.toggleStartupItem(id, !currentlyEnabled);
      setStatusMsg(msg);
      await load();
    } catch (err) {
      setStatusMsg(String(err));
    }
  };

  if (!data) {
    return <div className="p-8 text-slate-400">Measuring real-time system performance...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Performance Optimization
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Real-time CPU, RAM, storage, startup, and process diagnostics based on actual OS measurements.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => captureSnapshot('before')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
          >
            <Camera className="h-3.5 w-3.5" /> Record "Before" Snapshot
          </button>
          <button
            type="button"
            onClick={() => captureSnapshot('after')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-semibold"
          >
            <Gauge className="h-3.5 w-3.5" /> Record "After" Snapshot
          </button>
          <button
            type="button"
            onClick={load}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-medium"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
          {statusMsg}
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
          <div className="text-xs text-slate-500 mt-1">{data.battery.status}</div>
        </div>
      </div>

      {/* Before / After Actual Measurement Report */}
      {(data.lastBeforeSnapshot || data.lastAfterSnapshot) && (
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <h2 className="font-bold text-slate-900 dark:text-white mb-3">
            Before & After Measured Performance Comparison
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            {(['before', 'after'] as const).map((k) => {
              const snap = k === 'before' ? data.lastBeforeSnapshot : data.lastAfterSnapshot;
              return (
                <div key={k} className="p-4 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700">
                  <div className="font-bold uppercase text-emerald-500 mb-2">
                    {k === 'before' ? 'Before Optimization' : 'After Optimization'}
                  </div>
                  {snap ? (
                    <div className="space-y-1 text-slate-600 dark:text-slate-300">
                      <div>Captured: {formatDate(snap.capturedAt)}</div>
                      <div>CPU: {snap.cpuPercent.toFixed(1)}% • Processes: {snap.processCount}</div>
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
        </div>
      )}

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
          <h3 className="font-bold text-slate-900 dark:text-white mb-3">
            Startup Applications ({data.startupItems.length})
          </h3>
          {data.startupItems.length === 0 ? (
            <p className="text-xs text-slate-500">No user login startup items detected.</p>
          ) : (
            <div className="space-y-2 max-h-72 overflow-y-auto">
              {data.startupItems.map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-sm text-slate-900 dark:text-white truncate">
                      {item.name}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 truncate">{item.location}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleToggleStartup(item.id, item.enabled)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold shrink-0 ${
                      item.enabled
                        ? 'bg-emerald-500/15 text-emerald-500 hover:bg-amber-500/15 hover:text-amber-500'
                        : 'bg-slate-200 dark:bg-navy-700 text-slate-500'
                    }`}
                  >
                    {item.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <h3 className="font-bold text-slate-900 dark:text-white mb-3">
            Top Resource-Using Processes
          </h3>
          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-500 border-b border-slate-200 dark:border-navy-700">
                <tr>
                  <th className="py-2">Process</th>
                  <th className="py-2">PID</th>
                  <th className="py-2 text-right">CPU</th>
                  <th className="py-2 text-right">Memory</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-navy-800">
                {data.topProcesses.map((p) => (
                  <tr key={p.pid}>
                    <td className="py-2 font-medium text-slate-900 dark:text-slate-200">{p.name}</td>
                    <td className="py-2 font-mono text-slate-500">{p.pid}</td>
                    <td className="py-2 text-right font-mono">{p.cpuPercent.toFixed(1)}%</td>
                    <td className="py-2 text-right font-mono text-emerald-500">
                      {formatBytes(p.memoryBytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
