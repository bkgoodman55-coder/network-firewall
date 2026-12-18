import React, { useEffect, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Award,
  CheckCircle2,
  Cpu,
  FileText,
  Gauge,
  HardDrive,
  Lock,
  MemoryStick,
  Network,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Usb,
} from 'lucide-react';
import type { NavSection, SystemOverview } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate, formatSpeed, formatUptime } from '@/lib/format';
import { CircularGauge } from '@/components/CircularGauge';
import { Sparkline } from '@/components/Sparkline';

interface DashboardViewProps {
  overview: SystemOverview | null;
  loading: boolean;
  cpuHistory?: number[];
  ramHistory?: number[];
  onRefresh: () => void;
  onNavigate: (section: NavSection) => void;
  onQuickAction: (action: 'smart' | 'quick' | 'full') => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  overview,
  loading,
  cpuHistory = [],
  ramHistory = [],
  onRefresh,
  onNavigate,
  onQuickAction,
}) => {
  const [usbDrives, setUsbDrives] = useState<
    { mountPoint: string; label: string; totalBytes: number; freeBytes: number }[]
  >([]);
  const [topMemApps, setTopMemApps] = useState<{ pid: number; name: string; memoryBytes: number }[]>([]);
  const [netBw, setNetBw] = useState({
    downloadBytesPerSec: 0,
    uploadBytesPerSec: 0,
    sessionDownloadBytes: 0,
    sessionUploadBytes: 0,
  });
  const [dlHistory, setDlHistory] = useState<number[]>([]);
  const [ulHistory, setUlHistory] = useState<number[]>([]);

  useEffect(() => {
    api.getRemovableDrives().then(setUsbDrives).catch(() => {});
    api.getTopMemoryApps().then(setTopMemApps).catch(() => {});
  }, [overview?.ramUsagePercent]);

  useEffect(() => {
    const poll = () => {
      api
        .getNetworkBandwidth()
        .then((bw) => {
          setNetBw(bw);
          setDlHistory((p) => [...p.slice(-19), bw.downloadBytesPerSec]);
          setUlHistory((p) => [...p.slice(-19), bw.uploadBytesPerSec]);
        })
        .catch(() => {});
    };
    poll();
    const t = setInterval(poll, 2500);
    return () => clearInterval(t);
  }, []);

  if (!overview) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400">
        Initializing security telemetry...
      </div>
    );
  }

  const isProtected = overview.securityStatus === 'protected';
  const statusBadge = isProtected
    ? {
        bg: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-600 dark:text-emerald-300',
        title: 'Enterprise Endpoint Protection Active',
        sub: 'Real-time file shield, Windows Defender Firewall, ransomware heuristics, and LAN monitoring are active.',
      }
    : overview.securityStatus === 'attention'
    ? {
        bg: 'bg-amber-500/15 border-amber-500/40 text-amber-600 dark:text-amber-300',
        title: 'Security Attention Recommended',
        sub: 'One or more security shields or maintenance checks need your review.',
      }
    : {
        bg: 'bg-red-500/15 border-red-500/40 text-red-600 dark:text-red-400',
        title: 'Immediate Security Action Required',
        sub: 'Critical firewall or endpoint shields are disabled. Run Smart Scan to restore protection.',
      };

  const shields = [
    {
      label: 'Real-Time File Shield',
      active: overview.realtimeProtectionEnabled,
      detail: overview.realtimeProtectionEnabled ? 'Watching Downloads & Desktop' : 'Paused',
      icon: ShieldCheck,
      route: 'antivirus' as NavSection,
    },
    {
      label: 'Network Firewall',
      active: overview.firewallEnabled,
      detail: overview.firewallStatusLabel,
      icon: Activity,
      route: 'firewall' as NavSection,
    },
    {
      label: 'Ransomware Guard',
      active: overview.realtimeProtectionEnabled,
      detail: 'Shadow-copy & script heuristics',
      icon: Lock,
      route: 'antivirus' as NavSection,
    },
    {
      label: 'LAN Intrusion Monitor',
      active: true,
      detail: `${overview.connectedDevicesCount} active / ${overview.totalDevicesCount} known`,
      icon: Radar,
      route: 'devices' as NavSection,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Automatic USB Removable Drive Guard Banner */}
      {usbDrives.length > 0 && (
        <div className="glass-panel rounded-2xl p-4 border-amber-500/40 bg-amber-500/10 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-amber-500/20 text-amber-500">
              <Usb className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold text-slate-900 dark:text-white">
                USB Drive Detected: {usbDrives.map((u) => `${u.label} (${u.mountPoint})`).join(', ')}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Scan removable media before opening files to prevent USB-borne malware.
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('antivirus')}
            className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-600 text-navy-950 font-bold text-xs"
          >
            Scan USB Drive Now
          </button>
        </div>
      )}

      {/* Premium Flagship Cybersecurity Command Hero */}
      <div className="hero-command-card cyber-grid-bg">
        <div className="pointer-events-none absolute -top-24 -right-24 h-72 w-72 rounded-full bg-emerald-500/15 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 left-1/3 h-56 w-56 rounded-full bg-cyan-500/10 blur-3xl" />

        <div className="relative flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex items-center gap-6">
            <div className="relative">
              <CircularGauge
                percent={overview.securityScore}
                size={138}
                strokeWidth={11}
                label={`${overview.securityScore}`}
                sublabel="Trust Score"
                colorClass={
                  isProtected
                    ? 'text-emerald-500'
                    : overview.securityStatus === 'attention'
                    ? 'text-amber-500'
                    : 'text-red-500'
                }
              />
              {isProtected && (
                <span className="absolute top-1 right-1 flex h-3.5 w-3.5">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-emerald-500" />
                </span>
              )}
            </div>
            <div>
              <div
                className={`inline-flex items-center gap-2 px-3 py-1 rounded-full border text-xs font-bold tracking-wide mb-2 ${statusBadge.bg}`}
              >
                {isProtected ? <ShieldCheck className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
                {overview.securityStatus.toUpperCase()} • LIVE TELEMETRY
              </div>
              <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">
                {statusBadge.title}
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400 mt-1 max-w-xl">
                {statusBadge.sub}
              </p>
              <div className="flex flex-wrap gap-x-5 gap-y-1 mt-3 text-xs text-slate-500 dark:text-slate-400">
                <span>
                  <strong className="text-slate-700 dark:text-slate-200">Endpoint:</strong> {overview.hostname}
                </span>
                <span>
                  <strong className="text-slate-700 dark:text-slate-200">OS:</strong> {overview.osVersion} ({overview.arch})
                </span>
                <span>
                  <strong className="text-slate-700 dark:text-slate-200">Uptime:</strong> {formatUptime(overview.uptimeSeconds)}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() => onQuickAction('smart')}
              className="btn-accent inline-flex items-center gap-2 px-6 py-3 rounded-xl font-bold text-sm transition"
            >
              <Sparkles className="h-4 w-4" /> Run Smart Scan
            </button>
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="inline-flex items-center gap-2 px-4 py-3 rounded-xl border border-slate-300 dark:border-navy-600 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-navy-800 text-sm font-semibold"
            >
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> Refresh
            </button>
          </div>
        </div>

        {/* 4 Live Security Shield Status Cards */}
        <div className="relative grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mt-6 pt-5 border-t border-slate-200/80 dark:border-navy-700/80">
          {shields.map((s) => {
            const Icon = s.icon;
            return (
              <button
                key={s.label}
                type="button"
                onClick={() => onNavigate(s.route)}
                className="text-left p-3.5 rounded-xl border border-slate-200/90 dark:border-navy-700/90 bg-white/80 dark:bg-navy-850/80 hover:border-emerald-500/50 transition flex items-center gap-3"
              >
                <div
                  className={`p-2 rounded-lg ${
                    s.active
                      ? 'bg-emerald-500/15 text-emerald-500'
                      : 'bg-red-500/15 text-red-500'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold text-slate-900 dark:text-white truncate">
                    {s.label}
                  </div>
                  <div
                    className={`text-[11px] font-medium truncate ${
                      s.active ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-500'
                    }`}
                  >
                    {s.detail}
                  </div>
                </div>
              </button>
            );
          })}
        </div>

        {/* Prominent Action Bar */}
        <div className="relative grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 mt-4">
          <button
            type="button"
            onClick={() => onQuickAction('quick')}
            className="flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl bg-slate-100 dark:bg-navy-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-xs font-semibold transition"
          >
            <ShieldCheck className="h-4 w-4" /> Quick Scan
          </button>
          <button
            type="button"
            onClick={() => onQuickAction('full')}
            className="flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl bg-slate-100 dark:bg-navy-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-xs font-semibold transition"
          >
            <ShieldAlert className="h-4 w-4" /> Full System Scan
          </button>
          <button
            type="button"
            onClick={() => onNavigate('cleanup')}
            className="flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl bg-slate-100 dark:bg-navy-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-xs font-semibold transition"
          >
            <Trash2 className="h-4 w-4" /> Clean Now
          </button>
          <button
            type="button"
            onClick={() => onNavigate('performance')}
            className="flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl bg-slate-100 dark:bg-navy-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-xs font-semibold transition"
          >
            <Gauge className="h-4 w-4" /> Optimize Now
          </button>
          <button
            type="button"
            onClick={() => onNavigate('devices')}
            className="flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl bg-slate-100 dark:bg-navy-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-xs font-semibold transition"
          >
            <Network className="h-4 w-4" /> Network Devices
          </button>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl bg-slate-100 dark:bg-navy-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-xs font-semibold transition"
          >
            <FileText className="h-4 w-4" /> Security Report
          </button>
        </div>
      </div>

      {/* Live System Telemetry Cards with Real-Time Sparklines */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="glass-panel rounded-2xl p-5">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <span className="font-bold">CPU Utilization</span>
            <Cpu className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <div className="text-3xl font-extrabold text-slate-900 dark:text-white font-mono">
              {overview.cpuUsagePercent.toFixed(1)}%
            </div>
            <span className="text-xs text-slate-500">{overview.cpuCores} cores</span>
          </div>
          <div className="mt-2">
            <Sparkline data={cpuHistory.length ? cpuHistory : [overview.cpuUsagePercent]} color="#10B981" />
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <span className="font-bold">Memory (RAM)</span>
            <MemoryStick className="h-4 w-4 text-sky-500" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <div className="text-3xl font-extrabold text-slate-900 dark:text-white font-mono">
              {overview.ramUsagePercent.toFixed(1)}%
            </div>
            <span className="text-xs text-slate-500">
              {formatBytes(overview.ramUsedBytes)} / {formatBytes(overview.ramTotalBytes)}
            </span>
          </div>
          <div className="mt-2">
            <Sparkline data={ramHistory.length ? ramHistory : [overview.ramUsagePercent]} color="#0EA5E9" />
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <span className="font-bold">Available Storage</span>
              <HardDrive className="h-4 w-4 text-teal-500" />
            </div>
            <div className="mt-1.5 text-3xl font-extrabold text-slate-900 dark:text-white font-mono">
              {overview.storageTotalBytes > 0 ? formatBytes(overview.storageAvailableBytes) : 'Detecting...'}
            </div>
          </div>
          <div>
            <div className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-800 mt-3 overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-teal-500 to-emerald-400 rounded-full transition-all duration-500"
                style={{
                  width: `${
                    overview.storageTotalBytes > 0
                      ? Math.min(
                          100,
                          ((overview.storageTotalBytes - overview.storageAvailableBytes) /
                            overview.storageTotalBytes) *
                            100,
                        )
                      : 0
                  }%`,
                }}
              />
            </div>
            <div className="mt-2 flex justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>{overview.disks.length} local drive(s)</span>
              <span>Total: {overview.storageTotalBytes > 0 ? formatBytes(overview.storageTotalBytes) : '—'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Live Internet Speed & Bandwidth Monitor */}
      <div className="glass-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <Activity className="h-4 w-4 text-emerald-500" />
            <span>Live Network Speed & Bandwidth Monitor</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
            Session Total: ↓ {formatBytes(netBw.sessionDownloadBytes)} • ↑ {formatBytes(netBw.sessionUploadBytes)}
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div className="rounded-xl p-3.5 bg-slate-50 dark:bg-navy-800/60 border border-slate-200/80 dark:border-navy-700/80">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                <ArrowDown className="h-3.5 w-3.5" /> Download Speed
              </span>
              <span className="text-lg font-extrabold font-mono text-slate-900 dark:text-white">
                {formatSpeed(netBw.downloadBytesPerSec)}
              </span>
            </div>
            <div className="mt-2">
              <Sparkline
                data={dlHistory.length ? dlHistory : [0, 0]}
                color="#10B981"
                height={36}
                autoScale
              />
            </div>
          </div>

          <div className="rounded-xl p-3.5 bg-slate-50 dark:bg-navy-800/60 border border-slate-200/80 dark:border-navy-700/80">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-600 dark:text-sky-400">
                <ArrowUp className="h-3.5 w-3.5" /> Upload Speed
              </span>
              <span className="text-lg font-extrabold font-mono text-slate-900 dark:text-white">
                {formatSpeed(netBw.uploadBytesPerSec)}
              </span>
            </div>
            <div className="mt-2">
              <Sparkline
                data={ulHistory.length ? ulHistory : [0, 0]}
                color="#0EA5E9"
                height={36}
                autoScale
              />
            </div>
          </div>
        </div>
      </div>

      {/* Smart Memory Pressure Advisor (activates when RAM >= 78%) */}
      {overview.ramUsagePercent >= 78 && (
        <div className="glass-panel rounded-2xl p-5 border-amber-500/35 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <MemoryStick className="h-4 w-4 text-amber-500" />
              <span className="text-sm font-bold text-slate-900 dark:text-white">
                Smart Memory Pressure Advisor — RAM at {overview.ramUsagePercent.toFixed(1)}%
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {topMemApps.length > 0
                ? `Top memory consumers right now: ${topMemApps
                    .map((a) => `${a.name} (${formatBytes(a.memoryBytes)})`)
                    .join(' • ')}`
                : 'Memory usage is elevated. Review startup apps or close unused tabs to keep Windows responsive.'}
            </p>
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('performance')}
              className="px-3.5 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 text-amber-600 dark:text-amber-300 text-xs font-bold"
            >
              Inspect Processes & Startup
            </button>
            <button
              type="button"
              onClick={() => onNavigate('cleanup')}
              className="px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
            >
              Run Safe Cleanup
            </button>
          </div>
        </div>
      )}

      {/* Security & Maintenance Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-emerald-500/15 text-emerald-500">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-bold uppercase text-slate-500">Antivirus Engine</div>
              <div className="text-sm font-bold text-slate-900 dark:text-white">
                {overview.antivirusStatus}
              </div>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Last scan: {formatDate(overview.lastScanDate)}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-sky-500/15 text-sky-500">
              <Trash2 className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-bold uppercase text-slate-500">System Cleanup</div>
              <div className="text-sm font-bold text-slate-900 dark:text-white">
                {overview.lastCleanupDate ? 'Optimized' : 'Ready to Clean'}
              </div>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Last recovered: {formatBytes(overview.lastCleanupRecoveredBytes)}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-teal-500/15 text-teal-500">
              <CheckCircle2 className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-bold uppercase text-slate-500">OS Security Updates</div>
              <div className="text-sm font-bold text-slate-900 dark:text-white">
                {overview.pendingUpdatesCount === 0 ? 'Current' : `${overview.pendingUpdatesCount} Pending`}
              </div>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            {overview.securityUpdatesStatus}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-indigo-500/15 text-indigo-400">
              <Award className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-bold uppercase text-slate-500">Protection Plan</div>
              <div className="text-sm font-bold text-slate-900 dark:text-white">
                {overview.licensePlan}
              </div>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Status:{' '}
            <span className="capitalize font-semibold text-emerald-500">
              {overview.licenseStatus}
            </span>
          </p>
        </div>
      </div>
    </div>
  );
};
