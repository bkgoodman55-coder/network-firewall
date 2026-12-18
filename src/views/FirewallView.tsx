import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  Ban,
  CheckCircle2,
  Globe,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import type { FirewallOverview } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate } from '@/lib/format';

const RISKY_PORTS = new Set([21, 23, 445, 1337, 3389, 4444, 5900, 6667, 31337]);

function getRemotePort(remoteAddress: string): number {
  const idx = remoteAddress.lastIndexOf(':');
  if (idx < 0) return 0;
  return Number(remoteAddress.slice(idx + 1)) || 0;
}

export const FirewallView: React.FC = () => {
  const [fw, setFw] = useState<FirewallOverview | null>(null);
  const [bw, setBw] = useState<{ downloadBytesPerSec: number; uploadBytesPerSec: number }>({
    downloadBytesPerSec: 0,
    uploadBytesPerSec: 0,
  });
  const [loading, setLoading] = useState(false);
  const [liveMode, setLiveMode] = useState(false);
  const [connSearch, setConnSearch] = useState('');
  const [ruleSearch, setRuleSearch] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [confirmEnable, setConfirmEnable] = useState(false);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [overview, bandwidth] = await Promise.all([
        api.getFirewallOverview(),
        api.getNetworkBandwidth(),
      ]);
      setFw(overview);
      setBw(bandwidth);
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

  const handleEnableFirewall = async () => {
    setConfirmEnable(false);
    try {
      const res = await api.enableNativeFirewall();
      setMsg(res);
      await load();
    } catch (err) {
      setMsg(String(err));
    }
  };

  if (!fw) return <div className="p-8 text-slate-400">Loading firewall & network telemetry...</div>;

  const activeDnsProvider = fw.dnsServers.includes('1.1.1.2')
    ? 'Cloudflare Security (1.1.1.2)'
    : fw.dnsServers.includes('9.9.9.9')
      ? 'Quad9 Threat-Block (9.9.9.9)'
      : 'Automatic / ISP DNS';

  const filteredConns = fw.activeConnections.filter((c) => {
    const q = connSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      (c.processName || '').toLowerCase().includes(q) ||
      c.remoteAddress.toLowerCase().includes(q) ||
      c.localAddress.toLowerCase().includes(q)
    );
  });

  const filteredRules = fw.rules.filter((r) => {
    const q = ruleSearch.trim().toLowerCase();
    if (!q) return true;
    return r.name.toLowerCase().includes(q) || r.direction.toLowerCase().includes(q) || r.action.toLowerCase().includes(q);
  });

  const blockedApps = fw.blockedApps || [];

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={`p-3.5 rounded-2xl ${
                fw.overallEnabled
                  ? 'bg-emerald-500/15 text-emerald-500'
                  : 'bg-red-500/15 text-red-500'
              }`}
            >
              {fw.overallEnabled ? <ShieldCheck className="h-8 w-8" /> : <ShieldAlert className="h-8 w-8" />}
            </div>
            <div>
              <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
                {fw.nativeFirewallName}
              </h1>
              <p className="text-sm text-slate-500 dark:text-slate-400">
                Status:{' '}
                <strong className={fw.overallEnabled ? 'text-emerald-500' : 'text-red-500'}>
                  {fw.overallEnabled ? 'Active & Protecting All Profiles' : 'Attention Required'}
                </strong>
              </p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setLiveMode((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border text-xs font-semibold transition ${
                liveMode
                  ? 'border-emerald-500 bg-emerald-500/15 text-emerald-500'
                  : 'border-slate-300 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-800'
              }`}
            >
              <Activity className={`h-3.5 w-3.5 ${liveMode ? 'animate-pulse' : ''}`} />
              {liveMode ? 'Live 3s: ON' : 'Live 3s: OFF'}
            </button>
            {!fw.overallEnabled && (
              <button
                type="button"
                onClick={() => setConfirmEnable(true)}
                className="px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold"
              >
                Enable Native Firewall
              </button>
            )}
            <button
              type="button"
              onClick={() => load()}
              disabled={loading}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-medium"
            >
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> Refresh
            </button>
          </div>
        </div>

        {msg && (
          <div className="mt-4 rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{msg}</span>
          </div>
        )}

        {/* Firewall Profiles */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-6">
          {fw.profiles.map((p) => (
            <div
              key={p.name}
              className="p-4 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/60"
            >
              <div className="flex items-center justify-between">
                <span className="font-bold text-slate-900 dark:text-white">{p.name} Profile</span>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                    p.enabled ? 'bg-emerald-500/15 text-emerald-500' : 'bg-red-500/15 text-red-500'
                  }`}
                >
                  {p.enabled ? 'Enabled' : 'Disabled'}
                </span>
              </div>
              <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                Inbound: <strong>{p.inboundAction}</strong> • Outbound: <strong>{p.outboundAction}</strong>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Network Configuration, Wi-Fi, DNS & Live Bandwidth */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Globe className="h-4 w-4 text-emerald-500" /> Local IP Address
          </div>
          <div className="font-mono font-bold text-lg mt-1">{fw.localIp}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">{fw.interfaces.length} active interface(s)</div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Activity className="h-4 w-4 text-sky-500" /> Default Gateway
          </div>
          <div className="font-mono font-bold text-lg mt-1">{fw.defaultGateway}</div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Wifi className="h-4 w-4 text-teal-500" /> Wi-Fi Network
          </div>
          <div className="font-bold text-sm mt-1 truncate">{fw.wifiSsid ?? 'Ethernet / Wired'}</div>
          <div className="text-xs text-slate-500 mt-0.5 flex items-center gap-1 truncate">
            <Lock className="h-3 w-3 shrink-0" /> {fw.wifiEncryption ?? 'Wired / Standard'}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="text-xs text-slate-500">DNS Servers</div>
          <div className="font-mono text-xs mt-1.5 space-y-0.5">
            {fw.dnsServers.length ? fw.dnsServers.slice(0, 3).map((d) => <div key={d}>{d}</div>) : 'Automatic (DHCP)'}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <ArrowDownUp className="h-4 w-4 text-indigo-400" /> Live Throughput
          </div>
          <div className="font-mono text-xs mt-1.5 space-y-0.5">
            <div className="text-emerald-500 font-semibold">↓ {formatBytes(bw.downloadBytesPerSec)}/s</div>
            <div className="text-sky-500 font-semibold">↑ {formatBytes(bw.uploadBytesPerSec)}/s</div>
          </div>
        </div>
      </div>

      {/* 1-Click Malware-Blocking Secure DNS Shield */}
      <div className="glass-panel rounded-2xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-bold text-slate-900 dark:text-white">
              Malware-Blocking Secure DNS Shield
            </h3>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-500">
              Active: {activeDnsProvider}
            </span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Block phishing, command-and-control, and known malicious domains at the DNS layer with 1 click.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={async () => {
              const res = await api.applySecureDns('cloudflare');
              setMsg(res);
              await load();
            }}
            className="px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
          >
            Cloudflare Security (1.1.1.2)
          </button>
          <button
            type="button"
            onClick={async () => {
              const res = await api.applySecureDns('quad9');
              setMsg(res);
              await load();
            }}
            className="px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-800 text-xs font-semibold"
          >
            Quad9 Threat-Block (9.9.9.9)
          </button>
          <button
            type="button"
            onClick={async () => {
              const res = await api.applySecureDns('dhcp');
              setMsg(res);
              await load();
            }}
            className="px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs text-slate-500 hover:text-slate-800 dark:hover:text-white"
          >
            Restore Automatic DHCP
          </button>
        </div>
      </div>

      {/* Blocked Apps Manager (1-Click Unblock) */}
      {blockedApps.length > 0 && (
        <div className="rounded-2xl border border-red-500/30 bg-red-500/5 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-red-500 flex items-center gap-2 text-sm">
              <Ban className="h-4 w-4" /> Blocked Applications ({blockedApps.length})
            </h3>
            <span className="text-xs text-slate-500">Outbound network access blocked via Windows Firewall</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {blockedApps.map((app) => (
              <div
                key={app.processName}
                className="flex items-center justify-between gap-3 p-3 rounded-xl bg-white dark:bg-navy-900 border border-red-500/20 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-bold text-slate-900 dark:text-white truncate">{app.processName}</div>
                  <div className="text-[10px] font-mono text-slate-500 truncate">{app.processPath}</div>
                  <div className="text-[10px] text-slate-400">Blocked: {formatDate(app.blockedAt)}</div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    const res = await api.blockAppFirewall(app.processName, app.processPath, false);
                    setMsg(res);
                    await load();
                  }}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-semibold shrink-0"
                >
                  Unblock
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Active Connections & Rules */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="font-bold text-slate-900 dark:text-white">
              Active Connections ({filteredConns.length})
            </h3>
            <div className="relative">
              <Search className="h-3 w-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={connSearch}
                onChange={(e) => setConnSearch(e.target.value)}
                placeholder="Search app or IP..."
                className="pl-7 pr-2.5 py-1 rounded-lg border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 text-xs w-40"
              />
            </div>
          </div>
          <div className="max-h-72 overflow-y-auto">
            {filteredConns.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No matching active connections.</p>
            ) : (
              <table className="w-full text-xs text-left font-mono">
                <thead className="text-slate-500 border-b border-slate-200 dark:border-navy-700">
                  <tr>
                    <th className="py-1.5">Application</th>
                    <th className="py-1.5">Remote Endpoint</th>
                    <th className="py-1.5 text-right">Control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-navy-800">
                  {filteredConns.map((c, i) => {
                    const rPort = getRemotePort(c.remoteAddress);
                    const isRisky = RISKY_PORTS.has(rPort);
                    const alreadyBlocked = blockedApps.some((b) => b.processName === c.processName);
                    return (
                      <tr key={i}>
                        <td className="py-1.5 font-sans font-semibold text-slate-800 dark:text-slate-200">
                          <div className="flex items-center gap-1.5">
                            <span>{c.processName || `PID ${c.pid ?? '—'}`}</span>
                            {isRisky && (
                              <span
                                className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-500 text-[9px] font-bold"
                                title={`Sensitive remote port :${rPort}`}
                              >
                                <AlertTriangle className="h-2.5 w-2.5" /> Port {rPort}
                              </span>
                            )}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500">{c.localAddress}</div>
                        </td>
                        <td className="py-1.5 text-emerald-500">{c.remoteAddress}</td>
                        <td className="py-1.5 text-right font-sans">
                          {c.processPath ? (
                            <button
                              type="button"
                              onClick={async () => {
                                try {
                                  const res = await api.blockAppFirewall(
                                    c.processName || 'App',
                                    c.processPath || '',
                                    !alreadyBlocked,
                                  );
                                  setMsg(res);
                                  await load();
                                } catch (err) {
                                  setMsg(String(err));
                                }
                              }}
                              className={`px-2 py-1 rounded-md text-[11px] font-semibold transition ${
                                alreadyBlocked
                                  ? 'bg-emerald-500/15 hover:bg-emerald-500 hover:text-white text-emerald-500'
                                  : 'bg-red-500/15 hover:bg-red-500 hover:text-white text-red-500'
                              }`}
                            >
                              {alreadyBlocked ? 'Unblock' : 'Block App'}
                            </button>
                          ) : (
                            <span className="text-[10px] text-slate-500">System</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="font-bold text-slate-900 dark:text-white">
              Active Firewall Rules ({filteredRules.length})
            </h3>
            <div className="relative">
              <Search className="h-3 w-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={ruleSearch}
                onChange={(e) => setRuleSearch(e.target.value)}
                placeholder="Filter rules..."
                className="pl-7 pr-2.5 py-1 rounded-lg border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 text-xs w-36"
              />
            </div>
          </div>
          <div className="max-h-72 overflow-y-auto space-y-1.5 text-xs">
            {filteredRules.length === 0 ? (
              <p className="text-slate-500">System default policy active.</p>
            ) : (
              filteredRules.map((r, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-50 dark:bg-navy-800/60"
                >
                  <span className="truncate pr-2 font-medium">{r.name}</span>
                  <span className="shrink-0 text-slate-500">
                    {r.direction} • <strong>{r.action}</strong>
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {confirmEnable && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
            <h3 className="font-bold text-lg">Confirm Firewall Activation</h3>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Enable {fw.nativeFirewallName} across all network profiles? Administrator privileges may be required.
            </p>
            <div className="flex justify-end gap-3">
              <button
                type="button"
                onClick={() => setConfirmEnable(false)}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-sm"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleEnableFirewall}
                className="px-4 py-2 rounded-xl bg-emerald-500 text-white text-sm font-semibold"
              >
                Enable Firewall
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
