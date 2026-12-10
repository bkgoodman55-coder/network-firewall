import React, { useEffect, useState } from 'react';
import { Activity, Globe, Lock, RefreshCw, ShieldAlert, ShieldCheck, Wifi } from 'lucide-react';
import type { FirewallOverview } from '@/types';
import { api } from '@/lib/ipc';

export const FirewallView: React.FC = () => {
  const [fw, setFw] = useState<FirewallOverview | null>(null);
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [confirmEnable, setConfirmEnable] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      setFw(await api.getFirewallOverview());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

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
          <div className="flex gap-2.5">
            {!fw.overallEnabled && (
              <button
                type="button"
                onClick={() => setConfirmEnable(true)}
                className="px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold"
              >
                Enable Native Firewall
              </button>
            )}
            <button
              type="button"
              onClick={load}
              disabled={loading}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium"
            >
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> Refresh
            </button>
          </div>
        </div>

        {msg && (
          <div className="mt-4 rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
            {msg}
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

      {/* Network Configuration & Wi-Fi */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Globe className="h-4 w-4 text-emerald-500" /> Local IP Address
          </div>
          <div className="font-mono font-bold text-lg mt-1">{fw.localIp}</div>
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
          <div className="font-bold text-sm mt-1 truncate">{fw.wifiSsid ?? 'Ethernet / N/A'}</div>
          <div className="text-xs text-slate-500 mt-0.5 flex items-center gap-1">
            <Lock className="h-3 w-3" /> {fw.wifiEncryption ?? 'Wired / Standard'}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-4">
          <div className="text-xs text-slate-500">DNS Servers</div>
          <div className="font-mono text-xs mt-1.5 space-y-0.5">
            {fw.dnsServers.length ? fw.dnsServers.slice(0, 3).map((d) => <div key={d}>{d}</div>) : 'Automatic (DHCP)'}
          </div>
        </div>
      </div>

      {/* 1-Click Malware-Blocking Secure DNS Shield */}
      <div className="glass-panel rounded-2xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h3 className="font-bold text-slate-900 dark:text-white">
            Malware-Blocking Secure DNS Shield
          </h3>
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

      {/* Active Connections & Rules */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <h3 className="font-bold text-slate-900 dark:text-white mb-3">
            Active Network Connections ({fw.activeConnections.length})
          </h3>
          <div className="max-h-64 overflow-y-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="text-slate-500 border-b border-slate-200 dark:border-navy-700">
                <tr>
                  <th className="py-1.5">Application</th>
                  <th className="py-1.5">Remote Endpoint</th>
                  <th className="py-1.5 text-right">Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-navy-800">
                {fw.activeConnections.map((c, i) => (
                  <tr key={i}>
                    <td className="py-1.5 font-sans font-semibold text-slate-800 dark:text-slate-200">
                      {c.processName || `PID ${c.pid ?? '—'}`}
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
                                true,
                              );
                              setMsg(res);
                              await load();
                            } catch (err) {
                              setMsg(String(err));
                            }
                          }}
                          className="px-2 py-1 rounded-md bg-red-500/15 hover:bg-red-500 hover:text-white text-red-500 text-[11px] font-semibold transition"
                        >
                          Block App
                        </button>
                      ) : (
                        <span className="text-[10px] text-slate-500">System</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5">
          <h3 className="font-bold text-slate-900 dark:text-white mb-3">
            Active Firewall Rules ({fw.rules.length})
          </h3>
          <div className="max-h-64 overflow-y-auto space-y-1.5 text-xs">
            {fw.rules.length === 0 ? (
              <p className="text-slate-500">System default policy active.</p>
            ) : (
              fw.rules.map((r, i) => (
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
