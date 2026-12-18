import React, { useEffect, useState } from 'react';
import { Activity, Edit2, Plus, Radar, RefreshCw, Search, ShieldCheck, Trash2 } from 'lucide-react';
import type { ManualDeviceInput, NetworkDevice, NetworkTopologySummary } from '@/types';
import { api } from '@/lib/ipc';
import {
  CONNECTION_STATUS_LABELS,
  DEVICE_CATEGORY_LABELS,
  PROTECTION_STATUS_LABELS,
  formatDate,
} from '@/lib/format';
import { DeviceIcon, NetworkTopologyCanvas } from '@/components/NetworkTopologyCanvas';
import { AddDeviceModal } from '@/components/AddDeviceModal';

export const NetworkDevicesView: React.FC = () => {
  const [topology, setTopology] = useState<NetworkTopologySummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<'all' | 'auto' | 'manual' | 'connected'>('all');
  const [selectedDevice, setSelectedDevice] = useState<NetworkDevice | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingDevice, setEditingDevice] = useState<NetworkDevice | null>(null);
  const [diagBusyIp, setDiagBusyIp] = useState<string | null>(null);
  const [diagBanner, setDiagBanner] = useState<{ title: string; detail: string; risky?: boolean } | null>(null);

  const handlePingDevice = async (dev: NetworkDevice) => {
    if (!dev.ipAddress) return;
    setDiagBusyIp(dev.ipAddress);
    try {
      const res = await api.pingNetworkDevice(dev.ipAddress);
      setDiagBanner({
        title: `Live Ping — ${dev.name} (${dev.ipAddress})`,
        detail: res.summary,
        risky: !res.reachable,
      });
    } catch (err) {
      setDiagBanner({ title: `Ping Error (${dev.ipAddress})`, detail: String(err), risky: true });
    } finally {
      setDiagBusyIp(null);
    }
  };

  const handlePortAudit = async (dev: NetworkDevice) => {
    if (!dev.ipAddress) return;
    setDiagBusyIp(dev.ipAddress);
    try {
      const res = await api.scanDevicePorts(dev.ipAddress);
      const summary =
        res.openPorts.length > 0
          ? `Open ports (${res.openPorts.length}/${res.scannedCount}): ${res.openPorts
              .map((p) => `${p.port}/${p.service}${p.risky ? ' [RISKY]' : ''}`)
              .join(', ')}`
          : `All ${res.scannedCount} audited service ports are closed / stealth (Good).`;
      setDiagBanner({
        title: `Port Security Audit — ${dev.name} (${dev.ipAddress})`,
        detail: summary,
        risky: res.riskyCount > 0,
      });
    } catch (err) {
      setDiagBanner({ title: `Port Audit Error (${dev.ipAddress})`, detail: String(err), risky: true });
    } finally {
      setDiagBusyIp(null);
    }
  };

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.discoverNetworkDevices();
      setTopology(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSaveManual = async (input: ManualDeviceInput) => {
    await api.saveManualDevice(input);
    await load();
  };

  const handleDelete = async (id: string) => {
    await api.deleteNetworkDevice(id);
    if (selectedDevice?.id === id) setSelectedDevice(null);
    await load();
  };

  const filteredDevices = (topology?.devices ?? []).filter((d) => {
    if (filterMode === 'auto' && d.isManual) return false;
    if (filterMode === 'manual' && !d.isManual) return false;
    if (filterMode === 'connected' && d.connectionStatus !== 'connected') return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        d.name.toLowerCase().includes(q) ||
        d.ipAddress.toLowerCase().includes(q) ||
        d.macAddress.toLowerCase().includes(q) ||
        d.manufacturer.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Connected Network Devices & Topology
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Automatic local network discovery (ARP / Gateway / Local Host) plus permanent manual device management.
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button
            type="button"
            onClick={() => {
              setEditingDevice(null);
              setModalOpen(true);
            }}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20"
          >
            <Plus className="h-4 w-4" /> Add Device
          </button>
          <button
            type="button"
            onClick={load}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> Refresh Discovery
          </button>
        </div>
      </div>

      {/* Summary Metrics */}
      {topology && (
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          {[
            { label: 'Total Registered', value: topology.totalRegistered, accent: 'text-slate-900 dark:text-white' },
            { label: 'Auto-Discovered', value: topology.autoDiscovered, accent: 'text-sky-500' },
            { label: 'Manual Devices', value: topology.manuallyRegistered, accent: 'text-indigo-400' },
            { label: 'Connected Now', value: topology.currentlyConnected, accent: 'text-emerald-500' },
            { label: 'Verified Protected', value: topology.verifiedProtected, accent: 'text-teal-500' },
            { label: 'Needs Verification', value: topology.requiringVerification, accent: 'text-amber-500' },
          ].map((m) => (
            <div
              key={m.label}
              className="rounded-xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-3.5"
            >
              <div className="text-[11px] font-semibold uppercase text-slate-500">{m.label}</div>
              <div className={`text-2xl font-bold mt-1 ${m.accent}`}>{m.value}</div>
            </div>
          ))}
        </div>
      )}

      {/* Live Ping / Port Audit Diagnostic Result */}
      {diagBanner && (
        <div
          className={`rounded-2xl border p-4 flex items-center justify-between gap-3 text-xs ${
            diagBanner.risky
              ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
              : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
          }`}
        >
          <div>
            <div className="font-bold text-sm">{diagBanner.title}</div>
            <div className="font-mono mt-0.5">{diagBanner.detail}</div>
          </div>
          <button
            type="button"
            onClick={() => setDiagBanner(null)}
            className="px-2.5 py-1 rounded-lg border border-current/30 text-[11px] font-semibold shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Interactive Network Topology Map */}
      {topology && (
        <NetworkTopologyCanvas
          routerName={topology.routerName}
          routerIp={topology.routerIp}
          devices={topology.devices}
          selectedId={selectedDevice?.id}
          onSelectDevice={setSelectedDevice}
        />
      )}

      {/* Device Directory & Search/Filter */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by device name, IP, MAC, or manufacturer..."
              className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 text-sm"
            />
          </div>
          <div className="flex gap-1.5 text-xs">
            {(['all', 'connected', 'auto', 'manual'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setFilterMode(mode)}
                className={`px-3 py-1.5 rounded-lg font-semibold capitalize ${
                  filterMode === mode
                    ? 'bg-emerald-500 text-white'
                    : 'bg-slate-100 dark:bg-navy-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                {mode}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-500 border-b border-slate-200 dark:border-navy-700">
              <tr>
                <th className="py-2.5 pr-3">Device</th>
                <th className="py-2.5 px-3">IP / MAC</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">Connection Status</th>
                <th className="py-2.5 px-3">Protection Status</th>
                <th className="py-2.5 pl-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-navy-800">
              {filteredDevices.map((dev) => {
                const isProtected = [
                  'protection_verified',
                  'protected_by_local_engine',
                  'router_protection_verified',
                  'demo_protected',
                ].includes(dev.protectionStatus);
                return (
                  <tr
                    key={dev.id}
                    className={`hover:bg-slate-50 dark:hover:bg-navy-800/50 ${
                      selectedDevice?.id === dev.id ? 'bg-emerald-500/5' : ''
                    }`}
                  >
                    <td className="py-3 pr-3">
                      <div className="flex items-center gap-3">
                        <div className="p-2 rounded-xl bg-slate-100 dark:bg-navy-800 text-emerald-500">
                          <DeviceIcon category={dev.category} />
                        </div>
                        <div>
                          <div className="font-semibold text-slate-900 dark:text-white">{dev.name}</div>
                          <div className="text-xs text-slate-500">
                            {DEVICE_CATEGORY_LABELS[dev.category]} • {dev.manufacturer || 'Unknown'}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs">
                      <div className="text-slate-800 dark:text-slate-200">{dev.ipAddress || '—'}</div>
                      <div className="text-slate-500">{dev.macAddress || '—'}</div>
                    </td>
                    <td className="py-3 px-3 text-xs">
                      <span
                        className={`px-2 py-0.5 rounded-full font-semibold ${
                          dev.isManual
                            ? 'bg-indigo-500/15 text-indigo-400'
                            : 'bg-sky-500/15 text-sky-400'
                        }`}
                      >
                        {dev.isManual ? 'Manual' : 'Auto'} ({dev.discoveryMethod})
                      </span>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {formatDate(dev.lastDetectedAt)}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-xs">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full font-semibold ${
                          dev.connectionStatus === 'connected'
                            ? 'bg-emerald-500/15 text-emerald-500'
                            : dev.connectionStatus === 'manually_registered'
                            ? 'bg-sky-500/15 text-sky-400'
                            : 'bg-slate-200 dark:bg-navy-700 text-slate-500'
                        }`}
                      >
                        <span
                          className={`h-2 w-2 rounded-full ${
                            dev.connectionStatus === 'connected' ? 'bg-emerald-500' : 'bg-slate-400'
                          }`}
                        />
                        {CONNECTION_STATUS_LABELS[dev.connectionStatus]}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-xs">
                      <div className="flex items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full font-semibold ${
                            isProtected
                              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                              : 'bg-amber-500/15 text-amber-500'
                          }`}
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          {PROTECTION_STATUS_LABELS[dev.protectionStatus]}
                        </span>
                        {!isProtected && (
                          <button
                            type="button"
                            onClick={async () => {
                              await api.verifyDeviceProtection(dev.id);
                              await load();
                            }}
                            className="px-2 py-0.5 rounded-md bg-blue-500/15 hover:bg-blue-500/25 text-blue-600 dark:text-blue-400 font-semibold text-[11px] transition"
                          >
                            Verify
                          </button>
                        )}
                      </div>
                    </td>
                    <td className="py-3 pl-3 text-right">
                      <div className="inline-flex gap-1.5">
                        {dev.ipAddress && (
                          <>
                            <button
                              type="button"
                              disabled={diagBusyIp === dev.ipAddress}
                              onClick={() => handlePingDevice(dev)}
                              className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-500 hover:bg-slate-100 dark:hover:bg-navy-800 disabled:opacity-40"
                              title="Ping device & check latency"
                            >
                              <Activity className="h-4 w-4" />
                            </button>
                            <button
                              type="button"
                              disabled={diagBusyIp === dev.ipAddress}
                              onClick={() => handlePortAudit(dev)}
                              className="p-1.5 rounded-lg text-slate-400 hover:text-sky-500 hover:bg-slate-100 dark:hover:bg-navy-800 disabled:opacity-40"
                              title="Audit open ports & services"
                            >
                              <Radar className="h-4 w-4" />
                            </button>
                          </>
                        )}
                        <button
                          type="button"
                          onClick={() => {
                            setEditingDevice(dev);
                            setModalOpen(true);
                          }}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-500 hover:bg-slate-100 dark:hover:bg-navy-800"
                          title="Edit / Rename device"
                        >
                          <Edit2 className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(dev.id)}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-slate-100 dark:hover:bg-navy-800"
                          title="Delete device"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {modalOpen && (
        <AddDeviceModal
          initial={editingDevice}
          onClose={() => setModalOpen(false)}
          onSave={handleSaveManual}
        />
      )}
    </div>
  );
};
