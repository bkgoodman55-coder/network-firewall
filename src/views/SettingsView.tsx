import React, { useEffect, useState } from 'react';
import { Moon, Radar, RefreshCw, Save, Sun } from 'lucide-react';
import type { AppSettings } from '@/types';
import { api } from '@/lib/ipc';

interface SettingsViewProps {
  settings: AppSettings;
  onSave: (next: AppSettings) => Promise<void>;
}

export const SettingsView: React.FC<SettingsViewProps> = ({ settings, onSave }) => {
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const applyThemeImmediately = async (theme: 'dark' | 'light') => {
    const next = { ...draft, theme };
    setDraft(next);
    await onSave(next);
    setSavedMsg(`Switched to ${theme === 'dark' ? 'Obsidian Dark' : 'Porcelain Light'} theme.`);
    setTimeout(() => setSavedMsg(null), 2500);
  };

  const handleSave = async () => {
    await onSave(draft);
    setSavedMsg('Settings saved permanently to local SQLite database.');
    setTimeout(() => setSavedMsg(null), 3500);
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Application Settings</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Configure startup behavior, scheduled scans, performance limits, appearance, and Demonstration Mode.
          </p>
        </div>
        <button
          type="button"
          onClick={handleSave}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20"
        >
          <Save className="h-4 w-4" /> Save Settings
        </button>
      </div>

      {savedMsg && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-600 dark:text-emerald-300">
          {savedMsg}
        </div>
      )}

      {/* Appearance & Demo Mode */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
        <h2 className="font-bold text-slate-900 dark:text-white">Appearance & Presentation</h2>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="font-semibold text-sm">Theme Mode</div>
            <div className="text-xs text-slate-500">Switch between Dark Navy and Light Mode.</div>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => applyThemeImmediately('dark')}
              className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold border transition ${
                draft.theme === 'dark'
                  ? 'border-blue-500 bg-blue-500/15 text-blue-600 dark:text-blue-400'
                  : 'border-slate-300 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-800'
              }`}
            >
              <Moon className="h-3.5 w-3.5" /> Obsidian Dark
            </button>
            <button
              type="button"
              onClick={() => applyThemeImmediately('light')}
              className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold border transition ${
                draft.theme === 'light'
                  ? 'border-blue-500 bg-blue-500/15 text-blue-600 dark:text-blue-400'
                  : 'border-slate-300 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-800'
              }`}
            >
              <Sun className="h-3.5 w-3.5" /> Porcelain Light
            </button>
          </div>
        </div>

        <label className="flex items-start justify-between gap-4 p-4 rounded-xl border border-amber-500/30 bg-amber-500/10 cursor-pointer">
          <div className="flex items-start gap-3">
            <Radar className="h-5 w-5 text-amber-500 mt-0.5 shrink-0" />
            <div>
              <div className="font-bold text-sm text-amber-700 dark:text-amber-300">
                Demonstration Mode (Isolated Presentation Dataset)
              </div>
              <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                Displays simulated network devices and sample reports for product demos. Strictly separated from live customer data with a persistent Demo Mode indicator.
              </div>
            </div>
          </div>
          <input
            type="checkbox"
            checked={draft.demoMode}
            onChange={(e) => setDraft({ ...draft, demoMode: e.target.checked })}
            className="mt-1 h-4 w-4 accent-amber-500"
          />
        </label>
      </div>

      {/* Scanning, Startup & Resource Limits */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
        <h2 className="font-bold text-slate-900 dark:text-white">Protection & Resource Controls</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
          {[
            { key: 'autoStart', label: 'Launch Network Firewall at system startup' },
            { key: 'scheduledScanEnabled', label: 'Enable scheduled background scans' },
            { key: 'autoSignatureUpdates', label: 'Automatic malware signature updates' },
            { key: 'notificationsEnabled', label: 'Desktop security notifications' },
            { key: 'cleanupConfirmBeforeDelete', label: 'Always confirm before deleting files' },
            { key: 'networkDiscoveryEnabled', label: 'Automatic local network device discovery' },
            { key: 'autoCheckUpdates', label: 'Check for signed application updates' },
            { key: 'telemetryOptIn', label: 'Opt-in anonymous crash diagnostics (off by default)' },
          ].map((item) => (
            <label key={item.key} className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-navy-800/60 cursor-pointer">
              <span className="text-xs font-medium">{item.label}</span>
              <input
                type="checkbox"
                checked={Boolean(draft[item.key as keyof AppSettings])}
                onChange={(e) => setDraft({ ...draft, [item.key]: e.target.checked })}
                className="h-4 w-4 accent-emerald-500"
              />
            </label>
          ))}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 pt-3 border-t border-slate-200 dark:border-navy-700">
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">
              Scheduled Scan Frequency
            </label>
            <select
              value={draft.scheduledScanFrequency}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  scheduledScanFrequency: e.target.value as AppSettings['scheduledScanFrequency'],
                })
              }
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly (Sundays)</option>
              <option value="monthly">Monthly (1st)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">
              Scheduled Scan Time
            </label>
            <input
              type="time"
              value={draft.scheduledScanTime}
              onChange={(e) => setDraft({ ...draft, scheduledScanTime: e.target.value })}
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">
              Max Scan Threads ({draft.maxScanThreads})
            </label>
            <input
              type="range"
              min={1}
              max={8}
              value={draft.maxScanThreads}
              onChange={(e) => setDraft({ ...draft, maxScanThreads: Number(e.target.value) })}
              className="w-full accent-blue-500 mt-2"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">
              Background Task Priority
            </label>
            <select
              value={draft.scanPriority}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  scanPriority: e.target.value as AppSettings['scanPriority'],
                })
              }
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
            >
              <option value="low">Low (Minimal CPU impact)</option>
              <option value="normal">Normal (Balanced)</option>
              <option value="high">High (Fastest scans)</option>
            </select>
          </div>
        </div>

        <div className="pt-4 border-t border-slate-200 dark:border-navy-700 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="font-semibold text-sm text-slate-900 dark:text-white">
              Application Updates (v1.0.0)
            </div>
            <div className="text-xs text-slate-500">
              Check for signed Network Firewall releases and signature rules.
            </div>
          </div>
          <button
            type="button"
            onClick={async () => {
              const res = await api.checkForUpdates();
              setSavedMsg(res.message);
            }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 hover:bg-slate-100 dark:hover:bg-navy-800 text-xs font-semibold"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Check for Updates
          </button>
        </div>
      </div>
    </div>
  );
};
