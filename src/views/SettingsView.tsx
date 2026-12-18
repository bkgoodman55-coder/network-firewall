import React, { useEffect, useState } from 'react';
import {
  Bell,
  CalendarClock,
  CheckCircle2,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Moon,
  Plus,
  Radar,
  RefreshCw,
  Save,
  Send,
  ShieldAlert,
  Sun,
  Trash2,
  Unlock,
} from 'lucide-react';
import type { AppSettings, ScheduledNotification } from '@/types';
import { api } from '@/lib/ipc';

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

interface SettingsViewProps {
  settings: AppSettings;
  onSave: (next: AppSettings) => Promise<void>;
}

export const SettingsView: React.FC<SettingsViewProps> = ({ settings, onSave }) => {
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [schedList, setSchedList] = useState<ScheduledNotification[]>([]);
  const [nTitle, setNTitle] = useState('');
  const [nMessage, setNMessage] = useState('');
  const [nRepeat, setNRepeat] = useState<ScheduledNotification['repeat']>('monthly');
  const [nDayOfMonth, setNDayOfMonth] = useState(1);
  const [nDayOfWeek, setNDayOfWeek] = useState(1);
  const [nOnceDate, setNOnceDate] = useState('');
  const [nTime, setNTime] = useState('10:00');
  const [nRepeatIntervalMins, setNRepeatIntervalMins] = useState(5);
  const [nEndDate, setNEndDate] = useState('');

  // Admin Settings Password Lock state
  const [lockStatus, setLockStatus] = useState<{ enabled: boolean; unlocked: boolean }>({
    enabled: false,
    unlocked: true,
  });
  const [lockLoading, setLockLoading] = useState(true);
  const [unlockInput, setUnlockInput] = useState('');
  const [showUnlockPwd, setShowUnlockPwd] = useState(false);
  const [lockErr, setLockErr] = useState<string | null>(null);
  const [newAdminPwd, setNewAdminPwd] = useState('');
  const [confirmAdminPwd, setConfirmAdminPwd] = useState('');
  const [removeAdminPwd, setRemoveAdminPwd] = useState('');
  const [activeTab, setActiveTab] = useState<'general' | 'reminders' | 'security'>('general');

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const loadLockStatus = async () => {
    try {
      setLockStatus(await api.getSettingsLockStatus());
    } finally {
      setLockLoading(false);
    }
  };

  const loadScheduled = async () => {
    try {
      const list = await api.listScheduledNotifications();
      setSchedList(list);
      if (list.some((s) => s.enabled && s.activeCycleKey)) {
        setActiveTab('reminders');
      }
    } catch {}
  };

  useEffect(() => {
    loadLockStatus();
    loadScheduled();
    const unsub = window.networkFirewallDesktop?.onTelemetryUpdated?.(() => {
      loadScheduled();
    });
    return () => {
      if (unsub) unsub();
    };
  }, []);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setLockErr(null);
    try {
      const next = await api.unlockSettingsLock(unlockInput);
      setLockStatus(next);
      setUnlockInput('');
      await loadScheduled();
    } catch (err) {
      setLockErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleEnableOrChangeLock = async (e: React.FormEvent) => {
    e.preventDefault();
    setLockErr(null);
    if (newAdminPwd.length < 4) {
      setLockErr('Admin Password must be at least 4 characters.');
      return;
    }
    if (newAdminPwd !== confirmAdminPwd) {
      setLockErr('Passwords do not match.');
      return;
    }
    try {
      const next = await api.setSettingsLockPassword(newAdminPwd);
      setLockStatus(next);
      setNewAdminPwd('');
      setConfirmAdminPwd('');
      setSavedMsg(
        'Admin Settings Password Lock enabled! Click "Lock Settings Now" when finished, or it will auto-lock on app restart.',
      );
      setTimeout(() => setSavedMsg(null), 5000);
    } catch (err) {
      setLockErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleLockNow = async () => {
    setLockStatus(await api.lockSettingsNow());
    setSavedMsg(null);
  };

  const handleDisableLock = async (e: React.FormEvent) => {
    e.preventDefault();
    setLockErr(null);
    try {
      const next = await api.disableSettingsLock(removeAdminPwd);
      setLockStatus(next);
      setRemoveAdminPwd('');
      setSavedMsg('Admin Settings Password Lock removed.');
      setTimeout(() => setSavedMsg(null), 3500);
    } catch (err) {
      setLockErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddScheduled = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nTitle.trim() || !nMessage.trim()) return;
    await api.saveScheduledNotification({
      title: nTitle.trim(),
      message: nMessage.trim(),
      repeat: nRepeat,
      dayOfMonth: nDayOfMonth,
      dayOfWeek: nDayOfWeek,
      onceDate: nRepeat === 'once' ? nOnceDate || null : null,
      time: nTime || '10:00',
      repeatIntervalMins: nRepeatIntervalMins,
      enabled: true,
      endDate: nEndDate.trim() || null,
    });
    setNTitle('');
    setNMessage('');
    setNEndDate('');
    setSavedMsg(
      `Scheduled notification saved. When due (including after offline days), it will alert every ${nRepeatIntervalMins} min until you click "Task Completed".`,
    );
    setTimeout(() => setSavedMsg(null), 4500);
    await loadScheduled();
  };

  const handleCompleteScheduled = async (id: string) => {
    setSchedList(await api.completeScheduledNotification(id));
    setSavedMsg('Task marked completed for this cycle — 5-min reminders stopped. Your recurring schedule remains Active for the next cycle.');
    setTimeout(() => setSavedMsg(null), 4500);
  };

  const handleSnoozeScheduled = async (id: string) => {
    setSchedList(await api.snoozeScheduledNotification(id, 30));
    setSavedMsg('Reminder snoozed for 30 minutes.');
    setTimeout(() => setSavedMsg(null), 3000);
  };

  const handleToggleScheduled = async (id: string, current: boolean) => {
    setSchedList(await api.toggleScheduledNotification(id, !current));
  };

  const handleDeleteScheduled = async (id: string) => {
    setSchedList(await api.deleteScheduledNotification(id));
  };

  const handleTestScheduled = async (id: string) => {
    const msg = await api.testScheduledNotification(id);
    setSavedMsg(msg);
    setTimeout(() => setSavedMsg(null), 3500);
  };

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

  const dueCount = schedList.filter((s) => s.enabled && s.activeCycleKey).length;

  if (!lockLoading && lockStatus.enabled && !lockStatus.unlocked) {
    return (
      <div className="max-w-lg mx-auto mt-10 space-y-5">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-7 shadow-xl space-y-5">
          <div className="flex items-center gap-3">
            <div className="h-12 w-12 rounded-2xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center shrink-0">
              <Lock className="h-6 w-6 text-amber-500" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-900 dark:text-white">
                Administrator Access Required
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Settings & Scheduled Reminders are protected by Tamper Protection.
              </p>
            </div>
          </div>

          {dueCount > 0 && (
            <div className="flex items-start gap-2.5 p-3.5 rounded-xl bg-amber-500/15 border border-amber-500/30 text-xs text-amber-700 dark:text-amber-300">
              <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
              <div>
                <strong>{dueCount} scheduled maintenance reminder(s) currently due.</strong> An administrator must unlock Settings to mark the task completed or modify schedules.
              </div>
            </div>
          )}

          {lockErr && (
            <div className="rounded-xl bg-rose-500/15 border border-rose-500/30 px-3.5 py-2.5 text-xs text-rose-600 dark:text-rose-300">
              {lockErr}
            </div>
          )}

          <form onSubmit={handleUnlock} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1.5">
                Enter Admin Password
              </label>
              <div className="relative">
                <input
                  type={showUnlockPwd ? 'text' : 'password'}
                  required
                  autoFocus
                  value={unlockInput}
                  onChange={(e) => setUnlockInput(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 pr-10 text-sm"
                />
                <button
                  type="button"
                  onClick={() => setShowUnlockPwd((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  {showUnlockPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-bold shadow-lg shadow-emerald-500/20"
            >
              <Unlock className="h-4 w-4" /> Unlock Settings
            </button>
          </form>

          <p className="text-[11px] text-slate-500 text-center">
            Tip: You can still switch Light/Dark appearance anytime using the theme buttons in the top bar.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Application Settings</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Configure startup behavior, scheduled scans, performance limits, appearance, and Demonstration Mode.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {lockStatus.enabled && (
            <button
              type="button"
              onClick={handleLockNow}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 text-amber-600 dark:text-amber-300 text-xs font-bold"
            >
              <Lock className="h-3.5 w-3.5" /> Lock Settings Now
            </button>
          )}
          <button
            type="button"
            onClick={handleSave}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20"
          >
            <Save className="h-4 w-4" /> Save Settings
          </button>
        </div>
      </div>

      {lockErr && (
        <div className="rounded-xl bg-rose-500/15 border border-rose-500/30 px-4 py-2.5 text-sm text-rose-600 dark:text-rose-300">
          {lockErr}
        </div>
      )}

      {/* Flagship Segmented Sub-Tabs */}
      <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-2xl border border-slate-200 dark:border-white/10 bg-slate-100/80 dark:bg-white/[0.03]">
        <button
          type="button"
          onClick={() => setActiveTab('general')}
          className={`px-4 py-2 rounded-xl text-xs font-semibold transition ${
            activeTab === 'general'
              ? 'bg-white dark:bg-navy-800 text-slate-900 dark:text-white shadow-sm'
              : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
          }`}
        >
          General & Protection
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('reminders')}
          className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold transition ${
            activeTab === 'reminders'
              ? 'bg-white dark:bg-navy-800 text-slate-900 dark:text-white shadow-sm'
              : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
          }`}
        >
          <span>Scheduled Reminders</span>
          {dueCount > 0 ? (
            <span className="px-1.5 py-0.5 rounded-full bg-amber-500 text-white text-[10px] font-bold">
              {dueCount} Due
            </span>
          ) : (
            <span className="px-1.5 py-0.5 rounded-full bg-slate-200 dark:bg-white/10 text-[10px]">
              {schedList.length}
            </span>
          )}
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('security')}
          className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold transition ${
            activeTab === 'security'
              ? 'bg-white dark:bg-navy-800 text-slate-900 dark:text-white shadow-sm'
              : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
          }`}
        >
          <Lock className="h-3.5 w-3.5 text-amber-500" />
          <span>Admin Lock</span>
          {lockStatus.enabled && (
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
          )}
        </button>
      </div>

      {/* Admin Settings Password Lock (Tamper Protection) */}
      {activeTab === 'security' && (
      <div className="rounded-2xl border border-amber-500/30 bg-white dark:bg-navy-900 p-6 space-y-4 nf-page-enter">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-amber-500" />
              Admin Settings Password Lock (Tamper Protection)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {lockStatus.enabled
                ? 'Active & currently unlocked for this session. Settings automatically re-lock when the PC restarts or when you click "Lock Settings Now".'
                : 'Set an Admin Password to prevent customers from modifying Auto-Start, Notifications, or deleting/completing Scheduled Reminders.'}
            </p>
          </div>
          <span
            className={`px-2.5 py-1 rounded-lg text-xs font-bold shrink-0 ${
              lockStatus.enabled
                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                : 'bg-slate-200 dark:bg-navy-700 text-slate-500'
            }`}
          >
            {lockStatus.enabled ? 'Lock Active' : 'Not Set'}
          </span>
        </div>

        <form onSubmit={handleEnableOrChangeLock} className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">
              {lockStatus.enabled ? 'New Admin Password' : 'Create Admin Password (4+ chars)'}
            </label>
            <input
              type="password"
              required
              minLength={4}
              value={newAdminPwd}
              onChange={(e) => setNewAdminPwd(e.target.value)}
              placeholder="Enter password or PIN"
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">Confirm Password</label>
            <input
              type="password"
              required
              minLength={4}
              value={confirmAdminPwd}
              onChange={(e) => setConfirmAdminPwd(e.target.value)}
              placeholder="Re-enter password"
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-xs"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-600 text-white text-xs font-bold"
          >
            <Lock className="h-3.5 w-3.5" />
            {lockStatus.enabled ? 'Update Admin Password' : 'Enable Settings Lock'}
          </button>
        </form>

        {lockStatus.enabled && (
          <form
            onSubmit={handleDisableLock}
            className="pt-3 border-t border-slate-200 dark:border-navy-700 flex flex-wrap items-center gap-3"
          >
            <input
              type="password"
              required
              value={removeAdminPwd}
              onChange={(e) => setRemoveAdminPwd(e.target.value)}
              placeholder="Current Admin Password to remove lock"
              className="flex-1 min-w-[220px] rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-1.5 text-xs"
            />
            <button
              type="submit"
              className="px-3.5 py-1.5 rounded-xl border border-rose-500/40 text-rose-500 hover:bg-rose-500/10 text-xs font-semibold"
            >
              Remove Password Lock
            </button>
          </form>
        )}
      </div>
      )}

      {savedMsg && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-600 dark:text-emerald-300">
          {savedMsg}
        </div>
      )}

      {/* Appearance & Demo Mode */}
      {activeTab === 'general' && (
      <div className="space-y-6 nf-page-enter">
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
      )}

      {/* Custom Scheduled Notifications & Monthly Reminders */}
      {activeTab === 'reminders' && (
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-5 nf-page-enter">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <CalendarClock className="h-4 w-4 text-emerald-500" />
              Scheduled Notifications & Monthly Reminders
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              When due (or when a PC comes back online after missing the scheduled date), notifications repeat every 5 minutes until you click <strong>Task Completed</strong>. Clicking Task Completed stops alerts for this cycle while keeping the monthly schedule active!
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {schedList.some((s) => s.enabled && s.activeCycleKey) && (
              <span className="px-2.5 py-1 rounded-lg bg-amber-500/20 text-amber-600 dark:text-amber-300 text-xs font-bold animate-pulse">
                {schedList.filter((s) => s.enabled && s.activeCycleKey).length} Due Now
              </span>
            )}
            <span className="px-2.5 py-1 rounded-lg bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 text-xs font-semibold">
              {schedList.filter((s) => s.enabled).length} Active
            </span>
          </div>
        </div>

        <form onSubmit={handleAddScheduled} className="space-y-3 p-4 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700">
          <div className="space-y-3">
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Notification Title *</label>
              <input
                type="text"
                required
                placeholder="e.g., Your Monthly Computer Tune-Up Is Due Today!"
                value={nTitle}
                onChange={(e) => setNTitle(e.target.value)}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">
                Message * <span className="font-normal">(supports multiple lines &amp; **bold** text)</span>
              </label>
              <textarea
                required
                rows={4}
                placeholder={"It's time for your scheduled computer cleanup, performance optimization, and security check.\n\nPlease call our technical support team at **+1-888-575-7455** to complete your monthly maintenance."}
                value={nMessage}
                onChange={(e) => setNMessage(e.target.value)}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs leading-relaxed resize-y"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Repeat</label>
              <select
                value={nRepeat}
                onChange={(e) => setNRepeat(e.target.value as ScheduledNotification['repeat'])}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs"
              >
                <option value="monthly">Every Month (Specific Date)</option>
                <option value="weekly">Every Week</option>
                <option value="daily">Every Day</option>
                <option value="once">One-Time Date</option>
              </select>
            </div>

            {nRepeat === 'monthly' && (
              <div>
                <label className="block text-xs font-semibold text-slate-500 mb-1">Day of Month (1–31)</label>
                <input
                  type="number"
                  min={1}
                  max={31}
                  value={nDayOfMonth}
                  onChange={(e) => setNDayOfMonth(Math.max(1, Math.min(31, Number(e.target.value) || 1)))}
                  className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs font-mono"
                />
              </div>
            )}

            {nRepeat === 'weekly' && (
              <div>
                <label className="block text-xs font-semibold text-slate-500 mb-1">Day of Week</label>
                <select
                  value={nDayOfWeek}
                  onChange={(e) => setNDayOfWeek(Number(e.target.value))}
                  className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs"
                >
                  {WEEKDAYS.map((d, idx) => (
                    <option key={d} value={idx}>{d}</option>
                  ))}
                </select>
              </div>
            )}

            {nRepeat === 'once' && (
              <div>
                <label className="block text-xs font-semibold text-slate-500 mb-1">Date</label>
                <input
                  type="date"
                  required
                  value={nOnceDate}
                  onChange={(e) => setNOnceDate(e.target.value)}
                  className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs font-mono"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Time</label>
              <input
                type="time"
                value={nTime}
                onChange={(e) => setNTime(e.target.value)}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Alert Repeat</label>
              <select
                value={nRepeatIntervalMins}
                onChange={(e) => setNRepeatIntervalMins(Number(e.target.value))}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs"
              >
                <option value={5}>Every 5 min</option>
                <option value={10}>Every 10 min</option>
                <option value={15}>Every 15 min</option>
                <option value={30}>Every 30 min</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">
                Stop Date <span className="font-normal">(optional)</span>
              </label>
              <input
                type="date"
                value={nEndDate}
                onChange={(e) => setNEndDate(e.target.value)}
                title="Leave blank to repeat every month until you turn it off"
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-white dark:bg-navy-900 px-3 py-2 text-xs font-mono"
              />
            </div>
          </div>

          <div className="flex items-center justify-between pt-1">
            <span className="text-[11px] text-slate-500">
              Leave Stop Date blank to keep repeating automatically until you disable or delete it.
            </span>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold"
            >
              <Plus className="h-3.5 w-3.5" /> Add Scheduled Notification
            </button>
          </div>
        </form>

        {schedList.length === 0 ? (
          <div className="text-xs text-slate-500 flex items-center gap-2 py-2">
            <Bell className="h-4 w-4 text-slate-400" />
            No custom scheduled notifications yet. Create a monthly reminder above.
          </div>
        ) : (
          <div className="space-y-2">
            {schedList.map((item) => {
              const scheduleText =
                item.repeat === 'monthly'
                  ? `Every month on day ${item.dayOfMonth} at ${item.time}`
                  : item.repeat === 'weekly'
                    ? `Every ${WEEKDAYS[item.dayOfWeek] || 'Monday'} at ${item.time}`
                    : item.repeat === 'daily'
                      ? `Every day at ${item.time}`
                      : `Once on ${item.onceDate || 'date'} at ${item.time}`;
              const isDue = item.enabled && Boolean(item.activeCycleKey);
              const isSnoozed =
                isDue && item.snoozeUntil && new Date(item.snoozeUntil).getTime() > Date.now();
              return (
                <div
                  key={item.id}
                  className={`flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-xl border ${
                    isDue
                      ? 'bg-amber-500/10 border-amber-500/40'
                      : 'bg-slate-50 dark:bg-navy-800/60 border-slate-200 dark:border-navy-700'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm text-slate-900 dark:text-white truncate">
                        {item.title}
                      </span>
                      {isDue ? (
                        <span className="px-2 py-0.5 rounded bg-amber-500 text-white text-[10px] font-bold">
                          {isSnoozed
                            ? 'DUE (Snoozed)'
                            : `DUE • Alerting every ${item.repeatIntervalMins || 5} min`}
                        </span>
                      ) : (
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            item.enabled
                              ? 'bg-emerald-500/15 text-emerald-500'
                              : 'bg-slate-200 dark:bg-navy-700 text-slate-500'
                          }`}
                        >
                          {item.enabled ? 'Schedule Active' : 'Schedule Paused'}
                        </span>
                      )}
                      {item.completedCycleKey && !isDue && (
                        <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-500 text-[10px] font-semibold">
                          Completed ({item.completedCycleKey})
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5 whitespace-pre-line">{item.message}</div>
                    <div className="text-[11px] text-slate-500 mt-1">
                      {scheduleText} • Repeats every {item.repeatIntervalMins || 5} min until Task Completed •{' '}
                      {item.endDate ? `Until ${item.endDate}` : 'Schedule runs until paused'}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {isDue && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleCompleteScheduled(item.id)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold shadow-sm"
                          title="Stops 5-min notifications for this cycle only; monthly schedule stays Active"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" /> Task Completed
                        </button>
                        <button
                          type="button"
                          onClick={() => handleSnoozeScheduled(item.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-amber-500/40 text-amber-600 dark:text-amber-300 hover:bg-amber-500/10 text-xs font-semibold"
                        >
                          <Clock className="h-3 w-3" /> Snooze 30m
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => handleTestScheduled(item.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-sky-500/40 text-sky-600 dark:text-sky-400 hover:bg-sky-500/10 text-xs font-semibold"
                    >
                      <Send className="h-3 w-3" /> Test
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleScheduled(item.id, item.enabled)}
                      className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold ${
                        item.enabled
                          ? 'bg-slate-200 dark:bg-navy-700 text-slate-700 dark:text-slate-300 hover:bg-amber-500/20'
                          : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/25'
                      }`}
                      title="Pause or resume the entire recurring schedule"
                    >
                      {item.enabled ? 'Pause Schedule' : 'Enable Schedule'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteScheduled(item.id)}
                      className="p-1.5 rounded-lg text-rose-500 hover:bg-rose-500/15"
                      title="Delete schedule"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
      )}
    </div>
  );
};
