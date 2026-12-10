import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Unlock,
} from 'lucide-react';
import type { VaultEntry, VaultStatus } from '@/types';
import { api } from '@/lib/ipc';

export const PasswordVaultView: React.FC = () => {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [masterPwd, setMasterPwd] = useState('');
  const [confirmPwd, setConfirmPwd] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [adding, setAdding] = useState(false);

  // Add / Edit form state
  const [title, setTitle] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [url, setUrl] = useState('');
  const [category, setCategory] = useState('Login');
  const [notes, setNotes] = useState('');

  const loadStatus = async () => {
    const st = await api.vaultStatus();
    setStatus(st);
    if (st.unlocked) {
      setEntries(await api.vaultList());
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 4000);
  };

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (masterPwd.length < 8) {
      setError('Master Password must be at least 8 characters.');
      return;
    }
    if (masterPwd !== confirmPwd) {
      setError('Passwords do not match.');
      return;
    }
    try {
      const st = await api.vaultSetup(masterPwd);
      setStatus(st);
      setMasterPwd('');
      setConfirmPwd('');
      setEntries(await api.vaultList());
      showToast('Zero-Knowledge AES-256-GCM Vault created & unlocked.');
    } catch (err) {
      setError(String(err).replace(/^Error:\s*/i, ''));
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const st = await api.vaultUnlock(masterPwd);
      setStatus(st);
      setMasterPwd('');
      setEntries(await api.vaultList());
    } catch (err) {
      setError(String(err).replace(/^Error:\s*/i, ''));
    }
  };

  const handleLock = async () => {
    const st = await api.vaultLock();
    setStatus(st);
    setEntries([]);
    setRevealedIds({});
  };

  const handleGenerate = async () => {
    const gen = await api.vaultGeneratePassword(18, true);
    setPassword(gen);
  };

  const handleSaveEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const list = await api.vaultSave({ title, username, password, url, category, notes });
      setEntries(list);
      setTitle('');
      setUsername('');
      setPassword('');
      setUrl('');
      setNotes('');
      setAdding(false);
      showToast('Credential encrypted & saved to local AES-256-GCM vault.');
    } catch (err) {
      setError(String(err).replace(/^Error:\s*/i, ''));
    }
  };

  const handleDelete = async (id: string) => {
    const list = await api.vaultDelete(id);
    setEntries(list);
    showToast('Credential removed from vault.');
  };

  const handleCopyWithAutoClear = async (secret: string, label: string) => {
    try {
      await navigator.clipboard.writeText(secret);
      showToast(`${label} copied — clipboard will auto-clear in 20 seconds.`);
      setTimeout(() => {
        navigator.clipboard.writeText('').catch(() => {});
      }, 20000);
    } catch {
      showToast('Could not access clipboard.');
    }
  };

  if (!status) return <div className="p-8 text-slate-400">Loading credential vault...</div>;

  // Locked or First-Time Setup Screen
  if (!status.unlocked) {
    return (
      <div className="max-w-lg mx-auto mt-10">
        <div className="glass-panel rounded-2xl p-8 space-y-5">
          <div className="flex flex-col items-center text-center">
            <div className="p-4 rounded-2xl bg-blue-500/15 text-blue-500 mb-3">
              <Lock className="h-9 w-9" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
              {status.initialized ? 'Unlock Credential Vault' : 'Create Zero-Knowledge Vault'}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5">
              {status.encryption}. Your Master Password is never stored on disk or sent online.
            </p>
          </div>

          {error && (
            <div className="rounded-xl bg-red-500/15 border border-red-500/30 px-4 py-2.5 text-sm text-red-500">
              {error}
            </div>
          )}

          <form onSubmit={status.initialized ? handleUnlock : handleSetup} className="space-y-3.5">
            <div>
              <label className="block text-xs font-semibold uppercase text-slate-500 mb-1">
                Master Password
              </label>
              <input
                type="password"
                required
                value={masterPwd}
                onChange={(e) => setMasterPwd(e.target.value)}
                placeholder="Enter strong Master Password (min 8 chars)"
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-4 py-2.5 text-sm"
              />
            </div>
            {!status.initialized && (
              <div>
                <label className="block text-xs font-semibold uppercase text-slate-500 mb-1">
                  Confirm Master Password
                </label>
                <input
                  type="password"
                  required
                  value={confirmPwd}
                  onChange={(e) => setConfirmPwd(e.target.value)}
                  placeholder="Re-enter Master Password"
                  className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-4 py-2.5 text-sm"
                />
              </div>
            )}
            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white font-bold text-sm shadow-lg shadow-blue-600/25"
            >
              <Unlock className="h-4 w-4" />
              {status.initialized ? 'Decrypt & Unlock Vault' : 'Initialize Encrypted Vault'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const weakCount = entries.filter((e) => (e.strength?.score ?? 0) < 60).length;
  const reusedCount = entries.filter((e) => e.reused).length;
  const filtered = entries.filter((e) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      e.title.toLowerCase().includes(q) ||
      e.username.toLowerCase().includes(q) ||
      e.url.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Zero-Knowledge Credential Vault
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            AES-256-GCM encrypted local password protection with 20-second auto-clear clipboard.
          </p>
        </div>
        <div className="flex gap-2.5">
          <button
            type="button"
            onClick={() => setAdding(!adding)}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold shadow-lg shadow-blue-600/20"
          >
            <Plus className="h-4 w-4" /> {adding ? 'Close Form' : 'Add Credential'}
          </button>
          <button
            type="button"
            onClick={handleLock}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-semibold"
          >
            <Lock className="h-4 w-4" /> Lock Vault
          </button>
        </div>
      </div>

      {toast && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-600 dark:text-emerald-300">
          {toast}
        </div>
      )}

      {/* Password Hygiene Summary */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="glass-panel rounded-2xl p-4 flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-blue-500/15 text-blue-500">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <div className="text-xs text-slate-500 uppercase font-bold">Protected Credentials</div>
            <div className="text-2xl font-extrabold">{entries.length}</div>
          </div>
        </div>
        <div className="glass-panel rounded-2xl p-4 flex items-center gap-3">
          <div className={`p-2.5 rounded-xl ${weakCount === 0 ? 'bg-emerald-500/15 text-emerald-500' : 'bg-amber-500/15 text-amber-500'}`}>
            {weakCount === 0 ? <ShieldCheck className="h-5 w-5" /> : <AlertTriangle className="h-5 w-5" />}
          </div>
          <div>
            <div className="text-xs text-slate-500 uppercase font-bold">Weak Passwords</div>
            <div className="text-2xl font-extrabold">{weakCount}</div>
          </div>
        </div>
        <div className="glass-panel rounded-2xl p-4 flex items-center gap-3">
          <div className={`p-2.5 rounded-xl ${reusedCount === 0 ? 'bg-emerald-500/15 text-emerald-500' : 'bg-red-500/15 text-red-500'}`}>
            {reusedCount === 0 ? <CheckCircle2 className="h-5 w-5" /> : <AlertTriangle className="h-5 w-5" />}
          </div>
          <div>
            <div className="text-xs text-slate-500 uppercase font-bold">Reused Passwords</div>
            <div className="text-2xl font-extrabold">{reusedCount}</div>
          </div>
        </div>
      </div>

      {/* Add Credential Form */}
      {adding && (
        <form onSubmit={handleSaveEntry} className="glass-panel rounded-2xl p-6 space-y-4">
          <h3 className="font-bold text-slate-900 dark:text-white">Save New Encrypted Credential</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Account / Service Name (e.g. Gmail, Wi-Fi Router)"
              className="rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm"
            />
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Username or Email"
              className="rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm"
            />
            <div className="flex gap-2">
              <input
                type="text"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password"
                className="flex-1 rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm font-mono"
              />
              <button
                type="button"
                onClick={handleGenerate}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 text-xs font-bold shrink-0"
                title="Generate cryptographic strong password"
              >
                <RefreshCw className="h-3.5 w-3.5" /> Generate
              </button>
            </div>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm"
            >
              <option value="Login">Website Login</option>
              <option value="Banking">Banking & Finance</option>
              <option value="Wi-Fi">Wi-Fi / Router</option>
              <option value="Software">Software License</option>
              <option value="Note">Secure Note</option>
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setAdding(false)}
              className="px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-sm"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold"
            >
              Encrypt & Save
            </button>
          </div>
        </form>
      )}

      {/* Vault Entries List */}
      <div className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="relative max-w-md">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search saved credentials..."
            className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 text-sm"
          />
        </div>

        {filtered.length === 0 ? (
          <p className="text-sm text-slate-500 py-6 text-center">
            No credentials saved yet. Click <strong>Add Credential</strong> to protect your first account with AES-256-GCM encryption.
          </p>
        ) : (
          <div className="space-y-2.5">
            {filtered.map((item) => {
              const revealed = Boolean(revealedIds[item.id]);
              return (
                <div
                  key={item.id}
                  className="p-4 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.02] flex flex-col md:flex-row md:items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-slate-900 dark:text-white">{item.title}</span>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-bold uppercase bg-blue-500/15 text-blue-500">
                        {item.category}
                      </span>
                      {item.strength && (
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                            item.strength.score >= 80
                              ? 'bg-emerald-500/15 text-emerald-500'
                              : item.strength.score >= 55
                              ? 'bg-amber-500/15 text-amber-500'
                              : 'bg-red-500/15 text-red-500'
                          }`}
                        >
                          {item.strength.label} ({item.strength.entropyBits} bits)
                        </span>
                      )}
                      {item.reused && (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold uppercase bg-red-500/15 text-red-500">
                          Reused Password
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-500 mt-1">
                      {item.username || 'No username'} •{' '}
                      <span className="font-mono text-slate-700 dark:text-slate-300">
                        {revealed ? item.password : '••••••••••••••••'}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setRevealedIds((p) => ({ ...p, [item.id]: !p[item.id] }))}
                      className="p-2 rounded-lg border border-slate-200 dark:border-white/10 text-slate-500 hover:text-blue-500"
                      title={revealed ? 'Hide password' : 'Reveal password'}
                    >
                      {revealed ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleCopyWithAutoClear(item.password, 'Password')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-500/15 hover:bg-blue-500/25 text-blue-600 dark:text-blue-400 text-xs font-semibold"
                    >
                      <Copy className="h-3.5 w-3.5" /> Copy
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(item.id)}
                      className="p-2 rounded-lg text-slate-400 hover:text-red-500"
                      title="Delete credential"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
