import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Eye,
  FolderOpen,
  HardDrive,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { CleanupCategory, CleanupHistoryEntry, CleanupResult, CleanupScanSummary } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate } from '@/lib/format';

export const CleanupView: React.FC = () => {
  const [summary, setSummary] = useState<CleanupScanSummary | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [includeRecycleBin, setIncludeRecycleBin] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [previewCat, setPreviewCat] = useState<CleanupCategory | null>(null);
  const [lastResult, setLastResult] = useState<CleanupResult | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [busyFile, setBusyFile] = useState<string | null>(null);
  const [confirmTrashPath, setConfirmTrashPath] = useState<string | null>(null);
  const [history, setHistory] = useState<CleanupHistoryEntry[]>([]);

  const runScan = async () => {
    setScanning(true);
    try {
      const [sum, hist] = await Promise.all([api.scanCleanup(), api.getCleanupHistory()]);
      setSummary(sum);
      setHistory(hist);
      setSelectedIds(sum.categories.filter((c) => c.selectedByDefault).map((c) => c.id));
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    runScan();
  }, []);

  const toggleCategory = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const selectedBytes =
    (summary?.categories
      .filter((c) => selectedIds.includes(c.id))
      .reduce((acc, c) => acc + c.totalBytes, 0) ?? 0) +
    (includeRecycleBin ? summary?.recycleBinBytes ?? 0 : 0);

  const totalSmartPotential =
    (summary?.totalRecoverableBytes ?? 0) +
    (summary?.duplicateSavingsBytes ?? 0) +
    (summary?.recycleBinBytes ?? 0);

  const executeClean = async () => {
    setConfirmOpen(false);
    setCleaning(true);
    setActionMsg(null);
    try {
      const res = await api.runCleanup(selectedIds, includeRecycleBin);
      setLastResult(res);
      await runScan();
    } finally {
      setCleaning(false);
    }
  };

  const handleSmartRecommendedClean = () => {
    if (!summary) return;
    const safeIds = summary.categories.filter((c) => c.safetyLevel === 'safe').map((c) => c.id);
    setSelectedIds(safeIds);
    setConfirmOpen(true);
  };

  const handleCleanDuplicateGroup = async (files: string[], key: string) => {
    const extras = files.slice(1); // Always keep index 0 as the original!
    if (extras.length === 0) return;
    setBusyFile(key);
    setActionMsg(null);
    try {
      const res = await api.cleanDuplicateFiles(extras);
      setActionMsg(
        `Moved ${res.filesRemoved} duplicate cop${res.filesRemoved === 1 ? 'y' : 'ies'} to Recycle Bin (${formatBytes(res.bytesRecovered)} freed, original kept safe).`,
      );
      await runScan();
    } finally {
      setBusyFile(null);
    }
  };

  const handleCleanAllDuplicates = async () => {
    if (!summary?.duplicateGroups.length) return;
    const allExtras = summary.duplicateGroups.flatMap((g) => g.files.slice(1));
    if (allExtras.length === 0) return;
    setBusyFile('ALL_DUPES');
    setActionMsg(null);
    try {
      const res = await api.cleanDuplicateFiles(allExtras);
      setActionMsg(
        `Smart Duplicate Clean complete: moved ${res.filesRemoved} extra duplicate files to Recycle Bin (${formatBytes(res.bytesRecovered)} freed, 1 original kept per group).`,
      );
      await runScan();
    } finally {
      setBusyFile(null);
    }
  };

  const handleTrashLargeFile = async (filePath: string) => {
    setBusyFile(filePath);
    setActionMsg(null);
    try {
      const res = await api.trashSingleFile(filePath);
      setConfirmTrashPath(null);
      setActionMsg(`Moved large file to Recycle Bin (${formatBytes(res.bytesRecovered)} freed — recoverable from Recycle Bin).`);
      await runScan();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyFile(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Smart Storage Health Banner */}
      <div className="rounded-2xl border border-emerald-500/30 bg-white dark:bg-navy-900 p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Smart System Cleanup</h1>
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
              Multi-browser cache, app caches, thumbnail cache, Recycle Bin & SHA-256 duplicate cleaner. Personal documents & passwords are strictly protected.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={runScan}
              disabled={scanning}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
            >
              <RefreshCw className={`h-4 w-4 ${scanning ? 'animate-spin' : ''}`} />
              {scanning ? 'Scanning...' : 'Rescan'}
            </button>
            <button
              type="button"
              disabled={cleaning || scanning || !summary}
              onClick={handleSmartRecommendedClean}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-600 dark:text-emerald-300 text-xs font-bold disabled:opacity-50"
            >
              <Sparkles className="h-4 w-4" /> Smart Recommended Clean
            </button>
            <button
              type="button"
              disabled={cleaning || (selectedIds.length === 0 && !includeRecycleBin)}
              onClick={() => setConfirmOpen(true)}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold shadow-lg shadow-emerald-500/20 disabled:opacity-50"
            >
              <Trash2 className="h-4 w-4" />
              {cleaning ? 'Cleaning...' : `Clean Selected (${formatBytes(selectedBytes)})`}
            </button>
          </div>
        </div>

        {/* Recoverable Space Telemetry Cards */}
        {summary && (
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700">
              <div className="text-[11px] text-slate-500 flex items-center justify-between">
                <span>Total Recoverable</span>
                <HardDrive className="h-3.5 w-3.5 text-emerald-500" />
              </div>
              <div className="text-lg font-bold font-mono text-emerald-500 mt-1">
                {formatBytes(totalSmartPotential)}
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700">
              <div className="text-[11px] text-slate-500">System & Browser Junk</div>
              <div className="text-lg font-bold font-mono text-slate-900 dark:text-white mt-1">
                {formatBytes(summary.totalRecoverableBytes)}
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700">
              <div className="text-[11px] text-slate-500">Duplicate Savings</div>
              <div className="text-lg font-bold font-mono text-sky-500 mt-1">
                {formatBytes(summary.duplicateSavingsBytes ?? 0)}
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700">
              <div className="text-[11px] text-slate-500">
                Recycle Bin ({summary.recycleBinCount ?? 0} items)
              </div>
              <div className="text-lg font-bold font-mono text-amber-500 mt-1">
                {formatBytes(summary.recycleBinBytes ?? 0)}
              </div>
            </div>
          </div>
        )}

        {lastResult && (
          <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 p-4 text-sm text-emerald-700 dark:text-emerald-300 flex items-center gap-3">
            <CheckCircle2 className="h-5 w-5 shrink-0" />
            <div>
              <strong>Cleanup complete:</strong> Removed {lastResult.filesRemoved.toLocaleString()} files and recovered{' '}
              <strong>{formatBytes(lastResult.bytesRecovered)}</strong> ({lastResult.filesSkipped} in-use/protected files safely skipped).
            </div>
          </div>
        )}

        {actionMsg && (
          <div className="rounded-xl bg-sky-500/15 border border-sky-500/30 p-3.5 text-xs text-sky-700 dark:text-sky-300 flex items-center gap-2.5">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{actionMsg}</span>
          </div>
        )}

        {/* Categories */}
        <div className="space-y-2.5">
          {summary?.categories.map((cat) => {
            const checked = selectedIds.includes(cat.id);
            return (
              <div
                key={cat.id}
                className="flex items-center justify-between gap-4 p-4 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/50"
              >
                <label className="flex items-start gap-3 flex-1 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleCategory(cat.id)}
                    className="mt-1 h-4 w-4 rounded accent-emerald-500"
                  />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm text-slate-900 dark:text-white">
                        {cat.name}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase ${
                          cat.safetyLevel === 'safe'
                            ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {cat.safetyLevel}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{cat.description}</p>
                  </div>
                </label>
                <div className="flex items-center gap-4 shrink-0">
                  <div className="text-right">
                    <div className="font-bold text-sm font-mono text-slate-900 dark:text-white">
                      {formatBytes(cat.totalBytes)}
                    </div>
                    <div className="text-[11px] text-slate-500">{cat.fileCount.toLocaleString()} files</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setPreviewCat(cat)}
                    className="p-2 rounded-lg border border-slate-200 dark:border-navy-600 text-slate-500 hover:text-emerald-500"
                    title="Preview files"
                  >
                    <Eye className="h-4 w-4" />
                  </button>
                </div>
              </div>
            );
          })}

          <label className="flex items-center justify-between gap-3 p-4 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/50 cursor-pointer">
            <div className="flex items-center gap-3">
              <input
                type="checkbox"
                checked={includeRecycleBin}
                onChange={(e) => setIncludeRecycleBin(e.target.checked)}
                className="h-4 w-4 rounded accent-emerald-500"
              />
              <div>
                <div className="font-semibold text-sm text-slate-900 dark:text-white">
                  Empty Recycle Bin / Trash
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Permanently removes items already moved to your system Recycle Bin or Trash.
                </div>
              </div>
            </div>
            <div className="text-right shrink-0">
              <div className="font-bold text-sm font-mono text-amber-500">
                {formatBytes(summary?.recycleBinBytes ?? 0)}
              </div>
              <div className="text-[11px] text-slate-500">
                {(summary?.recycleBinCount ?? 0).toLocaleString()} items
              </div>
            </div>
          </label>
        </div>
      </div>

      {/* Interactive Large Files, SHA-256 Duplicates & Cleanup History */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-bold text-slate-900 dark:text-white">
              Large Files (&gt;100 MB) & SHA-256 Duplicates
            </h3>
            {summary?.duplicateGroups.length ? (
              <button
                type="button"
                disabled={busyFile !== null}
                onClick={handleCleanAllDuplicates}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-white text-[11px] font-bold disabled:opacity-50"
              >
                <Copy className="h-3 w-3" />
                {busyFile === 'ALL_DUPES' ? 'Cleaning...' : 'Clean All Extra Copies'}
              </button>
            ) : null}
          </div>

          {summary?.largeFiles.length ? (
            <div className="space-y-2 text-xs">
              <div className="font-semibold text-slate-700 dark:text-slate-300">
                Large Files in Downloads ({summary.largeFiles.length})
              </div>
              {summary.largeFiles.map((f) => (
                <div
                  key={f.path}
                  className="flex items-center justify-between gap-2 p-2.5 rounded-xl bg-slate-50 dark:bg-navy-800 border border-slate-200/70 dark:border-navy-700"
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-mono text-slate-800 dark:text-slate-200">{f.path}</div>
                    <div className="font-semibold text-amber-500 mt-0.5">{formatBytes(f.sizeBytes)}</div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => api.revealInExplorer(f.path)}
                      className="p-1.5 rounded-lg border border-slate-300 dark:border-navy-600 text-slate-500 hover:text-sky-500"
                      title="Open in File Explorer"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                    </button>
                    {confirmTrashPath === f.path ? (
                      <>
                        <button
                          type="button"
                          disabled={busyFile === f.path}
                          onClick={() => handleTrashLargeFile(f.path)}
                          className="px-2 py-1 rounded-lg bg-rose-500 hover:bg-rose-600 text-white text-[10px] font-bold"
                        >
                          {busyFile === f.path ? '...' : 'Confirm'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmTrashPath(null)}
                          className="px-2 py-1 rounded-lg bg-slate-200 dark:bg-navy-700 text-[10px]"
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmTrashPath(f.path)}
                        className="px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-500 text-[10px] font-semibold"
                        title="Move safely to Recycle Bin"
                      >
                        Recycle Bin
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">No oversized files (&gt;100 MB) detected in Downloads.</p>
          )}

          {summary?.duplicateGroups.length ? (
            <div className="pt-3 border-t border-slate-200 dark:border-navy-700 space-y-2 text-xs max-h-72 overflow-y-auto">
              <div className="font-semibold text-slate-700 dark:text-slate-300">
                SHA-256 Verified Duplicates ({summary.duplicateGroups.length} groups •{' '}
                <span className="text-emerald-500">{formatBytes(summary.duplicateSavingsBytes ?? 0)} recoverable</span>)
              </div>
              {summary.duplicateGroups.map((g) => (
                <div
                  key={g.sha256}
                  className="p-3 rounded-xl bg-slate-50 dark:bg-navy-800 border border-slate-200/70 dark:border-navy-700 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-emerald-500">
                      {formatBytes(g.sizeBytes)} × {g.files.length} copies
                    </span>
                    <button
                      type="button"
                      disabled={busyFile !== null}
                      onClick={() => handleCleanDuplicateGroup(g.files, g.sha256)}
                      className="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-600 dark:text-emerald-300 text-[10px] font-bold disabled:opacity-50"
                    >
                      {busyFile === g.sha256 ? 'Moving...' : `Remove ${g.files.length - 1} Extra (Keep 1)`}
                    </button>
                  </div>
                  <div className="text-[11px] font-mono text-slate-600 dark:text-slate-300 truncate">
                    <span className="text-emerald-500 font-semibold">[Keep]</span> {g.files[0]}
                  </div>
                  {g.files.slice(1).map((dup) => (
                    <div key={dup} className="text-[11px] font-mono text-slate-500 truncate">
                      <span className="text-amber-500 font-semibold">[Extra]</span> {dup}
                    </div>
                  ))}
                </div>
              ))}
            </div>
          ) : null}
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 space-y-3">
          <h3 className="font-bold text-slate-900 dark:text-white">Cleanup History</h3>
          {history.length === 0 ? (
            <p className="text-xs text-slate-500">No cleanup operations recorded yet.</p>
          ) : (
            <div className="space-y-2 max-h-96 overflow-y-auto">
              {history.map((h) => (
                <div
                  key={h.id}
                  className="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-50 dark:bg-navy-800/60 text-xs"
                >
                  <div className="min-w-0 pr-2">
                    <div className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                      {h.categories}
                    </div>
                    <div className="text-slate-500">{formatDate(h.executedAt)}</div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="font-mono font-bold text-emerald-500">
                      {formatBytes(h.bytesRecovered)}
                    </div>
                    <div className="text-slate-500">{h.filesRemoved} files</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* File Preview Modal */}
      {previewCat && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-lg text-slate-900 dark:text-white">
                File Preview — {previewCat.name}
              </h3>
              <button
                type="button"
                onClick={() => setPreviewCat(null)}
                className="text-xs px-3 py-1.5 rounded-lg border border-slate-300 dark:border-navy-600"
              >
                Close
              </button>
            </div>
            <div className="max-h-72 overflow-y-auto space-y-1.5 text-xs font-mono">
              {previewCat.sampleFiles.length === 0 ? (
                <p className="text-slate-500">No sample files to preview in this category.</p>
              ) : (
                previewCat.sampleFiles.map((f) => (
                  <div key={f.path} className="flex justify-between gap-3 p-2 rounded-lg bg-slate-100 dark:bg-navy-800">
                    <span className="truncate">{f.path}</span>
                    <span className="shrink-0 text-emerald-500">{formatBytes(f.sizeBytes)}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Confirmation Modal */}
      {confirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
            <div className="flex items-center gap-3">
              <ShieldCheck className="h-6 w-6 text-emerald-500" />
              <h3 className="font-bold text-lg text-slate-900 dark:text-white">Confirm System Cleanup</h3>
            </div>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              You are about to clean <strong>{selectedIds.length}</strong> safe file category(ies)
              {includeRecycleBin ? ' + Recycle Bin' : ''} (estimated{' '}
              <strong>{formatBytes(selectedBytes)}</strong>). Protected system files and personal documents are never touched.
            </p>
            <div className="flex justify-end gap-3">
              <button
                type="button"
                onClick={() => setConfirmOpen(false)}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-sm"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={executeClean}
                className="px-5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold"
              >
                Confirm & Clean
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
