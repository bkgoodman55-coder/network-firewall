import React, { useEffect, useState } from 'react';
import { CheckCircle2, Eye, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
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
    summary?.categories
      .filter((c) => selectedIds.includes(c.id))
      .reduce((acc, c) => acc + c.totalBytes, 0) ?? 0;

  const executeClean = async () => {
    setConfirmOpen(false);
    setCleaning(true);
    try {
      const res = await api.runCleanup(selectedIds, includeRecycleBin);
      setLastResult(res);
      await runScan();
    } finally {
      setCleaning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-900 dark:text-white">System Cleanup</h1>
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
              Safely recover disk space. Essential OS files, Documents, Pictures, and browser passwords are strictly protected.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={runScan}
              disabled={scanning}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium"
            >
              <RefreshCw className={`h-4 w-4 ${scanning ? 'animate-spin' : ''}`} /> Rescan
            </button>
            <button
              type="button"
              disabled={cleaning || (selectedIds.length === 0 && !includeRecycleBin)}
              onClick={() => setConfirmOpen(true)}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20 disabled:opacity-50"
            >
              <Trash2 className="h-4 w-4" /> Clean Selected ({formatBytes(selectedBytes)})
            </button>
          </div>
        </div>

        {lastResult && (
          <div className="mt-4 rounded-xl bg-emerald-500/15 border border-emerald-500/30 p-4 text-sm text-emerald-700 dark:text-emerald-300 flex items-center gap-3">
            <CheckCircle2 className="h-5 w-5 shrink-0" />
            <div>
              <strong>Cleanup complete:</strong> Removed {lastResult.filesRemoved.toLocaleString()} files and recovered{' '}
              <strong>{formatBytes(lastResult.bytesRecovered)}</strong> ({lastResult.filesSkipped} in-use/protected files safely skipped).
            </div>
          </div>
        )}

        {/* Categories */}
        <div className="mt-6 space-y-2.5">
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
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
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

          <label className="flex items-center gap-3 p-4 rounded-xl border border-slate-200 dark:border-navy-700 bg-slate-50 dark:bg-navy-800/50 cursor-pointer">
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
          </label>
        </div>
      </div>

      {/* Large Files, Duplicates & History */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 space-y-3">
          <h3 className="font-bold text-slate-900 dark:text-white">
            Large Files (&gt;100 MB) & Duplicate Groups
          </h3>
          {summary?.largeFiles.length ? (
            <div className="space-y-1.5 text-xs">
              {summary.largeFiles.map((f) => (
                <div key={f.path} className="flex justify-between gap-2 px-3 py-2 rounded-lg bg-slate-50 dark:bg-navy-800">
                  <span className="truncate font-mono">{f.path}</span>
                  <span className="font-semibold text-amber-500 shrink-0">{formatBytes(f.sizeBytes)}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">No oversized files detected in Downloads.</p>
          )}
          {summary?.duplicateGroups.length ? (
            <div className="pt-2 border-t border-slate-200 dark:border-navy-700 space-y-1.5 text-xs">
              <div className="font-semibold text-slate-700 dark:text-slate-300">
                SHA-256 Verified Duplicates ({summary.duplicateGroups.length} groups)
              </div>
              {summary.duplicateGroups.map((g) => (
                <div key={g.sha256} className="p-2.5 rounded-lg bg-slate-50 dark:bg-navy-800">
                  <div className="font-mono text-emerald-500">{formatBytes(g.sizeBytes)} × {g.files.length} copies</div>
                  <div className="truncate text-slate-500">{g.files[0]}</div>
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
            <div className="space-y-2 max-h-60 overflow-y-auto">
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
              You are about to clean <strong>{selectedIds.length}</strong> safe file category(ies) (estimated{' '}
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
