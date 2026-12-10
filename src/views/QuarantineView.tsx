import React, { useEffect, useState } from 'react';
import { Archive, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import type { QuarantineItem } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate } from '@/lib/format';

export const QuarantineView: React.FC<{ onCountChange?: (count: number) => void }> = ({
  onCountChange,
}) => {
  const [items, setItems] = useState<QuarantineItem[]>([]);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const list = await api.listQuarantine();
    setItems(list);
    onCountChange?.(list.filter((i) => !i.restored).length);
  };

  useEffect(() => {
    load();
  }, []);

  const handleRestore = async (id: string) => {
    const path = await api.restoreQuarantine(id);
    setMsg(`Restored file to ${path}`);
    await load();
  };

  const handleDelete = async (id: string) => {
    await api.deleteQuarantine(id);
    setMsg('Permanently deleted quarantined item.');
    await load();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Quarantine Vault</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Isolated threats are obfuscated and neutralized inside the encrypted local vault. Restore false positives or delete permanently.
        </p>
      </div>

      {msg && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300">
          {msg}
        </div>
      )}

      {items.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-10 text-center">
          <ShieldCheck className="h-12 w-12 text-emerald-500 mx-auto mb-3" />
          <div className="font-bold text-lg text-slate-900 dark:text-white">Quarantine Is Empty</div>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            No isolated threats are currently held in your quarantine vault.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div
              key={item.id}
              className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-5 flex flex-col md:flex-row md:items-center justify-between gap-4"
            >
              <div className="flex items-start gap-3 min-w-0">
                <div className="p-2.5 rounded-xl bg-red-500/15 text-red-500 shrink-0">
                  <Archive className="h-5 w-5" />
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-slate-900 dark:text-white">{item.threatName}</span>
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold uppercase bg-red-500/15 text-red-500">
                      {item.severity}
                    </span>
                    {item.restored && (
                      <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-500">
                        Restored
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-slate-500 truncate mt-0.5">
                    Original: {item.originalPath}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {formatBytes(item.fileSize)} • Quarantined {formatDate(item.quarantinedAt)} • SHA-256:{' '}
                    {item.sha256.slice(0, 16)}…
                  </div>
                </div>
              </div>
              <div className="flex gap-2 shrink-0">
                {!item.restored && (
                  <button
                    type="button"
                    onClick={() => handleRestore(item.id)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
                  >
                    <RotateCcw className="h-3.5 w-3.5" /> Restore
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => handleDelete(item.id)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-red-500/15 text-red-500 hover:bg-red-500 hover:text-white text-xs font-semibold transition"
                >
                  <Trash2 className="h-3.5 w-3.5" /> Delete Permanently
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
