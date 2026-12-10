import React, { useState } from 'react';
import { X } from 'lucide-react';
import type { DeviceCategory, ManualDeviceInput, NetworkDevice } from '@/types';
import { DEVICE_CATEGORY_LABELS } from '@/lib/format';

interface AddDeviceModalProps {
  initial?: NetworkDevice | null;
  onClose: () => void;
  onSave: (input: ManualDeviceInput) => Promise<void>;
}

const CATEGORIES = Object.keys(DEVICE_CATEGORY_LABELS) as DeviceCategory[];

export const AddDeviceModal: React.FC<AddDeviceModalProps> = ({ initial, onClose, onSave }) => {
  const [name, setName] = useState(initial?.name ?? '');
  const [category, setCategory] = useState<DeviceCategory>(initial?.category ?? 'windows_pc');
  const [manufacturer, setManufacturer] = useState(initial?.manufacturer ?? '');
  const [modelNumber, setModelNumber] = useState(initial?.modelNumber ?? '');
  const [ipAddress, setIpAddress] = useState(initial?.ipAddress ?? '');
  const [macAddress, setMacAddress] = useState(initial?.macAddress ?? '');
  const [notes, setNotes] = useState(initial?.notes ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError('Please enter a device name.');
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSave({
        id: initial?.id ?? null,
        name: name.trim(),
        category,
        manufacturer: manufacturer.trim(),
        modelNumber: modelNumber.trim(),
        ipAddress: ipAddress.trim(),
        macAddress: macAddress.trim(),
        customIcon: null,
        notes: notes.trim(),
      });
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div className="w-full max-w-lg rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-navy-700">
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            {initial ? 'Edit Network Device' : 'Add Network Device Manually'}
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="rounded-lg bg-red-500/15 border border-red-500/40 px-3 py-2 text-sm text-red-600 dark:text-red-300">
              {error}
            </div>
          )}

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
              Device Name *
            </label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Living Room Printer, Mom's iPad"
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
                Device Category
              </label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as DeviceCategory)}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2.5 text-sm text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {DEVICE_CATEGORY_LABELS[c]}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
                Manufacturer
              </label>
              <input
                type="text"
                value={manufacturer}
                onChange={(e) => setManufacturer(e.target.value)}
                placeholder="Apple, HP, Samsung..."
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
                IP Address (Optional)
              </label>
              <input
                type="text"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                placeholder="192.168.1.50"
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm font-mono text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
                MAC Address (Optional)
              </label>
              <input
                type="text"
                value={macAddress}
                onChange={(e) => setMacAddress(e.target.value)}
                placeholder="AA:BB:CC:DD:EE:FF"
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm font-mono text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
              Model Number (Optional)
            </label>
            <input
              type="text"
              value={modelNumber}
              onChange={(e) => setModelNumber(e.target.value)}
              placeholder="e.g. LaserJet M404dn"
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
              Notes
            </label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Location, owner, or security verification notes..."
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <p className="text-xs text-slate-500 dark:text-slate-400">
            Note: Manually registered devices are saved in SQLite and automatically merged if discovered on your network. Registering a device does not claim endpoint protection until verified.
          </p>

          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-navy-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20 disabled:opacity-50"
            >
              {saving ? 'Saving...' : initial ? 'Save Changes' : 'Add Device'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
