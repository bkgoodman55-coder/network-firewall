import React, { useEffect, useState } from 'react';
import { Award, CheckCircle2, KeyRound, Lock, ShieldAlert } from 'lucide-react';
import type { LicenseInfo } from '@/types';
import { api } from '@/lib/ipc';
import { formatDate } from '@/lib/format';

export const LicenseView: React.FC<{ onLicenseUpdated?: () => void }> = ({ onLicenseUpdated }) => {
  const [license, setLicense] = useState<LicenseInfo | null>(null);
  const [customerName, setCustomerName] = useState('');
  const [licenseKey, setLicenseKey] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [activating, setActivating] = useState(false);

  const load = async () => {
    const info = await api.getLicenseInfo();
    setLicense(info);
    setCustomerName(info.customerName === 'Unactivated Evaluation' ? '' : info.customerName);
  };

  useEffect(() => {
    load();
  }, []);

  const handleActivate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!licenseKey.trim()) {
      setError('Please enter your official Network Firewall license key.');
      return;
    }
    setError(null);
    setSuccess(null);
    setActivating(true);
    try {
      const updated = await api.activateLicense(customerName, licenseKey);
      setLicense(updated);
      setSuccess(`License verified & activated: ${updated.planLabel}`);
      setLicenseKey('');
      onLicenseUpdated?.();
    } catch (err) {
      setError(String(err).replace(/^Error:\s*/i, ''));
    } finally {
      setActivating(false);
    }
  };

  if (!license) return <div className="p-8 text-slate-400">Loading license details...</div>;

  const isActivePaid = license.status === 'active';

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
          Protection Plan & License Activation
        </h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Cryptographically verified offline license validation with hardware endpoint binding.
        </p>
      </div>

      {/* Active License Status Card */}
      <div className="rounded-2xl border border-emerald-500/30 bg-gradient-to-br from-white to-slate-50 dark:from-navy-900 dark:to-navy-950 p-6 space-y-5 shadow-lg">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={`p-3.5 rounded-2xl ${
                isActivePaid
                  ? 'bg-emerald-500/20 text-emerald-400 ring-1 ring-emerald-500/40'
                  : 'bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/30'
              }`}
            >
              <Award className="h-8 w-8" />
            </div>
            <div>
              <span
                className={`inline-block px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider mb-1 ${
                  isActivePaid
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : 'bg-amber-500/15 text-amber-400'
                }`}
              >
                {license.status.replace('_', ' ')}
              </span>
              <h2 className="text-xl font-bold text-slate-900 dark:text-white">
                {license.planLabel}
              </h2>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Licensed to <strong>{license.customerName}</strong> • Key:{' '}
                <span className="font-mono text-slate-700 dark:text-slate-200">
                  {license.licenseKey}
                </span>
              </div>
            </div>
          </div>
          <div className="text-left md:text-right text-xs text-slate-500 dark:text-slate-400 space-y-1">
            <div>
              <strong>Activated:</strong> {formatDate(license.activationDate)}
            </div>
            <div>
              <strong>Expires:</strong>{' '}
              {license.expirationDate ? formatDate(license.expirationDate) : 'Never (Lifetime)'}
            </div>
            <div>
              <strong>Remaining:</strong>{' '}
              <span className="font-bold text-emerald-500">
                {license.daysRemaining != null ? `${license.daysRemaining} days` : 'Unlimited'}
              </span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-slate-200 dark:border-navy-700/80">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2.5">
              Included Protection Modules
            </div>
            <ul className="space-y-1.5 text-sm text-slate-700 dark:text-slate-300">
              {license.coveredFeatures.map((f) => (
                <li key={f} className="flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> {f}
                </li>
              ))}
            </ul>
          </div>
          <div className="rounded-xl bg-slate-100/80 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700 p-4 space-y-2 text-xs text-slate-500 dark:text-slate-400">
            <div className="font-bold uppercase text-slate-700 dark:text-slate-200 flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-emerald-500" /> Registered Endpoint Details
            </div>
            <div>
              Computer Name:{' '}
              <strong className="text-slate-800 dark:text-slate-200">
                {license.registeredHostname}
              </strong>
            </div>
            <div>
              Hardware ID:{' '}
              <span className="font-mono text-slate-800 dark:text-slate-200">
                {license.machineFingerprint}
              </span>
            </div>
            <div>
              Cryptographic Check:{' '}
              <span className="text-emerald-500 font-semibold">
                {license.offlineVerified ? 'Verified (HMAC-SHA256 Signed)' : 'Pending'}
              </span>
            </div>
          </div>
        </div>

        <div className="rounded-xl bg-sky-500/10 border border-sky-500/30 p-3.5 text-xs text-sky-700 dark:text-sky-300 flex items-start gap-2.5">
          <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{license.osSecurityNote}</span>
        </div>
      </div>

      {/* Commercial License Key Activation Card (No self-keygen inside customer app) */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4 shadow-sm">
        <div className="flex items-center gap-2.5">
          <KeyRound className="h-5 w-5 text-emerald-500" />
          <div>
            <h3 className="font-bold text-slate-900 dark:text-white">
              Activate Purchased Protection Plan
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Enter the official license key issued by your Network Firewall administrator or vendor (supports 1-Year, 2-Year, 3-Year, 5-Year, and Lifetime plans).
            </p>
          </div>
        </div>

        {error && (
          <div className="rounded-xl bg-red-500/15 border border-red-500/30 px-4 py-2.5 text-sm text-red-500">
            {error}
          </div>
        )}
        {success && (
          <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-500">
            {success}
          </div>
        )}

        <form onSubmit={handleActivate} className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            value={customerName}
            onChange={(e) => setCustomerName(e.target.value)}
            placeholder="Customer / Organization Name"
            className="rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
          />
          <input
            type="text"
            required
            value={licenseKey}
            onChange={(e) => setLicenseKey(e.target.value)}
            placeholder="NF-3Y-XXXXXXXX-YYYYYYYY"
            className="rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3.5 py-2.5 text-sm font-mono uppercase text-slate-900 dark:text-white focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={activating}
            className="px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold shadow-lg shadow-emerald-500/20 disabled:opacity-50"
          >
            {activating ? 'Verifying Key...' : 'Activate License Key'}
          </button>
        </form>
      </div>
    </div>
  );
};
