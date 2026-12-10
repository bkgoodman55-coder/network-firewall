import React, { useEffect, useState } from 'react';
import { Clock, Globe, HelpCircle, Mail, Phone, Save } from 'lucide-react';
import type { BrandingConfig } from '@/types';
import { api } from '@/lib/ipc';

const FAQS = [
  {
    q: 'Does System Cleanup ever delete my personal documents, photos, or browser passwords?',
    a: 'No. Network Firewall enforces a strict protected-path list that blocks deletion inside Documents, Desktop, Pictures, System32, /System, SSH keys, and browser password/bookmark databases.',
  },
  {
    q: 'Why does a manually added network device show "Protection Not Verified"?',
    a: 'Discovering or manually registering a device on your Wi-Fi network identifies it on your topology map, but does not automatically install endpoint security on that device.',
  },
  {
    q: 'What happens to Windows Defender or macOS security if my Network Firewall license expires?',
    a: 'Your operating system native protections (Microsoft Defender, Windows Defender Firewall, macOS Gatekeeper & SIP) continue working unaffected. Application licensing only governs Network Firewall updates and support.',
  },
  {
    q: 'How can I test antivirus detection safely?',
    a: 'Create a plain text file containing the standard harmless EICAR test string and run a Custom File Scan. Network Firewall will detect it and let you test Quarantine and Restore safely.',
  },
];

export const HelpSupportView: React.FC<{ onBrandingSaved?: (b: BrandingConfig) => void }> = ({
  onBrandingSaved,
}) => {
  const [branding, setBranding] = useState<BrandingConfig | null>(null);
  const [editing, setEditing] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    api.getBranding().then(setBranding);
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!branding) return;
    const saved = await api.saveBranding(branding);
    setBranding(saved);
    setEditing(false);
    setSavedMsg('Company branding and support contact details updated.');
    onBrandingSaved?.(saved);
  };

  if (!branding) return <div className="p-8 text-slate-400">Loading support information...</div>;

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Help & Support</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Direct technical support contacts, documentation, and white-label branding configuration.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setEditing(!editing)}
          className="px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-navy-800"
        >
          {editing ? 'Cancel Branding Edit' : 'Configure Business Branding'}
        </button>
      </div>

      {savedMsg && (
        <div className="rounded-xl bg-emerald-500/15 border border-emerald-500/30 px-4 py-2.5 text-sm text-emerald-500">
          {savedMsg}
        </div>
      )}

      {/* Support Contact Card */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6">
        <h2 className="text-lg font-bold text-slate-900 dark:text-white mb-4">
          {branding.companyName}
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
          <div className="flex items-center gap-3 p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60">
            <Phone className="h-5 w-5 text-emerald-500" />
            <div>
              <div className="text-xs text-slate-500">Support Telephone</div>
              <div className="font-semibold">{branding.supportPhone}</div>
            </div>
          </div>
          <div className="flex items-center gap-3 p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60">
            <Mail className="h-5 w-5 text-sky-500" />
            <div>
              <div className="text-xs text-slate-500">Support Email</div>
              <div className="font-semibold">{branding.supportEmail}</div>
            </div>
          </div>
          <div className="flex items-center gap-3 p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60">
            <Globe className="h-5 w-5 text-teal-500" />
            <div>
              <div className="text-xs text-slate-500">Website</div>
              <div className="font-semibold">{branding.website}</div>
            </div>
          </div>
          <div className="flex items-center gap-3 p-3.5 rounded-xl bg-slate-50 dark:bg-navy-800/60">
            <Clock className="h-5 w-5 text-amber-500" />
            <div>
              <div className="text-xs text-slate-500">Support Availability</div>
              <div className="font-semibold text-xs">{branding.supportHours}</div>
            </div>
          </div>
        </div>
      </div>

      {/* Admin White-Label Branding Editor (no recompilation needed) */}
      {editing && (
        <form
          onSubmit={handleSave}
          className="rounded-2xl border border-emerald-500/30 bg-white dark:bg-navy-900 p-6 space-y-4"
        >
          <h3 className="font-bold text-slate-900 dark:text-white">
            Administrator Branding Configuration (Runtime Override)
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Company Name</label>
              <input
                type="text"
                value={branding.companyName}
                onChange={(e) => setBranding({ ...branding, companyName: e.target.value })}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Support Phone</label>
              <input
                type="text"
                value={branding.supportPhone}
                onChange={(e) => setBranding({ ...branding, supportPhone: e.target.value })}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Support Email</label>
              <input
                type="email"
                value={branding.supportEmail}
                onChange={(e) => setBranding({ ...branding, supportEmail: e.target.value })}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-500 mb-1">Website</label>
              <input
                type="text"
                value={branding.website}
                onChange={(e) => setBranding({ ...branding, website: e.target.value })}
                className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
              />
            </div>
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-500 mb-1">Support Hours</label>
            <input
              type="text"
              value={branding.supportHours}
              onChange={(e) => setBranding({ ...branding, supportHours: e.target.value })}
              className="w-full rounded-xl border border-slate-300 dark:border-navy-600 bg-slate-50 dark:bg-navy-800 px-3 py-2 text-sm"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold"
          >
            <Save className="h-4 w-4" /> Save Branding
          </button>
        </form>
      )}

      {/* FAQs */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <HelpCircle className="h-5 w-5 text-emerald-500" />
          <h3 className="font-bold text-slate-900 dark:text-white">Frequently Asked Questions</h3>
        </div>
        <div className="space-y-3">
          {FAQS.map((f) => (
            <div key={f.q} className="p-4 rounded-xl bg-slate-50 dark:bg-navy-800/60">
              <div className="font-semibold text-sm text-slate-900 dark:text-white">{f.q}</div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">{f.a}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
