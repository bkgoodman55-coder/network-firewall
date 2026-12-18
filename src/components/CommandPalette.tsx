import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Award,
  FileText,
  Gauge,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  Network,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import type { NavSection } from '@/types';

interface CommandItem {
  id: string;
  label: string;
  description: string;
  group: 'Quick Actions' | 'Modules';
  section: NavSection;
  action?: 'smart-scan' | 'quick-scan' | 'full-scan';
  icon: React.ComponentType<{ className?: string }>;
}

const COMMANDS: CommandItem[] = [
  { id: 'act-smart', label: 'Run 16-Point Smart Scan', description: 'Check malware, caches, firewall, extensions & LAN devices', group: 'Quick Actions', section: 'smart-scan', action: 'smart-scan', icon: Sparkles },
  { id: 'act-quick', label: 'Run Quick Virus Scan', description: 'Scan Downloads, Desktop & Temp folders immediately', group: 'Quick Actions', section: 'antivirus', action: 'quick-scan', icon: Shield },
  { id: 'act-full', label: 'Run Full System Scan', description: 'Deep scan across user profile and temporary directories', group: 'Quick Actions', section: 'antivirus', action: 'full-scan', icon: ShieldAlert },
  { id: 'nav-dash', label: 'Dashboard', description: 'Live system security score, CPU/RAM sparklines & overview', group: 'Modules', section: 'dashboard', icon: LayoutDashboard },
  { id: 'nav-av', label: 'Antivirus & Real-Time Shield', description: 'Live alerts, exclusions, AV self-test & browser extensions', group: 'Modules', section: 'antivirus', icon: Shield },
  { id: 'nav-vault', label: 'Password Vault', description: 'Zero-Knowledge AES-256-GCM credential protection', group: 'Modules', section: 'vault', icon: KeyRound },
  { id: 'nav-quar', label: 'Quarantine Vault', description: 'Inspect, restore, or permanently delete isolated threats', group: 'Modules', section: 'quarantine', icon: Trash2 },
  { id: 'nav-clean', label: 'Smart System Cleanup', description: 'Multi-browser cache, Recycle Bin & SHA-256 duplicate cleaner', group: 'Modules', section: 'cleanup', icon: HardDrive },
  { id: 'nav-perf', label: 'Performance Optimization', description: 'Power plans, DNS flush, startup apps & top processes', group: 'Modules', section: 'performance', icon: Gauge },
  { id: 'nav-fw', label: 'Network Firewall', description: 'Defender profiles, Secure DNS, live connections & app blocker', group: 'Modules', section: 'firewall', icon: Activity },
  { id: 'nav-dev', label: 'Connected Network Devices', description: 'Wi-Fi topology, SSDP discovery, live ping & 12-port audit', group: 'Modules', section: 'devices', icon: Network },
  { id: 'nav-rep', label: 'Security Reports', description: 'Generate & export printable security audit reports', group: 'Modules', section: 'reports', icon: FileText },
  { id: 'nav-lic', label: 'Protection Plan & License', description: 'Activate or inspect your Network Firewall license key', group: 'Modules', section: 'license', icon: Award },
  { id: 'nav-set', label: 'Settings & Scheduled Reminders', description: 'Startup, 5-min reminders, Admin Password Lock & theme', group: 'Modules', section: 'settings', icon: Settings },
];

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onSelect: (section: NavSection, action?: CommandItem['action']) => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({ open, onClose, onSelect }) => {
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (open) setQuery('');
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return COMMANDS;
    return COMMANDS.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q),
    );
  }, [query]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/65 backdrop-blur-sm pt-20 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-slate-200 dark:border-white/15 bg-white dark:bg-[#0e1422] shadow-2xl overflow-hidden nf-page-enter"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-slate-200 dark:border-white/10">
          <Search className="h-4 w-4 text-emerald-500 shrink-0" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'Enter' && filtered[0]) {
                onSelect(filtered[0].section, filtered[0].action);
                onClose();
              }
            }}
            placeholder="Jump to any module or run an action (e.g. Smart Scan, Vault, Cleanup)..."
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500">
              No matching command or module found.
            </div>
          ) : (
            filtered.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelect(item.section, item.action);
                    onClose();
                  }}
                  className="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-left hover:bg-slate-100 dark:hover:bg-white/[0.06] transition group"
                >
                  <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-500 group-hover:bg-emerald-500 group-hover:text-white transition">
                    <Icon className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                      {item.label}
                    </div>
                    <div className="text-[11px] text-slate-500 truncate">{item.description}</div>
                  </div>
                  <span className="text-[10px] px-2 py-0.5 rounded bg-slate-200/70 dark:bg-white/[0.06] text-slate-500 shrink-0">
                    {item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-2 border-t border-slate-200 dark:border-white/10 bg-slate-50 dark:bg-white/[0.02] flex items-center justify-between text-[11px] text-slate-500">
          <span>Press Enter to select • Esc to close</span>
          <span className="font-mono">Ctrl + K</span>
        </div>
      </div>
    </div>
  );
};
