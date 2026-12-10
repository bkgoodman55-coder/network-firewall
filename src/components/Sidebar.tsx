import React from 'react';
import {
  Activity,
  Archive,
  Award,
  FileText,
  Gauge,
  HelpCircle,
  KeyRound,
  LayoutDashboard,
  Network,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { NavSection } from '@/types';
import { BrandLogo } from '@/components/BrandLogo';

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  companyName: string;
  securityStatus: 'protected' | 'attention' | 'critical';
  securityScore?: number;
  quarantineCount: number;
  demoMode: boolean;
}

const NAV_GROUPS: {
  title: string;
  items: { id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }[];
}[] = [
  {
    title: 'Core Protection',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'smart-scan', label: 'Smart Scan', icon: Sparkles },
      { id: 'antivirus', label: 'Antivirus', icon: ShieldAlert },
      { id: 'vault', label: 'Password Vault', icon: KeyRound },
      { id: 'quarantine', label: 'Quarantine', icon: Archive },
    ],
  },
  {
    title: 'System & Network',
    items: [
      { id: 'cleanup', label: 'System Cleanup', icon: Trash2 },
      { id: 'performance', label: 'Performance', icon: Gauge },
      { id: 'firewall', label: 'Network Firewall', icon: Activity },
      { id: 'devices', label: 'Connected Devices', icon: Network },
    ],
  },
  {
    title: 'Management',
    items: [
      { id: 'reports', label: 'Security Reports', icon: FileText },
      { id: 'license', label: 'Protection Plan', icon: Award },
      { id: 'settings', label: 'Settings', icon: Settings },
      { id: 'support', label: 'Help & Support', icon: HelpCircle },
    ],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({
  active,
  onSelect,
  companyName,
  securityStatus,
  securityScore = 100,
  quarantineCount,
  demoMode,
}) => {
  const statusColor =
    securityStatus === 'protected'
      ? 'bg-emerald-500'
      : securityStatus === 'attention'
      ? 'bg-amber-500'
      : 'bg-red-500';

  return (
    <aside className="w-[264px] shrink-0 border-r nf-sidebar flex flex-col select-none transition-colors duration-200">
      {/* Premium Faceted Shield Brand Header */}
      <div className="px-5 py-5 border-b border-slate-200/80 dark:border-white/[0.07] flex items-center gap-3.5">
        <div className="relative shrink-0">
          <BrandLogo size={44} className="drop-shadow-lg" />
          <span
            className={`absolute -bottom-0.5 -right-0.5 h-3.5 w-3.5 rounded-full ring-2 ring-white dark:ring-[#0D0F15] ${statusColor}`}
          />
        </div>
        <div className="min-w-0">
          <div className="font-extrabold text-[15px] tracking-tight text-slate-900 dark:text-white truncate">
            Network Firewall
          </div>
          <div className="text-[11px] font-medium text-blue-600 dark:text-blue-400 truncate">
            {companyName}
          </div>
        </div>
      </div>

      {demoMode && (
        <div className="mx-3 mt-3 rounded-xl bg-amber-500/15 border border-amber-500/40 px-3 py-2 text-[11px] font-bold text-amber-600 dark:text-amber-300 flex items-center gap-2">
          <Radar className="h-3.5 w-3.5 shrink-0 animate-spin" />
          <span>DEMO MODE ACTIVE</span>
        </div>
      )}

      {/* Grouped Navigation */}
      <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <div className="px-3 mb-1.5 text-[10px] font-bold uppercase tracking-widest text-slate-400 dark:text-slate-500">
              {group.title}
            </div>
            <div className="space-y-0.5">
              {group.items.map(({ id, label, icon: Icon }) => {
                const isActive = active === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => onSelect(id)}
                    className={`relative w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-[13px] font-semibold transition-all ${
                      isActive
                        ? 'bg-blue-500/12 text-blue-700 dark:text-blue-300 border border-blue-500/25 shadow-sm'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-white/[0.05] border border-transparent'
                    }`}
                  >
                    {isActive && (
                      <span className="absolute left-0 top-2 bottom-2 w-1 rounded-r-full bg-blue-500" />
                    )}
                    <span className="flex items-center gap-3">
                      <Icon
                        className={`h-4 w-4 ${
                          isActive ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400 dark:text-slate-500'
                        }`}
                      />
                      <span>{label}</span>
                    </span>
                    {id === 'quarantine' && quarantineCount > 0 && (
                      <span className="px-2 py-0.5 text-[11px] font-bold rounded-full bg-red-500/20 text-red-500">
                        {quarantineCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Bottom Trust Score Pill */}
      <div className="p-3 border-t border-slate-200/80 dark:border-slate-800/80">
        <div className="rounded-xl bg-slate-100/90 dark:bg-slate-900/90 border border-slate-200/80 dark:border-slate-800 px-3.5 py-2.5 flex items-center justify-between">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
              Endpoint Trust
            </div>
            <div className="text-xs font-bold text-slate-800 dark:text-slate-100 flex items-center gap-1.5 mt-0.5">
              <span className={`h-2 w-2 rounded-full ${statusColor}`} />
              {securityStatus === 'protected'
                ? 'Protected'
                : securityStatus === 'attention'
                ? 'Attention'
                : 'Action Needed'}
            </div>
          </div>
          <div className="text-right">
            <div className="text-lg font-extrabold font-mono text-emerald-500 leading-none">
              {securityScore}
            </div>
            <div className="text-[10px] text-slate-400">/ 100</div>
          </div>
        </div>
      </div>
    </aside>
  );
};
