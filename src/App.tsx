import React, { useEffect, useState } from 'react';
import { Bell, Minus, Moon, Radar, Search, Square, Sun, X } from 'lucide-react';
import type {
  AppSettings,
  BrandingConfig,
  NavSection,
  NotificationItem,
  SystemOverview,
} from '@/types';
import { api, isTauriRuntime } from '@/lib/ipc';
import { Sidebar } from '@/components/Sidebar';
import { CommandPalette } from '@/components/CommandPalette';
import { DashboardView } from '@/views/DashboardView';
import { SmartScanView } from '@/views/SmartScanView';
import { AntivirusView } from '@/views/AntivirusView';
import { CleanupView } from '@/views/CleanupView';
import { PerformanceView } from '@/views/PerformanceView';
import { FirewallView } from '@/views/FirewallView';
import { NetworkDevicesView } from '@/views/NetworkDevicesView';
import { QuarantineView } from '@/views/QuarantineView';
import { PasswordVaultView } from '@/views/PasswordVaultView';
import { ReportsView } from '@/views/ReportsView';
import { LicenseView } from '@/views/LicenseView';
import { SettingsView } from '@/views/SettingsView';

export function App() {
  const [section, setSection] = useState<NavSection>('dashboard');
  const [overview, setOverview] = useState<SystemOverview | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [branding, setBranding] = useState<BrandingConfig | null>(null);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [notifOpen, setNotifOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [quarantineCount, setQuarantineCount] = useState(0);
  const [loadingOverview, setLoadingOverview] = useState(false);
  const [autoSmartScan, setAutoSmartScan] = useState(false);
  const [pendingAvScan, setPendingAvScan] = useState<'quick' | 'full' | null>(null);
  const [cpuHistory, setCpuHistory] = useState<number[]>([]);
  const [ramHistory, setRamHistory] = useState<number[]>([]);
  const [themePreset, setThemePreset] = useState<'sapphire' | 'emerald' | 'amethyst' | 'light'>(() => {
    try {
      const saved = localStorage.getItem('nf_theme_preset');
      if (saved === 'sapphire' || saved === 'emerald' || saved === 'amethyst' || saved === 'light') {
        return saved;
      }
    } catch {}
    return 'sapphire';
  });

  const pushTelemetryPoint = (ov: SystemOverview) => {
    setOverview(ov);
    setCpuHistory((prev) => [...prev.slice(-19), ov.cpuUsagePercent]);
    setRamHistory((prev) => [...prev.slice(-19), ov.ramUsagePercent]);
  };

  const refreshCore = async () => {
    setLoadingOverview(true);
    try {
      const [ov, setts, br, q, notifs] = await Promise.all([
        api.getSystemOverview(),
        api.getSettings(),
        api.getBranding(),
        api.listQuarantine(),
        api.listNotifications(),
      ]);
      pushTelemetryPoint(ov);
      setSettings(setts);
      setBranding(br);
      setQuarantineCount(q.filter((i) => !i.restored).length);
      setNotifications(notifs);
    } finally {
      setLoadingOverview(false);
    }
  };

  useEffect(() => {
    refreshCore();
    const unsubTel = window.networkFirewallDesktop?.onTelemetryUpdated?.(() => {
      api.getSystemOverview().then(pushTelemetryPoint).catch(() => {});
    });
    const unsubNav = window.networkFirewallDesktop?.onNavigate?.((target) => {
      setSection(target);
    });
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      unsubTel?.();
      unsubNav?.();
      window.removeEventListener('keydown', onKey);
    };
  }, []);

  // Auto-refresh live telemetry every 3 seconds on Dashboard (non-blocking <15ms call)
  useEffect(() => {
    if (section !== 'dashboard') return;
    const timer = setInterval(() => {
      api.getSystemOverview().then(pushTelemetryPoint).catch(() => {});
    }, 3000);
    return () => clearInterval(timer);
  }, [section]);

  useEffect(() => {
    const isLight = settings?.theme === 'light' || themePreset === 'light';
    const root = document.documentElement;
    if (isLight) {
      root.classList.remove('dark');
      root.setAttribute('data-theme', 'light');
    } else {
      root.classList.add('dark');
      root.setAttribute('data-theme', themePreset);
    }
  }, [settings?.theme, themePreset]);

  const selectThemePreset = async (preset: 'sapphire' | 'emerald' | 'amethyst' | 'light') => {
    setThemePreset(preset);
    try {
      localStorage.setItem('nf_theme_preset', preset);
    } catch {}
    if (settings) {
      const nextTheme = preset === 'light' ? 'light' : 'dark';
      if (settings.theme !== nextTheme) {
        await handleSaveSettings({ ...settings, theme: nextTheme });
      }
    }
  };

  const handleSaveSettings = async (next: AppSettings) => {
    // Apply optimistically right away so theme switches in 0ms!
    setSettings(next);
    const saved = await api.saveSettings(next);
    setSettings(saved);
    refreshCore();
  };

  const handleQuickAction = (action: 'smart' | 'quick' | 'full') => {
    if (action === 'smart') {
      setAutoSmartScan(true);
      setSection('smart-scan');
    } else {
      setPendingAvScan(action);
      setSection('antivirus');
    }
  };

  const toggleTheme = async () => {
    const isLight = settings?.theme === 'light' || themePreset === 'light';
    await selectThemePreset(isLight ? 'sapphire' : 'light');
  };

  const handleDismissNotif = async (id: string) => {
    await api.dismissNotification(id);
    setNotifications((prev) => prev.filter((n) => n.id !== id));
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#F8FAFC] dark:bg-[#090A0F] cyber-canvas text-slate-900 dark:text-slate-100 transition-colors duration-200">
      <Sidebar
        active={section}
        onSelect={setSection}
        companyName={branding?.companyName ?? 'Network Firewall Security'}
        securityStatus={overview?.securityStatus ?? 'protected'}
        securityScore={overview?.securityScore ?? 100}
        quarantineCount={quarantineCount}
        demoMode={settings?.demoMode ?? false}
      />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Seamless Integrated Frameless Desktop Command Bar */}
        <header
          onDoubleClick={() => window.networkFirewallDesktop?.windowControl?.('maximize')}
          className="h-14 shrink-0 border-b nf-header backdrop-blur-md pl-5 pr-3 py-2 flex items-center justify-between gap-3 no-print transition-colors duration-200 app-drag select-none"
        >
          <div className="flex items-center gap-3 min-w-0">
            <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/12 border border-emerald-500/30 text-emerald-600 dark:text-emerald-400 text-[11px] font-bold tracking-wide nf-shield-aura shrink-0">
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
              </span>
              {overview?.securityStatus === 'protected' ? 'SHIELD ACTIVE' : 'REVIEW NEEDED'}
            </span>
            <span className="text-xs font-semibold text-slate-500 dark:text-slate-400 hidden lg:inline truncate">
              {overview?.hostname ? `${overview.hostname} • ${overview.osVersion}` : 'Network Firewall Enterprise'}
            </span>
            {!isTauriRuntime() && (
              <span className="px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-500 text-[11px] font-bold">
                Preview
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 app-no-drag shrink-0">
            {/* Global Ctrl+K Quick Command Pill */}
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden sm:inline-flex items-center gap-2 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-white/10 bg-slate-100/70 dark:bg-white/[0.04] hover:bg-slate-200/70 dark:hover:bg-white/[0.08] text-xs text-slate-500 dark:text-slate-400 transition"
              title="Open Quick Command Palette (Ctrl+K)"
            >
              <Search className="h-3.5 w-3.5 text-emerald-500" />
              <span>Quick Actions…</span>
              <kbd className="px-1.5 py-0.5 rounded bg-white dark:bg-white/10 border border-slate-200 dark:border-white/10 text-[10px] font-mono text-slate-500 dark:text-slate-300">
                Ctrl+K
              </kbd>
            </button>
            {/* 4-Theme Studio Quick Switcher */}
            <div className="hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-xl border border-slate-200 dark:border-white/10 bg-slate-100/70 dark:bg-white/[0.03]">
              {(
                [
                  { id: 'sapphire', label: 'Carbon Sapphire', dot: '#3B82F6' },
                  { id: 'emerald', label: 'Cyber Emerald', dot: '#10B981' },
                  { id: 'amethyst', label: 'Royal Amethyst', dot: '#8B5CF6' },
                  { id: 'light', label: 'Porcelain Light', dot: '#F8FAFC' },
                ] as const
              ).map((t) => {
                const active =
                  (t.id === 'light' && (settings?.theme === 'light' || themePreset === 'light')) ||
                  (t.id !== 'light' && settings?.theme !== 'light' && themePreset === t.id);
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => selectThemePreset(t.id)}
                    title={`Switch to ${t.label} theme`}
                    className={`h-5 w-5 rounded-full border transition-transform ${
                      active
                        ? 'scale-110 ring-2 ring-blue-500 ring-offset-1 ring-offset-white dark:ring-offset-[#0E1017] border-white/60'
                        : 'border-slate-400/50 hover:scale-110'
                    }`}
                    style={{ backgroundColor: t.dot }}
                  />
                );
              })}
            </div>

            <button
              type="button"
              onClick={toggleTheme}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-white/10 bg-slate-50 dark:bg-white/[0.04] hover:bg-slate-100 dark:hover:bg-white/[0.08] text-xs font-semibold text-slate-700 dark:text-slate-200 transition"
              title="Switch between Dark and Light mode"
            >
              {settings?.theme === 'light' || themePreset === 'light' ? (
                <>
                  <Moon className="h-3.5 w-3.5 text-blue-500" /> Dark
                </>
              ) : (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" /> Light
                </>
              )}
            </button>

            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen(!notifOpen)}
                className="relative p-2 rounded-xl hover:bg-slate-100 dark:hover:bg-navy-800 text-slate-500 dark:text-slate-300"
                title="Security notifications"
              >
                <Bell className="h-4 w-4" />
                {notifications.length > 0 && (
                  <span className="absolute top-1 right-1 h-2 w-2 rounded-full bg-red-500" />
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 shadow-2xl p-4 z-40 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-sm">Security Notifications</span>
                    <button type="button" onClick={() => setNotifOpen(false)}>
                      <X className="h-4 w-4 text-slate-400" />
                    </button>
                  </div>
                  {notifications.length === 0 ? (
                    <p className="text-xs text-slate-500">All clear — no active alerts.</p>
                  ) : (
                    notifications.map((n) => (
                      <div
                        key={n.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-navy-800 border border-slate-200 dark:border-navy-700 text-xs space-y-1"
                      >
                        <div className="font-bold text-slate-900 dark:text-white">{n.title}</div>
                        <p className="text-slate-500">{n.message}</p>
                        <div className="flex gap-2 pt-1">
                          {n.actionRoute && (
                            <button
                              type="button"
                              onClick={() => {
                                setSection(n.actionRoute as NavSection);
                                setNotifOpen(false);
                              }}
                              className="text-emerald-500 font-semibold"
                            >
                              Review & Fix
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleDismissNotif(n.id)}
                            className="text-slate-400"
                          >
                            Dismiss
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
            {/* Integrated Desktop Window Controls (Minimize / Maximize / Close) */}
            {window.networkFirewallDesktop?.windowControl && (
              <div className="flex items-center gap-0.5 ml-1.5 pl-2 border-l border-slate-200 dark:border-white/10">
                <button
                  type="button"
                  onClick={() => window.networkFirewallDesktop?.windowControl?.('minimize')}
                  className="h-8 w-8 rounded-lg inline-flex items-center justify-center text-slate-500 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/10 hover:text-slate-900 dark:hover:text-white transition"
                  title="Minimize"
                >
                  <Minus className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => window.networkFirewallDesktop?.windowControl?.('maximize')}
                  className="h-8 w-8 rounded-lg inline-flex items-center justify-center text-slate-500 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/10 hover:text-slate-900 dark:hover:text-white transition"
                  title="Maximize / Restore"
                >
                  <Square className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={() => window.networkFirewallDesktop?.windowControl?.('close')}
                  className="h-8 w-8 rounded-lg inline-flex items-center justify-center text-slate-500 dark:text-slate-400 hover:bg-rose-500 hover:text-white transition"
                  title="Minimize to System Tray"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}
          </div>
        </header>

        {/* Persistent Demo Mode Banner */}
        {settings?.demoMode && (
          <div className="bg-amber-500 text-navy-950 px-6 py-2 text-xs font-bold flex items-center justify-between no-print">
            <span className="flex items-center gap-2">
              <Radar className="h-4 w-4" />
              DEMONSTRATION MODE ACTIVE — Network topology & sample reports display isolated simulation data.
            </span>
            <button
              type="button"
              onClick={() => setSection('settings')}
              className="underline font-semibold"
            >
              Manage in Settings
            </button>
          </div>
        )}

        {/* Main Workspace */}
        <main className="flex-1 overflow-y-auto p-6">
          <div key={section} className="nf-page-enter">
            {section === 'dashboard' && (
              <DashboardView
                overview={overview}
                loading={loadingOverview}
                cpuHistory={cpuHistory}
                ramHistory={ramHistory}
                onRefresh={refreshCore}
                onNavigate={setSection}
                onQuickAction={handleQuickAction}
              />
            )}
            {section === 'smart-scan' && (
              <SmartScanView
                autoStart={autoSmartScan}
                onAutoStartConsumed={() => setAutoSmartScan(false)}
              />
            )}
            {section === 'antivirus' && (
              <AntivirusView
                initialScanType={pendingAvScan}
                onScanConsumed={() => setPendingAvScan(null)}
              />
            )}
            {section === 'cleanup' && <CleanupView />}
            {section === 'performance' && <PerformanceView />}
            {section === 'firewall' && <FirewallView />}
            {section === 'devices' && <NetworkDevicesView />}
            {section === 'vault' && <PasswordVaultView />}
            {section === 'quarantine' && <QuarantineView onCountChange={setQuarantineCount} />}
            {section === 'reports' && <ReportsView />}
            {section === 'license' && <LicenseView onLicenseUpdated={refreshCore} />}
            {section === 'settings' && settings && (
              <SettingsView settings={settings} onSave={handleSaveSettings} />
            )}
          </div>
        </main>
      </div>

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        onSelect={(targetSection, action) => {
          if (action === 'smart-scan') handleQuickAction('smart');
          else if (action === 'quick-scan') handleQuickAction('quick');
          else if (action === 'full-scan') handleQuickAction('full');
          else setSection(targetSection);
        }}
      />
    </div>
  );
}

export default App;
