import React, { useEffect, useState } from 'react';
import { Download, Printer, RefreshCw, ShieldCheck } from 'lucide-react';
import type { SecurityReport } from '@/types';
import { api } from '@/lib/ipc';
import { formatBytes, formatDate } from '@/lib/format';

export const ReportsView: React.FC = () => {
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      setReport(await api.generateSecurityReport());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleDownloadHtml = () => {
    if (!report) return;
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Security Report ${report.reportId}</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#0f172a}h1{color:#0b1221}table{width:100%;border-collapse:collapse;margin-top:16px}td,th{border:1px solid #cbd5e1;padding:8px;text-align:left}</style></head><body><h1>${report.branding.companyName} — Security Report</h1><p><strong>Report ID:</strong> ${report.reportId} | <strong>Generated:</strong> ${formatDate(report.generatedAt)}</p><table><tr><th>Customer</th><td>${report.customerName}</td><th>Computer</th><td>${report.hostname}</td></tr><tr><th>OS</th><td>${report.osInfo}</td><th>Firewall</th><td>${report.firewallStatus}</td></tr><tr><th>Files Scanned</th><td>${report.totalFilesScanned}</td><th>Threats Detected</th><td>${report.threatsDetected}</td></tr><tr><th>Storage Recovered</th><td>${formatBytes(report.totalStorageRecoveredBytes)}</td><th>Network Devices</th><td>${report.devicesAutoDiscovered} Auto / ${report.devicesManual} Manual</td></tr></table><p style="margin-top:24px;font-size:12px;color:#475569">Support: ${report.branding.supportPhone} | ${report.branding.supportEmail} | ${report.branding.website}</p></body></html>`;
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `NetworkFirewall-Report-${report.reportId}.html`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!report) return <div className="p-8 text-slate-400">Generating security report...</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 no-print">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Security Reports</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Printable and exportable security, cleanup, firewall, and network audit reports.
          </p>
        </div>
        <div className="flex gap-2.5">
          <button
            type="button"
            onClick={load}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> Regenerate
          </button>
          <button
            type="button"
            onClick={handleDownloadHtml}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl border border-slate-300 dark:border-navy-600 text-sm font-medium"
          >
            <Download className="h-4 w-4" /> Export Report
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-sm font-semibold"
          >
            <Printer className="h-4 w-4" /> Print / Save as PDF
          </button>
        </div>
      </div>

      {/* Printable Report Document */}
      <div className="rounded-2xl border border-slate-200 dark:border-navy-700 bg-white dark:bg-navy-900 p-8 space-y-6 shadow-sm">
        {report.isDemo && (
          <div className="rounded-xl bg-amber-500/20 border border-amber-500/40 px-4 py-2.5 text-xs font-bold text-amber-600 dark:text-amber-300">
            DEMONSTRATION MODE REPORT — SIMULATED PRESENTATION DATA (NOT LIVE CUSTOMER TELEMETRY)
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-200 dark:border-navy-700 pb-5 gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-emerald-500/15 text-emerald-500">
              <ShieldCheck className="h-7 w-7" />
            </div>
            <div>
              <div className="text-xl font-bold text-slate-900 dark:text-white">
                {report.branding.companyName}
              </div>
              <div className="text-xs text-slate-500">
                Complete System Security & Maintenance Report
              </div>
            </div>
          </div>
          <div className="text-xs text-slate-500 sm:text-right">
            <div>
              <strong>Report ID:</strong> <span className="font-mono">{report.reportId}</span>
            </div>
            <div>
              <strong>Generated:</strong> {formatDate(report.generatedAt)}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {[
            { label: 'Customer', value: report.customerName },
            { label: 'Computer Name', value: report.hostname },
            { label: 'Operating System', value: report.osInfo },
            { label: 'Last Security Scan', value: formatDate(report.lastScanDate) },
            { label: 'Total Files Scanned', value: report.totalFilesScanned.toLocaleString() },
            {
              label: 'Threats Detected / Quarantined',
              value: `${report.threatsDetected} / ${report.threatsQuarantined}`,
            },
            {
              label: 'Storage Recovered',
              value: formatBytes(report.totalStorageRecoveredBytes),
            },
            { label: 'Firewall Status', value: report.firewallStatus },
            {
              label: 'Network Devices',
              value: `${report.devicesAutoDiscovered} Auto • ${report.devicesManual} Manual • ${report.devicesVerifiedProtected} Verified`,
            },
          ].map((item) => (
            <div
              key={item.label}
              className="p-4 rounded-xl bg-slate-50 dark:bg-navy-800/60 border border-slate-200 dark:border-navy-700"
            >
              <div className="text-[11px] uppercase font-semibold text-slate-500">{item.label}</div>
              <div className="text-sm font-bold text-slate-900 dark:text-white mt-1">{item.value}</div>
            </div>
          ))}
        </div>

        <div>
          <h3 className="font-bold text-sm text-slate-900 dark:text-white mb-2">
            Performance & Security Recommendations
          </h3>
          <ul className="space-y-1 text-sm text-slate-600 dark:text-slate-300">
            {report.performanceRecommendations.map((r, i) => (
              <li key={i}>• {r}</li>
            ))}
          </ul>
        </div>

        <div className="pt-4 border-t border-slate-200 dark:border-navy-700 flex flex-col sm:flex-row justify-between gap-2 text-xs text-slate-500">
          <div>
            <strong>Protection Plan:</strong> {report.licenseSummary}
          </div>
          <div>
            Support: {report.branding.supportPhone} • {report.branding.supportEmail} •{' '}
            {report.branding.website}
          </div>
        </div>
      </div>
    </div>
  );
};
