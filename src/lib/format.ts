import type { ConnectionStatus, DeviceCategory, ProtectionStatus } from '@/types';

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  if (!bytesPerSec || bytesPerSec <= 0) return '0 KB/s';
  if (bytesPerSec < 1024) return `${bytesPerSec} B/s`;
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

export function formatDate(iso?: string | null): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export const DEVICE_CATEGORY_LABELS: Record<DeviceCategory, string> = {
  windows_pc: 'Windows PC',
  mac: 'Mac Computer',
  iphone: 'iPhone',
  android_phone: 'Android Phone',
  ipad: 'iPad',
  tablet: 'Tablet',
  printer: 'Printer',
  smart_tv: 'Smart TV',
  router: 'Wi-Fi Router',
  security_camera: 'Security Camera',
  smart_speaker: 'Smart Speaker',
  smart_home: 'Smart Home',
  iot_other: 'IoT Device',
};

export const CONNECTION_STATUS_LABELS: Record<ConnectionStatus, string> = {
  connected: 'Connected',
  offline: 'Offline',
  manually_registered: 'Manually Registered',
  connection_not_verified: 'Connection Not Verified',
};

export const PROTECTION_STATUS_LABELS: Record<ProtectionStatus, string> = {
  protection_verified: 'Protection Verified',
  protected_by_local_engine: 'Protected by Local Security Engine',
  router_protection_verified: 'Router Protection Verified',
  protection_not_verified: 'Protection Not Verified',
  attention_required: 'Attention Required',
  demo_protected: 'Demo Protected',
};
