import React from 'react';
import {
  Camera,
  Cpu,
  Home,
  Laptop,
  Monitor,
  Printer,
  Router,
  Smartphone,
  Speaker,
  Tablet,
  Tv,
} from 'lucide-react';
import type { DeviceCategory, NetworkDevice } from '@/types';
import { CONNECTION_STATUS_LABELS, PROTECTION_STATUS_LABELS } from '@/lib/format';

interface NetworkTopologyCanvasProps {
  routerName: string;
  routerIp: string;
  devices: NetworkDevice[];
  selectedId?: string | null;
  onSelectDevice: (device: NetworkDevice) => void;
}

export function DeviceIcon({
  category,
  className = 'h-5 w-5',
}: {
  category: DeviceCategory;
  className?: string;
}) {
  switch (category) {
    case 'windows_pc':
      return <Monitor className={className} />;
    case 'mac':
      return <Laptop className={className} />;
    case 'iphone':
    case 'android_phone':
      return <Smartphone className={className} />;
    case 'ipad':
    case 'tablet':
      return <Tablet className={className} />;
    case 'printer':
      return <Printer className={className} />;
    case 'smart_tv':
      return <Tv className={className} />;
    case 'router':
      return <Router className={className} />;
    case 'security_camera':
      return <Camera className={className} />;
    case 'smart_speaker':
      return <Speaker className={className} />;
    case 'smart_home':
      return <Home className={className} />;
    default:
      return <Cpu className={className} />;
  }
}

export const NetworkTopologyCanvas: React.FC<NetworkTopologyCanvasProps> = ({
  routerName,
  routerIp,
  devices,
  selectedId,
  onSelectDevice,
}) => {
  const peripheralDevices = devices.filter((d) => d.category !== 'router');
  const cx = 360;
  const cy = 200;
  const rx = 250;
  const ry = 145;

  return (
    <div className="relative w-full rounded-2xl border border-slate-200 dark:border-navy-700 bg-gradient-to-b from-slate-50 to-slate-100 dark:from-navy-900 dark:to-navy-950 p-4 overflow-hidden">
      <div className="flex items-center justify-between mb-2 text-xs text-slate-500 dark:text-slate-400">
        <span className="font-semibold text-slate-700 dark:text-slate-200">
          Live Network Topology Map
        </span>
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" /> Confirmed Connected
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-sky-400" /> Manually Registered
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-slate-400" /> Offline / Unverified
          </span>
        </div>
      </div>

      <div className="relative w-full h-[400px] flex items-center justify-center">
        <svg viewBox="0 0 720 400" className="w-full h-full max-w-[760px]">
          {/* Subtle radar rings */}
          <ellipse
            cx={cx}
            cy={cy}
            rx={130}
            ry={80}
            fill="none"
            stroke="currentColor"
            strokeDasharray="4 6"
            className="text-slate-300/70 dark:text-navy-700"
          />
          <ellipse
            cx={cx}
            cy={cy}
            rx={rx}
            ry={ry}
            fill="none"
            stroke="currentColor"
            strokeDasharray="4 6"
            className="text-slate-300/70 dark:text-navy-700"
          />

          {/* Connection lines from Router to each device */}
          {peripheralDevices.map((dev, idx) => {
            const angle = (2 * Math.PI * idx) / Math.max(peripheralDevices.length, 1) - Math.PI / 2;
            const x = cx + rx * Math.cos(angle);
            const y = cy + ry * Math.sin(angle);
            const isConnected = dev.connectionStatus === 'connected';
            return (
              <line
                key={`line-${dev.id}`}
                x1={cx}
                y1={cy}
                x2={x}
                y2={y}
                stroke={isConnected ? '#10B981' : dev.isManual ? '#38BDF8' : '#64748B'}
                strokeWidth={isConnected ? 2.2 : 1.5}
                strokeDasharray={isConnected ? undefined : '5 5'}
                strokeOpacity={isConnected ? 0.75 : 0.45}
              />
            );
          })}

          {/* Center Router Node */}
          <g transform={`translate(${cx}, ${cy})`}>
            <circle r={42} className="fill-emerald-500/15 stroke-emerald-500" strokeWidth={2} />
            <circle r={30} className="fill-navy-800 stroke-emerald-400" strokeWidth={1.5} />
            <text
              y={-4}
              textAnchor="middle"
              className="fill-white text-[11px] font-bold"
            >
              WI-FI ROUTER
            </text>
            <text
              y={12}
              textAnchor="middle"
              className="fill-emerald-300 text-[10px] font-mono"
            >
              {routerIp}
            </text>
            <text
              y={56}
              textAnchor="middle"
              className="fill-slate-600 dark:fill-slate-300 text-[11px] font-medium"
            >
              {routerName.slice(0, 26)}
            </text>
          </g>

          {/* Surrounding Device Nodes */}
          {peripheralDevices.map((dev, idx) => {
            const angle = (2 * Math.PI * idx) / Math.max(peripheralDevices.length, 1) - Math.PI / 2;
            const x = cx + rx * Math.cos(angle);
            const y = cy + ry * Math.sin(angle);
            const isConnected = dev.connectionStatus === 'connected';
            const isProtected = [
              'protection_verified',
              'protected_by_local_engine',
              'router_protection_verified',
              'demo_protected',
            ].includes(dev.protectionStatus);
            const isSelected = selectedId === dev.id;

            return (
              <g
                key={dev.id}
                transform={`translate(${x}, ${y})`}
                className="cursor-pointer"
                onClick={() => onSelectDevice(dev)}
              >
                <circle
                  r={isSelected ? 28 : 24}
                  className={
                    isSelected
                      ? 'fill-emerald-500/25 stroke-emerald-400'
                      : 'fill-white dark:fill-navy-800 stroke-slate-300 dark:stroke-navy-600 hover:stroke-emerald-400'
                  }
                  strokeWidth={isSelected ? 2.5 : 1.5}
                />
                {/* Connection status dot */}
                <circle
                  cx={17}
                  cy={-16}
                  r={5.5}
                  fill={isConnected ? '#10B981' : dev.isManual ? '#38BDF8' : '#64748B'}
                  stroke="#0B1221"
                  strokeWidth={1.5}
                />
                {/* Protection shield indicator dot */}
                <circle
                  cx={-17}
                  cy={-16}
                  r={5}
                  fill={isProtected ? '#14B8A6' : '#F59E0B'}
                  stroke="#0B1221"
                  strokeWidth={1.5}
                />
                <text
                  y={4}
                  textAnchor="middle"
                  className="fill-slate-900 dark:fill-white text-[10px] font-bold pointer-events-none"
                >
                  {dev.category === 'windows_pc'
                    ? 'PC'
                    : dev.category === 'mac'
                    ? 'MAC'
                    : dev.category === 'iphone' || dev.category === 'android_phone'
                    ? 'PHN'
                    : dev.category === 'printer'
                    ? 'PRN'
                    : dev.category === 'smart_tv'
                    ? 'TV'
                    : dev.category === 'security_camera'
                    ? 'CAM'
                    : 'DEV'}
                </text>
                <text
                  y={38}
                  textAnchor="middle"
                  className="fill-slate-800 dark:fill-slate-200 text-[11px] font-semibold"
                >
                  {dev.name.length > 20 ? `${dev.name.slice(0, 19)}…` : dev.name}
                </text>
                <text
                  y={50}
                  textAnchor="middle"
                  className="fill-slate-500 dark:fill-slate-400 text-[9.5px] font-mono"
                >
                  {dev.ipAddress || 'Manual'}
                </text>
                <title>
                  {`${dev.name}\nConnection: ${CONNECTION_STATUS_LABELS[dev.connectionStatus]}\nProtection: ${PROTECTION_STATUS_LABELS[dev.protectionStatus]}`}
                </title>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
