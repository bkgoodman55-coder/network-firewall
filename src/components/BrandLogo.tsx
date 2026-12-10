import React from 'react';

interface BrandLogoProps {
  size?: number;
  className?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({ size = 44, className = '' }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="Network Firewall Logo"
  >
    <defs>
      <linearGradient id="nf-bg" x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#16213A" />
        <stop offset="55%" stopColor="#0D1322" />
        <stop offset="100%" stopColor="#070A12" />
      </linearGradient>
      <linearGradient id="nf-rim" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#60A5FA" stopOpacity="0.7" />
        <stop offset="50%" stopColor="#3B82F6" stopOpacity="0.25" />
        <stop offset="100%" stopColor="#10B981" stopOpacity="0.65" />
      </linearGradient>
      <linearGradient id="nf-shield-l" x1="14" y1="12" x2="32" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#38BDF8" />
        <stop offset="55%" stopColor="#2563EB" />
        <stop offset="100%" stopColor="#1D4ED8" />
      </linearGradient>
      <linearGradient id="nf-shield-r" x1="32" y1="12" x2="50" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#34D399" />
        <stop offset="55%" stopColor="#0EA5E9" />
        <stop offset="100%" stopColor="#1E40AF" />
      </linearGradient>
    </defs>

    {/* Rounded Obsidian Badge */}
    <rect x="2" y="2" width="60" height="60" rx="16" fill="url(#nf-bg)" stroke="url(#nf-rim)" strokeWidth="2" />

    {/* Subtle Radar Orbit Ring */}
    <circle cx="32" cy="32" r="22" stroke="#38BDF8" strokeOpacity="0.14" strokeWidth="1" strokeDasharray="3 3" />

    {/* Faceted 3D Shield — Left Half */}
    <path
      d="M32 10 L14 17.5 V31.5 C14 43.2 21.8 51.6 32 55 V10 Z"
      fill="url(#nf-shield-l)"
    />
    {/* Faceted 3D Shield — Right Half */}
    <path
      d="M32 10 L50 17.5 V31.5 C50 43.2 42.2 51.6 32 55 V10 Z"
      fill="url(#nf-shield-r)"
    />
    {/* Inner Specular Shield Cutout */}
    <path
      d="M32 14.5 L18 20.4 V31.2 C18 40.4 24.1 47.2 32 50 C39.9 47.2 46 40.4 46 31.2 V20.4 L32 14.5 Z"
      fill="#090D18"
      fillOpacity="0.42"
    />

    {/* Crisp Geometric Security Checkmark + Core Node */}
    <path
      d="M24 32.5 L29.5 38 L41 25.5"
      stroke="#FFFFFF"
      strokeWidth="3.6"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <circle cx="32" cy="14.5" r="2" fill="#34D399" />
  </svg>
);
