import React from 'react';

interface BrandLogoProps {
  size?: number;
  status?: 'protected' | 'attention' | 'critical';
  showText?: boolean;
  subtitle?: string;
  className?: string;
}

/**
 * Global Flagship Brand Mark (Concept A):
 * Brushed Obsidian Squircle + Luminous Geometric NF Shield Crest.
 * Engineered for razor-sharp legibility from 16px taskbar icons to 512px splash artwork.
 */
export const BrandLogo: React.FC<BrandLogoProps> = ({
  size = 40,
  status = 'protected',
  showText = false,
  subtitle = 'Enterprise Endpoint Security',
  className = '',
}) => {
  const dotColor =
    status === 'critical' ? '#EF4444' : status === 'attention' ? '#F59E0B' : '#10B981';

  return (
    <div className={`inline-flex items-center gap-3 select-none ${className}`}>
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox="0 0 64 64"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="drop-shadow-[0_6px_16px_rgba(16,185,129,0.28)]"
        >
          <defs>
            {/* Brushed Obsidian Squircle Base */}
            <linearGradient id="nfObsidianBg" x1="6" y1="4" x2="58" y2="60" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#1A2438" />
              <stop offset="48%" stopColor="#0E1525" />
              <stop offset="100%" stopColor="#070B14" />
            </linearGradient>
            {/* Metallic Rim */}
            <linearGradient id="nfRim" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#64748B" stopOpacity="0.65" />
              <stop offset="50%" stopColor="#1E293B" stopOpacity="0.4" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.55" />
            </linearGradient>
            {/* Luminous Emerald-to-Cyan Crest */}
            <linearGradient id="nfCrestGrad" x1="14" y1="12" x2="50" y2="54" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#34D399" />
              <stop offset="52%" stopColor="#06B6D4" />
              <stop offset="100%" stopColor="#3B82F6" />
            </linearGradient>
            {/* Subtle Inner Ambient Aura */}
            <radialGradient id="nfAura" cx="32" cy="28" r="24" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.26" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Squircle Container */}
          <rect x="2" y="2" width="60" height="60" rx="16" fill="url(#nfObsidianBg)" stroke="url(#nfRim)" strokeWidth="1.5" />
          {/* Ambient Inner Glow */}
          <rect x="4" y="4" width="56" height="56" rx="14" fill="url(#nfAura)" />

          {/* Precision Geometric Shield Silhouette */}
          <path
            d="M32 10L50 16.5V30.8C50 42.1 42.3 50.4 32 54.2C21.7 50.4 14 42.1 14 30.8V16.5L32 10Z"
            fill="#0B1220"
            fillOpacity="0.72"
            stroke="url(#nfCrestGrad)"
            strokeWidth="2.4"
            strokeLinejoin="round"
          />

          {/* Interlocking Geometric NF Prism Monogram */}
          {/* N-pillar + diagonal + F-bars fused cleanly */}
          <path
            d="M22.5 40.5V23.5L32 36.8V23.5H42"
            stroke="url(#nfCrestGrad)"
            strokeWidth="3.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <path
            d="M32 31.2H39.5"
            stroke="#34D399"
            strokeWidth="3.0"
            strokeLinecap="round"
          />
          {/* Top Specular Facet Highlight */}
          <path
            d="M17 17.8L32 12.4L47 17.8"
            stroke="#FFFFFF"
            strokeOpacity="0.28"
            strokeWidth="1.1"
            strokeLinecap="round"
          />
        </svg>

        {/* Live Protection Status Dot */}
        <span
          className="absolute -bottom-0.5 -right-0.5 rounded-full ring-2 ring-[#0D111C]"
          style={{
            width: Math.max(8, Math.round(size * 0.24)),
            height: Math.max(8, Math.round(size * 0.24)),
            backgroundColor: dotColor,
            boxShadow: `0 0 8px ${dotColor}`,
          }}
        />
      </div>

      {showText && (
        <div className="leading-tight min-w-0">
          <div className="font-bold text-[15px] tracking-tight text-slate-900 dark:text-white truncate">
            Network Firewall
          </div>
          <div className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400/90 truncate">
            {subtitle}
          </div>
        </div>
      )}
    </div>
  );
};
