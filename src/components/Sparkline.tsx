import React from 'react';

interface SparklineProps {
  data: number[];
  color?: string;
  height?: number;
  autoScale?: boolean;
}

export const Sparkline: React.FC<SparklineProps> = ({
  data,
  color = '#10B981',
  height = 42,
  autoScale = false,
}) => {
  const points = data.length >= 2 ? data : [data[0] ?? 0, data[0] ?? 0];
  const width = 220;
  const max = autoScale ? Math.max(1024, ...points) : 100;
  const stepX = width / Math.max(points.length - 1, 1);

  const coords = points.map((v, i) => {
    const x = i * stepX;
    const clamped = Math.max(0, Math.min(max, v));
    const y = height - (clamped / max) * (height - 6) - 3;
    return [x, y] as const;
  });

  const linePath = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L${width},${height} L0,${height} Z`;
  const gradId = `spark-${color.replace('#', '')}`;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="w-full overflow-visible" style={{ height }}>
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.32" />
          <stop offset="100%" stopColor={color} stopOpacity="0.0" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path d={linePath} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      <circle
        cx={coords[coords.length - 1][0]}
        cy={coords[coords.length - 1][1]}
        r="3"
        fill={color}
      />
    </svg>
  );
};
