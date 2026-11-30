import React from 'react';
import { Sparkline } from './Charts';

interface StatCardProps {
  label: string;
  value: string | number;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
  accentClass?: string;
  iconBgClass?: string;
  sparkData?: number[];
  sparkColor?: string;
  onClick?: () => void;
}

export const StatCard: React.FC<StatCardProps> = ({
  label,
  value,
  subtitle,
  icon: Icon,
  accentClass = 'text-indigo-600 dark:text-indigo-400',
  iconBgClass = 'bg-indigo-50 border-indigo-200 dark:bg-indigo-500/12 dark:border-indigo-500/25',
  sparkData,
  sparkColor = '#6366f1',
  onClick,
}) => {
  const Tag = onClick ? 'button' : 'div';
  return (
    <Tag
      onClick={onClick}
      className={`soc-card w-full rounded-xl p-4 text-left transition ${
        onClick ? 'cursor-pointer hover:border-indigo-500/40' : ''
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="t-muted text-[11px] font-semibold uppercase tracking-wider">{label}</div>
          <div className="t-primary font-display tabular-nums mt-2 text-3xl font-bold tracking-tight">
            {value}
          </div>
        </div>
        <div className="flex flex-col items-end gap-2">
          <div
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${iconBgClass}`}
          >
            <Icon className={`h-4 w-4 ${accentClass}`} />
          </div>
          {sparkData && <Sparkline data={sparkData} color={sparkColor} />}
        </div>
      </div>
      <div
        className="t-muted mt-2.5 pt-2 text-[11px]"
        style={{ borderTop: '1px solid var(--border-subtle)' }}
      >
        {subtitle}
      </div>
    </Tag>
  );
};
