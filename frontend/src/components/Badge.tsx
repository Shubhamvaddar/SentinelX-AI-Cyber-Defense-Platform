import React from 'react';

const STYLES: Record<string, { box: string; dot: string }> = {
  critical: {
    box: 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/35',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
  high: {
    box: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/35',
    dot: 'bg-amber-500 dark:bg-amber-400',
  },
  medium: {
    box: 'bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/35',
    dot: 'bg-sky-500 dark:bg-sky-400',
  },
  low: {
    box: 'bg-zinc-100 text-zinc-700 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:border-zinc-700',
    dot: 'bg-zinc-500 dark:bg-zinc-400',
  },
  open: {
    box: 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/35',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
  new: {
    box: 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/35',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
  investigating: {
    box: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/35',
    dot: 'bg-amber-500 dark:bg-amber-400',
  },
  acknowledged: {
    box: 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:border-blue-500/35',
    dot: 'bg-blue-500 dark:bg-blue-400',
  },
  contained: {
    box: 'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/35',
    dot: 'bg-indigo-500 dark:bg-indigo-400',
  },
  resolved: {
    box: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/35',
    dot: 'bg-emerald-500 dark:bg-emerald-400',
  },
  closed: {
    box: 'bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-400 dark:border-zinc-700',
    dot: 'bg-zinc-400 dark:bg-zinc-500',
  },
  false_positive: {
    box: 'bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-800/80 dark:text-zinc-400 dark:border-zinc-700',
    dot: 'bg-zinc-400 dark:bg-zinc-500',
  },
  online: {
    box: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/35',
    dot: 'bg-emerald-500 dark:bg-emerald-400',
  },
  isolated: {
    box: 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/40',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
  unknown: {
    box: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/35',
    dot: 'bg-amber-500 dark:bg-amber-400',
  },
  pending_approval: {
    box: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/40',
    dot: 'bg-amber-500 dark:bg-amber-400',
  },
  executed: {
    box: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/35',
    dot: 'bg-emerald-500 dark:bg-emerald-400',
  },
  rejected: {
    box: 'bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-400 dark:border-zinc-700',
    dot: 'bg-zinc-400 dark:bg-zinc-500',
  },
  rolled_back: {
    box: 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:border-blue-500/35',
    dot: 'bg-blue-500 dark:bg-blue-400',
  },
  blocked_by_policy: {
    box: 'bg-rose-50 text-rose-700 border-rose-300 dark:bg-rose-500/20 dark:text-rose-200 dark:border-rose-500/50',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
  INTACT: {
    box: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/35',
    dot: 'bg-emerald-500 dark:bg-emerald-400',
  },
  TAMPERED: {
    box: 'bg-rose-50 text-rose-700 border-rose-300 dark:bg-rose-500/20 dark:text-rose-200 dark:border-rose-500/60',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
  MISSING: {
    box: 'bg-rose-50 text-rose-700 border-rose-300 dark:bg-rose-500/20 dark:text-rose-200 dark:border-rose-500/60',
    dot: 'bg-rose-500 dark:bg-rose-400',
  },
};

export const Badge: React.FC<{
  label: string;
  tone?: string;
  showDot?: boolean;
  className?: string;
}> = ({ label, tone, showDot = true, className = '' }) => {
  const key = tone ?? label;
  const style = STYLES[key] ?? {
    box: 'bg-zinc-100 text-zinc-700 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:border-zinc-700',
    dot: 'bg-zinc-400',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${style.box} ${className}`}
    >
      {showDot && <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />}
      {label.replace(/_/g, ' ')}
    </span>
  );
};

export const fmtTime = (iso?: string | null): string => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return (
    d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }) +
    ' · ' +
    d.toLocaleDateString([], { month: 'short', day: '2-digit' })
  );
};
