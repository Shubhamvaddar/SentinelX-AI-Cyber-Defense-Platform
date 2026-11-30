import React from 'react';
import { X } from 'lucide-react';

interface Props {
  title: string;
  subtitle?: string;
  payload: unknown;
  onClose: () => void;
}

export const JsonModal: React.FC<Props> = ({ title, subtitle, payload, onClose }) => {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="soc-card flex max-h-[85vh] w-full max-w-3xl flex-col rounded-xl shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-5 py-3.5"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          <div>
            <h3 className="t-primary text-sm font-semibold">{title}</h3>
            {subtitle && <p className="t-muted font-mono text-[11px]">{subtitle}</p>}
          </div>
          <button
            onClick={onClose}
            className="t-muted soc-row-hover rounded-lg p-1"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <pre className="flex-1 overflow-auto p-5 font-mono text-xs leading-relaxed text-emerald-700 dark:text-emerald-300">
          {typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2)}
        </pre>
      </div>
    </div>
  );
};
