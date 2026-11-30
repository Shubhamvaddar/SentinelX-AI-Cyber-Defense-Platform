import React from 'react';
import { Grid3X3 } from 'lucide-react';
import type { MitreCoverageResponse } from '../types';

interface Props {
  coverage: MitreCoverageResponse | null;
}

export const MitrePage: React.FC<Props> = ({ coverage }) => {
  if (!coverage) {
    return <div className="t-muted p-8 text-center text-xs">Loading MITRE matrix...</div>;
  }

  return (
    <div className="space-y-5">
      <div className="soc-card flex flex-wrap items-center justify-between gap-4 rounded-xl p-5">
        <div>
          <h3 className="t-primary flex items-center gap-2 text-sm font-semibold">
            <Grid3X3 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            MITRE ATT&amp;CK Enterprise Detection Coverage Matrix
          </h3>
          <p className="t-muted mt-1 text-xs">
            Sigma rules and live correlation hits mapped across Enterprise tactics to highlight coverage and detection gaps.
          </p>
        </div>

        <div className="flex items-center gap-4">
          <div className="text-right">
            <div className="t-muted text-[11px] uppercase tracking-wider">Technique Coverage</div>
            <div className="tabular-nums font-mono text-lg font-bold text-emerald-600 dark:text-emerald-300">
              {coverage.covered_techniques} / {coverage.total_catalog_techniques} (
              {coverage.coverage_percent}%)
            </div>
          </div>
          <div
            className="h-2.5 w-32 overflow-hidden rounded-full"
            style={{ backgroundColor: 'var(--chart-track)' }}
          >
            <div
              className="h-full rounded-full bg-emerald-500"
              style={{ width: `${coverage.coverage_percent}%` }}
            />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-4">
        {coverage.tactics.map((tac) => (
          <div key={tac.tactic} className="soc-card space-y-2.5 rounded-xl p-3.5">
            <div
              className="flex items-center justify-between pb-2"
              style={{ borderBottom: '1px solid var(--border-subtle)' }}
            >
              <span className="t-accent text-[11px] font-bold uppercase tracking-wider">
                {tac.tactic}
              </span>
              <span className="t-muted font-mono text-[10px]">
                {tac.techniques.filter((t) => t.covered).length}/{tac.techniques.length}
              </span>
            </div>
            {tac.techniques.map((tech) => (
              <div
                key={tech.technique_id}
                className={`rounded-lg border p-2.5 text-xs transition ${
                  tech.covered
                    ? 'border-emerald-300 bg-emerald-50/80 dark:border-emerald-500/35 dark:bg-emerald-500/10'
                    : 'soc-subcard opacity-65'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="t-primary font-mono font-semibold">{tech.technique_id}</span>
                  {tech.total_hits > 0 ? (
                    <span className="tabular-nums rounded border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-800 dark:text-amber-300">
                      {tech.total_hits} hits
                    </span>
                  ) : (
                    <span className="t-muted text-[10px] uppercase">
                      {tech.covered ? 'Covered' : 'Gap'}
                    </span>
                  )}
                </div>
                <div className="t-primary mt-1 font-medium">{tech.name}</div>
                <div className="t-muted mt-1 text-[11px] leading-snug">{tech.description}</div>
                {tech.rules.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {tech.rules.map((r) => (
                      <span
                        key={r.rule_id}
                        className="soc-card rounded px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300"
                      >
                        {r.rule_id}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
};
