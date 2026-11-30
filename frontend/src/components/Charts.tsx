import React, { useMemo, useState } from 'react';
import type { AlertRecord, AssetRecord, IncidentRecord, SecurityEvent, Severity } from '../types';

export const Sparkline: React.FC<{ data: number[]; color?: string }> = ({
  data,
  color = '#6366f1',
}) => {
  const pts = data.length >= 2 ? data : [0, ...data, 0];
  const max = Math.max(...pts, 1);
  const w = 88;
  const h = 28;
  const coords = pts.map((v, i) => {
    const x = (i / (pts.length - 1)) * w;
    const y = h - 3 - (v / max) * (h - 6);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const line = `M ${coords.join(' L ')}`;
  const area = `${line} L ${w},${h} L 0,${h} Z`;
  const gradId = `sp-${color.replace('#', '')}`;

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-7 w-22 shrink-0 overflow-visible">
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.28" />
          <stop offset="100%" stopColor={color} stopOpacity="0.0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gradId})`} />
      <path d={line} fill="none" stroke={color} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
};

export const SeverityDonut: React.FC<{
  distribution: Record<Severity, number>;
}> = ({ distribution }) => {
  const [hovered, setHovered] = useState<Severity | null>(null);

  const segments: { key: Severity; label: string; color: string; count: number }[] = [
    { key: 'critical', label: 'Critical', color: '#f43f5e', count: distribution.critical || 0 },
    { key: 'high', label: 'High', color: '#f59e0b', count: distribution.high || 0 },
    { key: 'medium', label: 'Medium', color: '#6366f1', count: distribution.medium || 0 },
    { key: 'low', label: 'Low', color: '#71717a', count: distribution.low || 0 },
  ];

  const total = segments.reduce((acc, s) => acc + s.count, 0);
  const activeSeg = hovered ? segments.find((s) => s.key === hovered) : null;
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row">
      <div className="relative flex h-34 w-34 shrink-0 items-center justify-center">
        <svg viewBox="0 0 112 112" className="h-full w-full -rotate-90">
          <circle
            cx="56"
            cy="56"
            r={radius}
            fill="none"
            stroke="var(--chart-track)"
            strokeWidth="11"
          />
          {total > 0 &&
            segments.map((seg) => {
              if (seg.count === 0) return null;
              const segLen = (seg.count / total) * circumference;
              const dashArray = `${Math.max(1, segLen - 1.5)} ${circumference}`;
              const dashOffset = -offset;
              offset += segLen;
              const isHov = hovered === seg.key;
              return (
                <circle
                  key={seg.key}
                  cx="56"
                  cy="56"
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth={isHov ? '14' : '11'}
                  strokeDasharray={dashArray}
                  strokeDashoffset={dashOffset}
                  className="cursor-pointer transition-all duration-150"
                  opacity={hovered && !isHov ? 0.35 : 1}
                  onMouseEnter={() => setHovered(seg.key)}
                  onMouseLeave={() => setHovered(null)}
                />
              );
            })}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="t-primary tabular-nums text-2xl font-bold leading-none">
            {activeSeg ? activeSeg.count : total}
          </span>
          <span className="t-muted mt-1 text-[10px] font-semibold uppercase tracking-wider">
            {activeSeg ? activeSeg.label : 'Total Alerts'}
          </span>
        </div>
      </div>

      <div className="w-full flex-1 space-y-2">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round((seg.count / total) * 100) : 0;
          return (
            <div
              key={seg.key}
              onMouseEnter={() => setHovered(seg.key)}
              onMouseLeave={() => setHovered(null)}
              className="soc-row-hover flex cursor-pointer items-center justify-between rounded-md px-2 py-1 text-xs transition"
            >
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: seg.color }} />
                <span className="t-secondary font-medium">{seg.label}</span>
              </div>
              <div className="tabular-nums font-mono">
                <span className="t-primary font-semibold">{seg.count}</span>{' '}
                <span className="t-muted">({pct}%)</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const RiskGauge: React.FC<{ score: number; label?: string }> = ({
  score,
  label = 'Risk Score',
}) => {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const arcSpan = circumference * 0.75;
  const filled = (clamped / 100) * arcSpan;

  const color =
    clamped >= 80
      ? '#f43f5e'
      : clamped >= 60
        ? '#f59e0b'
        : clamped >= 35
          ? '#6366f1'
          : '#10b981';

  return (
    <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
      <svg viewBox="0 0 96 96" className="h-full w-full rotate-[135deg]">
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke="var(--chart-track)"
          strokeWidth="7.5"
          strokeDasharray={`${arcSpan} ${circumference}`}
          strokeLinecap="round"
        />
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="7.5"
          strokeDasharray={`${filled} ${circumference}`}
          strokeLinecap="round"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
        <span className="t-primary tabular-nums text-xl font-bold">{Math.round(clamped)}</span>
        <span className="t-muted text-[9px] font-semibold uppercase tracking-wider">{label}</span>
      </div>
    </div>
  );
};

export const TelemetryTimelineChart: React.FC<{
  events: SecurityEvent[];
  alerts: AlertRecord[];
}> = ({ events, alerts }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const buckets = useMemo(() => {
    const numBuckets = 12;
    const allTs = [
      ...events.map((e) => new Date(e.timestamp).getTime()),
      ...alerts.map((a) => new Date(a.last_seen).getTime()),
    ].filter((t) => !Number.isNaN(t));

    if (allTs.length === 0) {
      return Array.from({ length: numBuckets }, (_, i) => ({
        label: `T-${numBuckets - i}`,
        events: 0,
        alerts: 0,
      }));
    }

    const minT = Math.min(...allTs);
    const maxT = Math.max(...allTs);
    const span = Math.max(maxT - minT, 60_000);
    const step = span / numBuckets;

    const list = Array.from({ length: numBuckets }, (_, i) => {
      const bucketTs = minT + i * step;
      const d = new Date(bucketTs);
      return {
        label: d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        events: 0,
        alerts: 0,
      };
    });

    for (const ev of events) {
      const t = new Date(ev.timestamp).getTime();
      if (Number.isNaN(t)) continue;
      const idx = Math.min(numBuckets - 1, Math.max(0, Math.floor(((t - minT) / span) * numBuckets)));
      list[idx].events += 1;
    }
    for (const al of alerts) {
      const t = new Date(al.last_seen).getTime();
      if (Number.isNaN(t)) continue;
      const idx = Math.min(numBuckets - 1, Math.max(0, Math.floor(((t - minT) / span) * numBuckets)));
      list[idx].alerts += al.hit_count;
    }
    return list;
  }, [events, alerts]);

  const width = 640;
  const height = 190;
  const padX = 28;
  const padY = 18;
  const maxVal = Math.max(...buckets.map((b) => Math.max(b.events, b.alerts)), 4);

  const toPoints = (key: 'events' | 'alerts') =>
    buckets.map((b, i) => {
      const x = padX + (i / (buckets.length - 1)) * (width - padX * 2);
      const y = height - padY - (b[key] / maxVal) * (height - padY * 2);
      return { x, y, val: b[key] };
    });

  const evPts = toPoints('events');
  const alPts = toPoints('alerts');

  const pathD = (pts: { x: number; y: number }[]) =>
    pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');

  const areaD = (pts: { x: number; y: number }[]) =>
    `${pathD(pts)} L ${pts[pts.length - 1].x.toFixed(1)},${height - padY} L ${pts[0].x.toFixed(1)},${height - padY} Z`;

  const active = hoverIdx !== null ? buckets[hoverIdx] : null;

  return (
    <div className="relative">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4 text-[11px]">
          <span className="t-secondary flex items-center gap-1.5 font-medium">
            <span className="h-2 w-2 rounded-full bg-indigo-500" />
            Ingested Events ({events.length})
          </span>
          <span className="t-secondary flex items-center gap-1.5 font-medium">
            <span className="h-2 w-2 rounded-full bg-rose-500" />
            Alert Hits ({alerts.reduce((s, a) => s + a.hit_count, 0)})
          </span>
        </div>
        {active && (
          <div className="soc-subcard rounded-md px-2.5 py-1 font-mono text-[11px]">
            <span className="t-muted">{active.label}</span> ·{' '}
            <span className="text-indigo-500 dark:text-indigo-300">{active.events} ev</span> ·{' '}
            <span className="text-rose-500 dark:text-rose-300">{active.alerts} alerts</span>
          </div>
        )}
      </div>

      <svg viewBox={`0 0 ${width} ${height}`} className="h-48 w-full select-none">
        <defs>
          <linearGradient id="evAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#6366f1" stopOpacity="0.26" />
            <stop offset="100%" stopColor="#6366f1" stopOpacity="0.01" />
          </linearGradient>
          <linearGradient id="alAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#f43f5e" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {/* Horizontal grid */}
        {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
          const y = height - padY - frac * (height - padY * 2);
          const tick = Math.round(frac * maxVal);
          return (
            <g key={frac}>
              <line
                x1={padX}
                y1={y}
                x2={width - padX}
                y2={y}
                stroke="var(--chart-grid)"
                strokeWidth="1"
              />
              <text
                x={padX - 6}
                y={y + 3}
                textAnchor="end"
                fill="var(--text-muted)"
                fontSize="9"
                fontFamily="JetBrains Mono, monospace"
              >
                {tick}
              </text>
            </g>
          );
        })}

        <path d={areaD(evPts)} fill="url(#evAreaGrad)" />
        <path d={pathD(evPts)} fill="none" stroke="#6366f1" strokeWidth="2" />

        <path d={areaD(alPts)} fill="url(#alAreaGrad)" />
        <path d={pathD(alPts)} fill="none" stroke="#f43f5e" strokeWidth="2" />

        {hoverIdx !== null && (
          <line
            x1={evPts[hoverIdx].x}
            y1={padY}
            x2={evPts[hoverIdx].x}
            y2={height - padY}
            stroke="var(--border-strong)"
            strokeDasharray="3 3"
          />
        )}

        {buckets.map((b, i) => {
          const x = evPts[i].x;
          return (
            <g key={i}>
              {(i === 0 || i === 5 || i === buckets.length - 1) && (
                <text
                  x={x}
                  y={height - 3}
                  textAnchor="middle"
                  fill="var(--text-muted)"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {b.label}
                </text>
              )}
              <circle
                cx={x}
                cy={evPts[i].y}
                r={hoverIdx === i ? 4 : 2.2}
                fill="#6366f1"
              />
              <circle
                cx={x}
                cy={alPts[i].y}
                r={hoverIdx === i ? 4 : 2.2}
                fill="#f43f5e"
              />
              <rect
                x={x - (width - padX * 2) / (buckets.length * 2)}
                y={padY}
                width={(width - padX * 2) / buckets.length}
                height={height - padY * 2}
                fill="transparent"
                className="cursor-crosshair"
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
              />
            </g>
          );
        })}
      </svg>
    </div>
  );
};

export const ThreatTopologyGraph: React.FC<{
  incidents: IncidentRecord[];
  alerts: AlertRecord[];
  assets: AssetRecord[];
  onSelectIncident: (incId: string) => void;
}> = ({ incidents, alerts, assets, onSelectIncident }) => {
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const graph = useMemo(() => {
    const activeAlerts = alerts.filter((a) => a.status !== 'false_positive').slice(0, 8);
    const sources = Array.from(new Set(activeAlerts.map((a) => a.source_ip || 'local-origin'))).slice(0, 5);
    const rules = Array.from(new Set(activeAlerts.map((a) => a.rule_id))).slice(0, 6);
    const hosts = Array.from(
      new Set([...activeAlerts.map((a) => a.host), ...assets.slice(0, 4).map((x) => x.hostname)])
    ).slice(0, 5);

    const links = activeAlerts.map((a) => ({
      src: a.source_ip || 'local-origin',
      rule: a.rule_id,
      host: a.host,
      severity: a.severity,
      incId: a.incident_id,
    }));

    return { sources, rules, hosts, links };
  }, [alerts, assets]);

  if (graph.links.length === 0) {
    return (
      <div
        className="t-muted flex h-56 flex-col items-center justify-center rounded-lg border border-dashed text-xs"
        style={{ borderColor: 'var(--border-strong)' }}
      >
        <span>No active attack paths observed.</span>
        <span className="mt-1 text-[11px]">Use the Simulation Studio to populate live topology edges.</span>
      </div>
    );
  }

  const w = 680;
  const h = 230;
  const colX = { src: 92, rule: 340, host: 588 };
  const yPos = (idx: number, total: number) =>
    total <= 1 ? h / 2 : 36 + (idx / (total - 1)) * (h - 68);

  const srcPos = Object.fromEntries(
    graph.sources.map((s, i) => [s, { x: colX.src, y: yPos(i, graph.sources.length) }])
  );
  const rulePos = Object.fromEntries(
    graph.rules.map((r, i) => [r, { x: colX.rule, y: yPos(i, graph.rules.length) }])
  );
  const hostPos = Object.fromEntries(
    graph.hosts.map((hs, i) => [hs, { x: colX.host, y: yPos(i, graph.hosts.length) }])
  );

  const sevColor = (sev: Severity) =>
    sev === 'critical' ? '#f43f5e' : sev === 'high' ? '#f59e0b' : '#6366f1';

  return (
    <div className="overflow-x-auto">
      <svg viewBox={`0 0 ${w} ${h}`} className="h-56 w-full min-w-[540px]">
        {/* Column Headers */}
        <text x={colX.src} y={16} textAnchor="middle" fill="var(--text-muted)" fontSize="9.5" fontWeight="600">
          SOURCE / ACTOR
        </text>
        <text x={colX.rule} y={16} textAnchor="middle" fill="var(--text-muted)" fontSize="9.5" fontWeight="600">
          SIGMA DETECTION
        </text>
        <text x={colX.host} y={16} textAnchor="middle" fill="var(--text-muted)" fontSize="9.5" fontWeight="600">
          TARGET ASSET
        </text>

        {/* Curved Edges */}
        {graph.links.map((lk, idx) => {
          const p1 = srcPos[lk.src];
          const p2 = rulePos[lk.rule];
          const p3 = hostPos[lk.host];
          if (!p1 || !p2 || !p3) return null;
          const isFocus =
            hoveredId === null ||
            hoveredId === lk.src ||
            hoveredId === lk.rule ||
            hoveredId === lk.host;
          const color = sevColor(lk.severity);
          const d1 = `M ${p1.x + 58},${p1.y} C ${(p1.x + p2.x) / 2},${p1.y} ${(p1.x + p2.x) / 2},${p2.y} ${p2.x - 54},${p2.y}`;
          const d2 = `M ${p2.x + 54},${p2.y} C ${(p2.x + p3.x) / 2},${p2.y} ${(p2.x + p3.x) / 2},${p3.y} ${p3.x - 66},${p3.y}`;
          return (
            <g key={idx} opacity={isFocus ? 0.85 : 0.14} className="transition-opacity duration-150">
              <path d={d1} fill="none" stroke={color} strokeWidth="1.6" />
              <path d={d2} fill="none" stroke={color} strokeWidth="1.6" />
            </g>
          );
        })}

        {/* Source Nodes */}
        {graph.sources.map((src) => {
          const p = srcPos[src];
          const matchingInc = incidents.find((inc) => inc.source_ips.includes(src));
          return (
            <g
              key={src}
              transform={`translate(${p.x - 66}, ${p.y - 13})`}
              className="cursor-pointer"
              onMouseEnter={() => setHoveredId(src)}
              onMouseLeave={() => setHoveredId(null)}
              onClick={() => matchingInc && onSelectIncident(matchingInc.incident_id)}
            >
              <rect
                width="132"
                height="26"
                rx="6"
                fill="var(--bg-subtle)"
                stroke={hoveredId === src ? '#f43f5e' : 'var(--border-strong)'}
                strokeWidth="1.2"
              />
              <circle cx="12" cy="13" r="3.5" fill="#f43f5e" />
              <text
                x="22"
                y="16.5"
                fill="var(--text-primary)"
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                {src.slice(0, 16)}
              </text>
            </g>
          );
        })}

        {/* Rule Nodes */}
        {graph.rules.map((rule) => {
          const p = rulePos[rule];
          const matchingAlert = alerts.find((a) => a.rule_id === rule);
          return (
            <g
              key={rule}
              transform={`translate(${p.x - 54}, ${p.y - 13})`}
              className="cursor-pointer"
              onMouseEnter={() => setHoveredId(rule)}
              onMouseLeave={() => setHoveredId(null)}
              onClick={() => matchingAlert?.incident_id && onSelectIncident(matchingAlert.incident_id)}
            >
              <rect
                width="108"
                height="26"
                rx="6"
                fill="var(--bg-surface)"
                stroke={hoveredId === rule ? '#6366f1' : '#6366f166'}
                strokeWidth="1.2"
              />
              <text
                x="54"
                y="16.5"
                textAnchor="middle"
                fill="var(--accent-text)"
                fontSize="10"
                fontWeight="600"
                fontFamily="JetBrains Mono, monospace"
              >
                {rule}
              </text>
            </g>
          );
        })}

        {/* Target Host Nodes */}
        {graph.hosts.map((host) => {
          const p = hostPos[host];
          const asset = assets.find((a) => a.hostname === host);
          const isIsolated = asset?.status === 'isolated';
          const matchingInc = incidents.find((inc) => inc.affected_hosts.includes(host));
          return (
            <g
              key={host}
              transform={`translate(${p.x - 66}, ${p.y - 13})`}
              className="cursor-pointer"
              onMouseEnter={() => setHoveredId(host)}
              onMouseLeave={() => setHoveredId(null)}
              onClick={() => matchingInc && onSelectIncident(matchingInc.incident_id)}
            >
              <rect
                width="144"
                height="26"
                rx="6"
                fill="var(--bg-subtle)"
                stroke={isIsolated ? '#f43f5e' : hoveredId === host ? '#10b981' : 'var(--border-strong)'}
                strokeWidth="1.2"
              />
              <circle cx="12" cy="13" r="3.5" fill={isIsolated ? '#f43f5e' : '#10b981'} />
              <text
                x="22"
                y="16.5"
                fill="var(--text-primary)"
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {host.length > 18 ? `${host.slice(0, 17)}…` : host}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};
