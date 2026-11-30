import React, { useEffect, useState } from 'react';
import { Eye, Globe, Search } from 'lucide-react';
import { api } from '../api';
import { fmtTime } from '../components/Badge';
import { JsonModal } from '../components/JsonModal';
import type { SecurityEvent } from '../types';

const SOURCES = [
  { id: '', label: 'All Sources' },
  { id: 'suricata', label: 'Suricata IDS' },
  { id: 'zeek', label: 'Zeek NSM' },
  { id: 'wazuh', label: 'Wazuh SIEM' },
  { id: 'sysmon', label: 'Sysmon' },
  { id: 'linux_audit', label: 'Linux Audit' },
  { id: 'fim', label: 'FIM' },
  { id: 'cloud_audit', label: 'Cloud IAM' },
];

export const NetworkPage: React.FC = () => {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [source, setSource] = useState<string>('');
  const [search, setSearch] = useState<string>('');
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const load = async () => {
    const data = await api.events({
      source: source || undefined,
      search: search || undefined,
      limit: 120,
    });
    setEvents(data);
  };

  useEffect(() => {
    load();
  }, [source]);

  return (
    <div className="space-y-4">
      <div className="soc-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
        <div className="flex flex-wrap items-center gap-1.5">
          <Globe className="mr-1 h-4 w-4 text-blue-600 dark:text-blue-400" />
          {SOURCES.map((s) => (
            <button
              key={s.id || 'all'}
              onClick={() => setSource(s.id)}
              className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                source === s.id
                  ? 'border border-blue-500/35 bg-blue-600/12 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                  : 't-muted soc-row-hover'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>

        <div className="relative flex">
          <Search className="t-muted absolute left-2.5 top-2 h-3.5 w-3.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && load()}
            placeholder="Search IP, domain, command, log..."
            className="soc-input rounded-l-lg py-1.5 pl-8 pr-3 text-xs"
          />
          <button
            onClick={load}
            className="soc-subcard soc-row-hover t-primary rounded-r-lg border-l-0 px-3 py-1.5 text-xs font-medium"
          >
            Query
          </button>
        </div>
      </div>

      <div className="soc-card overflow-hidden rounded-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Event Type</th>
                <th className="px-4 py-3">Host</th>
                <th className="px-4 py-3">Flow (Src → Dst:Port)</th>
                <th className="px-4 py-3">Observable / Log</th>
                <th className="px-4 py-3 text-right">Raw</th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {events.map((ev) => (
                <tr key={ev.event_id} className="soc-row-hover">
                  <td className="t-muted px-4 py-2.5 font-mono text-[11px] whitespace-nowrap">
                    {fmtTime(ev.timestamp)}
                  </td>
                  <td className="t-accent px-4 py-2.5 font-mono uppercase">{ev.source}</td>
                  <td className="t-primary px-4 py-2.5 font-mono">{ev.event_type}</td>
                  <td className="t-secondary px-4 py-2.5 font-mono">{ev.host}</td>
                  <td className="px-4 py-2.5 font-mono text-amber-600 dark:text-amber-300 whitespace-nowrap">
                    {ev.source_ip || 'local'} → {ev.dest_ip || 'host'}
                    {ev.dest_port ? `:${ev.dest_port}` : ''}
                  </td>
                  <td className="t-secondary max-w-md truncate px-4 py-2.5 font-mono text-[11px]">
                    {ev.domain || ev.url || ev.file_path || ev.command_line || ev.raw_log}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      onClick={() => setSelectedEvent(ev)}
                      className="soc-subcard soc-row-hover t-secondary rounded p-1"
                      title="Inspect Event JSON"
                    >
                      <Eye className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={7} className="t-muted py-12 text-center text-xs">
                    No telemetry events match the selected filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedEvent && (
        <JsonModal
          title={`Normalized Event · ${selectedEvent.event_type}`}
          subtitle={`${selectedEvent.event_id} · ${selectedEvent.source} · ${selectedEvent.host}`}
          payload={selectedEvent}
          onClose={() => setSelectedEvent(null)}
        />
      )}
    </div>
  );
};
