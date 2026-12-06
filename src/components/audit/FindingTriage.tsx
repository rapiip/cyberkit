'use client';

import { useEffect, useState } from 'react';
import type { Finding } from '@/lib/tools/types';
import {
  TRIAGE_LABELS,
  TRIAGE_STATUSES,
  fingerprintFinding,
  useTriageStore,
  type TriageStatus,
} from '@/lib/triage';

interface FindingTriageProps {
  finding: Finding;
  target: string;
}

/**
 * Inline triage controls for one finding.
 *
 * The record is keyed by a deterministic fingerprint, so setting a status here
 * also suppresses the same finding in exports after a re-run.
 */
export default function FindingTriage({ finding, target }: FindingTriageProps) {
  const { records, loaded, loadFromStorage, setStatus, setNote, setOwner } = useTriageStore();
  const [showNote, setShowNote] = useState(false);
  useEffect(() => {
    if (!loaded) loadFromStorage();
  }, [loaded, loadFromStorage]);

  const fingerprint = fingerprintFinding({ target, finding });
  const record = records[fingerprint];
  const status = record?.status ?? 'open';

  return (
    <div className="mt-3 rounded-lg border border-border bg-surface px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <label className="text-xs text-muted-foreground" htmlFor={`triage-${fingerprint}`}>
          Triage
        </label>
        <select
          id={`triage-${fingerprint}`}
          value={status}
          onChange={(event) => setStatus({ target, finding }, event.target.value as TriageStatus)}
          className="input-cyber w-auto px-2 py-1 text-xs"
        >
          {TRIAGE_STATUSES.map((value) => (
            <option key={value} value={value}>
              {TRIAGE_LABELS[value]}
            </option>
          ))}
        </select>
        <input
          value={record?.owner ?? ''}
          onChange={(event) => setOwner({ target, finding }, event.target.value)}
          placeholder="Owner"
          aria-label="Finding owner"
          className="input-cyber w-32 px-2 py-1 text-xs"
        />
        <button
          type="button"
          onClick={() => setShowNote((current) => !current)}
          className="text-xs text-cyber-cyan hover:text-foreground"
        >
          {showNote ? 'Hide note' : record?.note ? 'Edit note' : 'Add note'}
        </button>
        <span className="font-mono text-[10px] text-muted-foreground">{fingerprint}</span>
      </div>
      {showNote && (
        <textarea
          value={record?.note ?? ''}
          onChange={(event) => setNote({ target, finding }, event.target.value)}
          placeholder="Why this status was chosen, or what still needs to be done."
          aria-label="Triage note"
          rows={2}
          className="input-cyber mt-2 w-full px-2 py-1 text-xs"
        />
      )}
    </div>
  );
}
