export interface SnapshotDiff {
  headerChanges: Array<{ header: string; before: string | null; after: string | null }>;
  cspChanges: Array<{ directive: string; before: string | null; after: string | null }>;
  redirectChanged: boolean;
  redirects: { before: string[]; after: string[] };
  tls?: {
    protocol: { before: string | null; after: string | null };
    cipher: { before: string | null; after: string | null };
    validTo: { before: string | null; after: string | null };
  };
  newOrigins: string[];
  removedOrigins: string[];
  supportFiles: Array<{ key: string; beforeStatus: number | null; afterStatus: number; changed: boolean }>;
}

function tlsDiffRows(diff: SnapshotDiff) {
  const tls = diff.tls;
  if (!tls) return [];
  return [
    { label: 'Protocol', before: tls.protocol?.before ?? null, after: tls.protocol?.after ?? null },
    { label: 'Cipher', before: tls.cipher?.before ?? null, after: tls.cipher?.after ?? null },
    { label: 'Valid until', before: tls.validTo?.before ?? null, after: tls.validTo?.after ?? null },
  ].filter((row) => row.before !== row.after);
}

export function AuditSnapshotDiff({ snapshotDiff }: { snapshotDiff: SnapshotDiff }) {
  const tlsTransitions = tlsDiffRows(snapshotDiff);

  return (
    <section className="glass-card p-6 space-y-4" aria-labelledby="snapshot-diff-heading">
      <div>
        <p className="app-section-label mb-2">Regression diff</p>
        <h2 id="snapshot-diff-heading" className="text-lg font-semibold text-foreground">Snapshot changes since baseline</h2>
        <p className="mt-1 text-xs text-muted-foreground">Compares headers, CSP directives, redirects, TLS, external origins, and standards files between runs.</p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-sm">
        <div className="rounded-lg border border-border bg-surface p-3"><p className="text-xs text-muted-foreground">Header changes</p><p className="font-mono text-lg font-semibold text-foreground">{snapshotDiff.headerChanges.length}</p></div>
        <div className="rounded-lg border border-border bg-surface p-3"><p className="text-xs text-muted-foreground">CSP changes</p><p className="font-mono text-lg font-semibold text-foreground">{snapshotDiff.cspChanges.length}</p></div>
        <div className="rounded-lg border border-border bg-surface p-3"><p className="text-xs text-muted-foreground">Redirect changed</p><p className="text-sm font-semibold text-foreground">{snapshotDiff.redirectChanged ? 'yes' : 'no'}</p></div>
        <div className="rounded-lg border border-border bg-surface p-3"><p className="text-xs text-muted-foreground">Origin delta</p><p className="font-mono text-sm font-semibold text-foreground">+{snapshotDiff.newOrigins.length} / -{snapshotDiff.removedOrigins.length}</p></div>
      </div>

      {snapshotDiff.headerChanges.length > 0 && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Header transitions</p>
          <div className="mt-2 space-y-2">
            {snapshotDiff.headerChanges.map((change) => (
              <div key={change.header} className="text-xs">
                <p className="font-mono font-semibold text-foreground">{change.header}</p>
                <p className="mt-1 break-all text-status-fail">- {change.before ?? '(absent)'}</p>
                <p className="mt-1 break-all text-status-pass">+ {change.after ?? '(absent)'}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {snapshotDiff.cspChanges.length > 0 && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">CSP directive transitions</p>
          <div className="mt-2 space-y-2">
            {snapshotDiff.cspChanges.map((change) => (
              <div key={change.directive} className="text-xs">
                <p className="font-mono font-semibold text-foreground">{change.directive}</p>
                <p className="mt-1 break-all text-status-fail">- {change.before ?? '(absent)'}</p>
                <p className="mt-1 break-all text-status-pass">+ {change.after ?? '(absent)'}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {tlsTransitions.length > 0 && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">TLS transitions</p>
          <div className="mt-2 space-y-2">
            {tlsTransitions.map((change) => (
              <div key={change.label} className="text-xs">
                <p className="font-mono font-semibold text-foreground">{change.label}</p>
                <p className="mt-1 break-all text-status-fail">- {change.before ?? '(absent)'}</p>
                <p className="mt-1 break-all text-status-pass">+ {change.after ?? '(absent)'}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {snapshotDiff.redirectChanged && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Redirect chain</p>
          <div className="mt-2 grid gap-3 sm:grid-cols-2">
            <div>
              <p className="text-xs font-semibold text-muted-foreground">Before</p>
              <div className="mt-1 space-y-1 font-mono text-xs">
                {snapshotDiff.redirects.before.length
                  ? snapshotDiff.redirects.before.map((hop, idx) => <p key={`${hop}-${idx}`} className="break-all text-status-fail">- {hop}</p>)
                  : <p className="text-muted-foreground">(no hops)</p>}
              </div>
            </div>
            <div>
              <p className="text-xs font-semibold text-muted-foreground">After</p>
              <div className="mt-1 space-y-1 font-mono text-xs">
                {snapshotDiff.redirects.after.length
                  ? snapshotDiff.redirects.after.map((hop, idx) => <p key={`${hop}-${idx}`} className="break-all text-status-pass">+ {hop}</p>)
                  : <p className="text-muted-foreground">(no hops)</p>}
              </div>
            </div>
          </div>
        </div>
      )}

      {(snapshotDiff.newOrigins.length > 0 || snapshotDiff.removedOrigins.length > 0) && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Origin transitions</p>
          <div className="mt-2 space-y-1 font-mono text-xs">
            {snapshotDiff.newOrigins.map((origin) => <p key={origin} className="break-all text-status-warn">+ {origin}</p>)}
            {snapshotDiff.removedOrigins.map((origin) => <p key={origin} className="break-all text-muted-foreground">- {origin}</p>)}
          </div>
        </div>
      )}

      {snapshotDiff.supportFiles.length > 0 && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Standards file transitions</p>
          <div className="mt-2 space-y-1 font-mono text-xs">
            {snapshotDiff.supportFiles.map((entry) => (
              <p key={entry.key} className={entry.changed ? 'break-all text-status-warn' : 'break-all text-muted-foreground'}>
                {entry.key}: {entry.beforeStatus ?? '(absent)'} → {entry.afterStatus}
              </p>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
