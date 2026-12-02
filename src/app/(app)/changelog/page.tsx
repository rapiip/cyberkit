import type { Metadata } from 'next';
import { Minus, Plus, RefreshCw, Wrench } from 'lucide-react';
import { changeKindLabel, changelog } from '@/lib/changelog';
import { formatDate } from '@/lib/utils/datetime';

export const metadata: Metadata = {
  title: 'Changelog',
  description: 'What changed in each CyberKit release, grouped by added, changed, fixed, and removed.',
  alternates: {
    canonical: '/changelog',
  },
};

const categories = [
  { kind: 'added', icon: Plus, color: 'text-cyber-green' },
  { kind: 'changed', icon: RefreshCw, color: 'text-cyber-cyan' },
  { kind: 'fixed', icon: Wrench, color: 'text-cyber-amber' },
  { kind: 'removed', icon: Minus, color: 'text-cyber-red' },
] as const;

export default function ChangelogPage() {
  return (
    <div className="page-shell-tight">
      <header className="border-b border-border pb-6">
        <div className="flex items-baseline justify-between gap-4">
          <h1 className="text-4xl font-semibold tracking-[-.055em]">Changelog</h1>
          <span className="text-sm text-muted-foreground">{changelog.length} releases</span>
        </div>
        <p className="mt-3 text-sm leading-6 text-muted-foreground">
          Features, fixes, and changes to how CyberKit handles your data.
        </p>
      </header>

      {changelog.map((entry) => (
        <section key={entry.version} aria-labelledby={`release-${entry.version}`}
          className="grid gap-5 border-b border-border py-8 last:border-0 lg:grid-cols-[8rem_minmax(0,1fr)] lg:gap-8">
          <header className="flex flex-wrap items-baseline gap-x-4 gap-y-1 lg:block">
            <h2 id={`release-${entry.version}`} className="font-mono text-xl font-semibold tracking-tight">v{entry.version}</h2>
            <time dateTime={entry.date} className="text-sm text-muted-foreground lg:mt-2 lg:block">{formatDate(entry.date)}</time>
          </header>
          <div className="min-w-0">
            <p className="max-w-prose text-lg font-medium leading-snug tracking-tight">{entry.summary}</p>
            {categories.map(({ kind, icon: Icon, color }) => {
              const changes = entry.changes.filter((change) => change.kind === kind);
              if (!changes.length) return null;
              return (
                <div key={kind} className="mt-5 rounded-lg border border-border bg-surface">
                  <h3 className="flex items-center gap-2 border-b border-border px-4 py-2.5 text-sm font-semibold">
                    <Icon size={15} className={color} aria-hidden="true" />{changeKindLabel[kind]}
                  </h3>
                  <ul className="list-disc space-y-2.5 py-4 pl-9 pr-4 text-sm leading-6 text-muted-foreground marker:text-border-bright">
                    {changes.map((change) => <li key={change.text} className="max-w-prose pl-1">{change.text}</li>)}
                  </ul>
                </div>
              );
            })}
          </div>
        </section>
      ))}
    </div>
  );
}
