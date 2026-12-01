import type { Metadata } from 'next';
import { ScrollText } from 'lucide-react';
import { changeKindBadge, changeKindLabel, changelog } from '@/lib/changelog';
import { formatDate } from '@/lib/utils/datetime';

export const metadata: Metadata = {
  title: 'Changelog',
  description: 'What changed in each CyberKit release, grouped by added, changed, fixed, and removed.',
  alternates: {
    canonical: '/changelog',
  },
};

export default function ChangelogPage() {
  return (
    <div className="page-shell-tight max-w-4xl space-y-8">
      <header className="max-w-2xl space-y-3">
        <div className="badge badge-cyan">{changelog.length} releases</div>
        <h1 className="flex items-center gap-2 text-2xl font-bold md:text-3xl">
          <ScrollText size={24} className="text-cyber-cyan" /> Changelog
        </h1>
        <p className="text-sm leading-6 text-muted-foreground md:text-base">
          Every release, newest first. Behaviour changes that affect stored browser data or shared URLs are
          called out explicitly.
        </p>
      </header>

      <div className="space-y-6">
        {changelog.map((entry) => (
          <section key={entry.version} className="glass-card p-5" aria-labelledby={`release-${entry.version}`}>
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 id={`release-${entry.version}`} className="font-mono text-lg font-semibold">
                v{entry.version}
              </h2>
              <time dateTime={entry.date} className="text-xs text-muted-foreground">
                {formatDate(entry.date)}
              </time>
            </div>
            <p className="mt-2 text-sm leading-6 text-muted-foreground">{entry.summary}</p>

            <ul className="mt-4 space-y-2.5">
              {entry.changes.map((change) => (
                <li key={change.text} className="flex gap-3 text-sm leading-6">
                  <span className={`badge ${changeKindBadge[change.kind]} mt-0.5 shrink-0 text-xs`}>
                    {changeKindLabel[change.kind]}
                  </span>
                  <span className="text-muted-foreground">{change.text}</span>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </div>
  );
}
