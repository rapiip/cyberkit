import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowRight, FlaskConical, Layers3 } from 'lucide-react';
import WorkspaceIcon from '@/components/workspaces/WorkspaceIcon';
import { workspaceRegistry, type WorkspaceDefinition } from '@/lib/tools/workspaces';

export const metadata: Metadata = {
  title: 'Security Workspaces',
  description: 'Start a focused CyberKit security workflow instead of navigating a flat list of utilities.',
  alternates: { canonical: '/workspaces' },
};

const maturityCopy: Record<WorkspaceDefinition['maturity'], string> = {
  core: 'Primary workflows maintained for routine security analysis.',
  utility: 'Supporting workbenches and focused transformation utilities.',
  experimental: 'Isolated learning and simulation experiences.',
};

export default function WorkspacesPage() {
  const groups = (['core', 'utility'] as const).map((maturity) => ({
    maturity,
    workspaces: workspaceRegistry.filter((workspace) => workspace.maturity === maturity),
  }));

  return (
    <div className="page-shell space-y-10">
      <header className="catalog-hero">
        <div className="max-w-3xl space-y-3">
          <h1 className="text-4xl font-semibold tracking-[-.055em] md:text-5xl">Security workspaces</h1>
          <p className="text-sm leading-6 text-muted-foreground md:text-base">
            Choose a workflow to see its tools, from website audits to local file analysis.
          </p>
        </div>
        <nav aria-label="Workspace groups" className="flex flex-wrap gap-x-5 text-sm font-medium text-cyber-cyan">
          {groups.map(({ maturity, workspaces }) => (
            <a key={maturity} href={`#${maturity}-workspaces`} className="inline-flex min-h-11 items-center gap-2 hover:underline">
              {maturity === 'core' ? 'Core' : 'Utilities'}
              <span className="text-xs text-muted-foreground">{workspaces.length}</span>
            </a>
          ))}
          <a href="#experimental-workspaces" className="inline-flex min-h-11 items-center hover:underline">Labs</a>
        </nav>
      </header>

      {groups.map(({ maturity, workspaces }) => (
        <section key={maturity} aria-labelledby={`${maturity}-workspaces`}>
          <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
            <div>
              <h2 id={`${maturity}-workspaces`} className="scroll-mt-24 text-xl font-semibold">
                {maturity === 'core' ? 'Core workflows' : 'Utility workbenches'}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">{maturityCopy[maturity]}</p>
            </div>
          </div>
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,19rem),1fr))] gap-3">
            {workspaces.map((workspace) => (
              <Link
                key={workspace.id}
                href={workspace.canonicalPath}
                data-workspace={workspace.id}
                className="workspace-entry glass-card interactive-card group flex flex-col p-4"
              >
                <div className="flex items-center gap-3">
                  <div className="workspace-glyph">
                    <WorkspaceIcon name={workspace.icon} />
                  </div>
                  <h3 className="text-base font-semibold leading-5 tracking-tight">{workspace.name}</h3>
                </div>
                <p className="mt-2 flex-1 text-sm leading-6 text-muted-foreground">
                  {workspace.description}
                </p>
                <div className="mt-4 flex items-center justify-between border-t border-border pt-4 text-xs">
                  <span className="text-muted-foreground">
                      {workspace.toolIds.length} {workspace.toolIds.length === 1 ? 'capability' : 'capabilities'}
                    </span>
                  <span className="flex items-center gap-1 text-[color:var(--workspace-ink)]">
                    Open workspace <ArrowRight size={13} />
                  </span>
                </div>
              </Link>
            ))}
          </div>
        </section>
      ))}

      <section aria-labelledby="experimental-workspaces">
        <div className="mb-4">
          <p className="app-section-label mb-2">Practice</p>
          <h2 id="experimental-workspaces" className="scroll-mt-24 text-xl font-semibold">Experimental</h2>
          <p className="mt-1 text-sm text-muted-foreground">{maturityCopy.experimental}</p>
        </div>
        <Link
          href="/labs"
          className="glass-card interactive-card group flex max-w-2xl items-start gap-4 p-5 transition-all hover:border-border-bright"
        >
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-border bg-[color:var(--panel-subtle)] text-cyber-purple">
            <FlaskConical size={22} />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-semibold group-hover:text-foreground">Security Labs</h3>
              <span className="badge badge-purple">Experimental</span>
            </div>
            <p className="mt-2 text-sm leading-6 text-muted-foreground">
              Practice isolated vulnerability scenarios. Labs are separated from operational
              analysis workflows and do not count toward the {workspaceRegistry.length} workspace limit.
            </p>
            <span className="mt-3 inline-flex items-center gap-1 text-xs text-cyber-purple">
              Open labs <Layers3 size={13} />
            </span>
          </div>
        </Link>
      </section>
    </div>
  );
}
