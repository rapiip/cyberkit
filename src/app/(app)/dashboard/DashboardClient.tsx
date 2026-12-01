'use client';

import { useEffect, useMemo, useState, type ElementType, type FocusEvent, type KeyboardEvent } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  Bug,
  FileSearch,
  Globe2,
  LockKeyhole,
  Radar,
  Search,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
} from 'lucide-react';
import WorkspaceIcon from '@/components/workspaces/WorkspaceIcon';
import { useHistoryStore } from '@/lib/store';
import {
  priorityWorkspaces,
  searchWorkspaceNavigation,
} from '@/lib/tools/workspace-navigation';
import { formatDate } from '@/lib/utils/datetime';

interface GoalEntry {
  title: string;
  description: string;
  href: string;
  action: string;
  icon: ElementType;
  secondary?: { label: string; href: string };
}

const goalEntries: GoalEntry[] = [
  {
    title: 'Audit a website',
    description: 'Review TLS, headers, CORS, policies, robots.txt, and security.txt in one workflow.',
    href: '/workspaces/website-security-audit',
    action: 'Start website audit',
    icon: ShieldCheck,
  },
  {
    title: 'Investigate a domain or IP',
    description: 'Correlate DNS, DoH, registration, IP, ASN, and reputation context.',
    href: '/workspaces/domain-ip-intelligence',
    action: 'Start investigation',
    icon: Radar,
  },
  {
    title: 'Analyze a file or log',
    description: 'Inspect metadata, signatures, strings, hashes, and indicators locally.',
    href: '/workspaces/file-triage-ioc',
    action: 'Open file triage',
    icon: FileSearch,
  },
  {
    title: 'Find secrets or IOCs',
    description: 'Scan text and source material for exposed credentials and actionable indicators.',
    href: '/workspaces/secret-scanner',
    action: 'Scan for secrets',
    icon: Search,
    secondary: { label: 'Extract IOCs', href: '/workspaces/file-triage-ioc?tool=ioc-extractor' },
  },
  {
    title: 'Check CVE and KEV',
    description: 'Look up vulnerability records and known-exploitation context.',
    href: '/workspaces/cve-kev-intelligence',
    action: 'Check vulnerability',
    icon: Bug,
  },
  {
    title: 'Analyze a password or JWT',
    description: 'Assess password exposure and inspect token structure and claims.',
    href: '/workspaces/password-security',
    action: 'Analyze password',
    icon: LockKeyhole,
    secondary: { label: 'Inspect JWT', href: '/workspaces/jwt-inspector' },
  },
  {
    title: 'Decode a payload',
    description: 'Use transformation pipelines and focused CTF decoder utilities.',
    href: '/workspaces/ctf-decoder-workbench',
    action: 'Open decoder',
    icon: TerminalSquare,
    secondary: { label: 'Transform data', href: '/workspaces/data-transformation' },
  },
];

const fadeUp = {
  initial: { opacity: 0, y: 16 },
  animate: { opacity: 1, y: 0 },
};

export default function Dashboard() {
  const router = useRouter();
  const [searchQuery, setSearchQuery] = useState('');
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const { entries, loadFromStorage } = useHistoryStore();
  const searchResults = useMemo(
    () => (searchQuery.trim() ? searchWorkspaceNavigation(searchQuery).slice(0, 8) : []),
    [searchQuery]
  );
  const showSearch = isSearchOpen && searchQuery.trim().length > 0;

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  const handleSearchKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Escape' && isSearchOpen) {
      event.preventDefault();
      setIsSearchOpen(false);
    }
  };

  /**
   * Keeps the result list open while focus moves into it, so the dropdown can be
   * reached with the keyboard. A blur timer would close it mid-Tab.
   */
  const handleSearchBlur = (event: FocusEvent<HTMLDivElement>) => {
    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
      setIsSearchOpen(false);
    }
  };

  return (
    <div className="page-shell space-y-9">
      <motion.header {...fadeUp} transition={{ duration: 0.4 }} className="dashboard-hero">
        <div className="space-y-4">
          <div className="flex w-fit items-center gap-2 rounded-full border border-cyber-cyan/15 bg-cyber-cyan/8 px-3 py-1.5 text-xs text-cyber-cyan">
            <Sparkles size={13} />
            Analyst workspace
          </div>
          <div>
            <h1 className="max-w-3xl text-3xl font-bold leading-tight md:text-5xl">
              What do you need to <span className="gradient-text">investigate?</span>
            </h1>
            <p className="mt-3 max-w-2xl text-sm leading-6 text-muted-foreground md:text-base">
              Start with an outcome. CyberKit routes you to a focused workflow while keeping sensitive analysis local by default.
            </p>
          </div>
        </div>

        <div className="relative w-full text-left lg:max-w-md" onBlur={handleSearchBlur} onKeyDown={handleSearchKeyDown}>
          <Search size={16} className="absolute left-4 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <input
            value={searchQuery}
            onChange={(event) => setSearchQuery(event.target.value)}
            onFocus={() => setIsSearchOpen(true)}
            placeholder="Jump to a workflow, workspace, or tool"
            aria-label="Jump to a workflow, workspace, or tool"
            aria-expanded={showSearch}
            aria-controls="dashboard-search-results"
            role="combobox"
            aria-autocomplete="list"
            className="input-cyber py-3 pl-12 pr-4 text-sm"
          />
          {showSearch && (
            <div
              id="dashboard-search-results"
              className="glass-card absolute z-20 mt-2 w-full overflow-hidden border border-[color:var(--accent-border)] py-2 shadow-[0_20px_60px_rgba(0,0,0,0.4)]"
            >
              {searchResults.length > 0 ? (
                searchResults.map((result) => (
                  <button
                    key={`${result.kind}-${result.id}`}
                    type="button"
                    className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-hover focus-visible:bg-surface-hover"
                    onClick={() => {
                      setIsSearchOpen(false);
                      router.push(result.href);
                    }}
                  >
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium">{result.name}</span>
                      <span className="block truncate text-xs text-muted-foreground">
                        {result.kind === 'tool' ? `In ${result.workspaceName}` : result.description}
                      </span>
                    </span>
                    <span className="badge badge-cyan capitalize">{result.kind}</span>
                  </button>
                ))
              ) : (
                <div className="px-4 py-8 text-center text-sm text-muted-foreground" role="status">
                  No workspace or capability matched &quot;{searchQuery}&quot;.
                </div>
              )}
            </div>
          )}
          <p className="mt-2 px-1 text-xs text-muted-foreground">Search workspaces and individual capability panels.</p>
        </div>
      </motion.header>

      <motion.section {...fadeUp} transition={{ duration: 0.4, delay: 0.08 }} aria-labelledby="goal-entry-points">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
          <div>
            <p className="app-section-label mb-2">Common operations</p>
            <h2 id="goal-entry-points" className="text-xl font-semibold">Choose the job to run</h2>
            <p className="mt-1 text-sm text-muted-foreground">Task-first entry points for the most common security workflows.</p>
          </div>
          <Link href="/workspaces" className="flex items-center gap-1 text-sm text-cyber-cyan hover:text-foreground">
            Browse workspace catalog <ArrowRight size={13} />
          </Link>
        </div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {goalEntries.map((goal) => {
            const Icon = goal.icon;
            return (
              <article key={goal.title} className="glass-card interactive-card flex min-h-52 flex-col p-5">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyber-cyan/14 bg-cyber-cyan/8 text-cyber-cyan">
                  <Icon size={20} aria-hidden="true" />
                </div>
                <h3 className="mt-4 text-base font-semibold tracking-tight">{goal.title}</h3>
                <p className="mt-2 flex-1 text-sm leading-6 text-muted-foreground">{goal.description}</p>
                <div className="mt-4 flex flex-wrap items-center gap-3">
                  <Link href={goal.href} className="btn-cyber btn-primary text-xs">
                    {goal.action} <ArrowRight size={13} />
                  </Link>
                  {goal.secondary && (
                    <Link href={goal.secondary.href} className="text-xs text-muted-foreground hover:text-cyber-cyan">
                      {goal.secondary.label}
                    </Link>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      </motion.section>

      <motion.section {...fadeUp} transition={{ duration: 0.4, delay: 0.14 }} aria-labelledby="priority-workspaces">
        <div className="mb-4">
          <p className="app-section-label mb-2">Workspace index</p>
          <h2 id="priority-workspaces" className="text-xl font-semibold">Browse by workspace</h2>
          <p className="mt-1 text-sm text-muted-foreground">Use this when you already know the workflow family and want direct access.</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {priorityWorkspaces.map((workspace) => (
            <Link
              key={workspace.id}
              href={workspace.canonicalPath}
              className="glass-card interactive-card group flex items-center gap-3 p-4 transition-all hover:border-cyber-cyan/20"
            >
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-cyber-cyan/12 bg-cyber-cyan/8 text-cyber-cyan">
                <WorkspaceIcon name={workspace.icon} size={18} />
              </span>
              <span className="min-w-0">
                <span className="block truncate text-sm font-medium group-hover:text-cyber-cyan">{workspace.name}</span>
                <span className="text-xs text-muted-foreground">{workspace.goal}</span>
              </span>
            </Link>
          ))}
        </div>
      </motion.section>

      {entries.length > 0 && (
        <section aria-labelledby="recent-activity">
          <div className="mb-4 flex items-center justify-between">
            <h2 id="recent-activity" className="text-xl font-semibold">Recent activity</h2>
            <Link href="/history" className="text-xs text-muted-foreground hover:text-cyber-cyan">View history</Link>
          </div>
          <div className="glass-card divide-y divide-border">
            {entries.slice(0, 4).map((entry) => (
              <div key={entry.id} className="flex items-center gap-3 px-4 py-3">
                <Globe2 size={15} className="shrink-0 text-muted-foreground" />
                <span className="min-w-0 flex-1 truncate text-sm font-medium">{entry.toolName}</span>
                <span className="text-xs text-muted-foreground">
                  {formatDate(entry.createdAt)}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
