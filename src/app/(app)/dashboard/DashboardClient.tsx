'use client';

import { useEffect, useMemo, useState, type ElementType, type FocusEvent, type KeyboardEvent } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  ArrowRight,
  Bug,
  FileSearch,
  Globe2,
  LockKeyhole,
  Radar,
  Search,
  ShieldCheck,
  TerminalSquare,
} from 'lucide-react';
import WorkspaceIcon from '@/components/workspaces/WorkspaceIcon';
import { useHistoryStore } from '@/lib/store';
import { allToolMetadata } from '@/lib/tools/metadata';
import {
  getWorkspaceToolHref,
  nextSelectionIndex,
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

export default function Dashboard() {
  const router = useRouter();
  const [searchQuery, setSearchQuery] = useState('');
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [activeSearchIndex, setActiveSearchIndex] = useState(0);
  const { entries, loadFromStorage } = useHistoryStore();
  const searchResults = useMemo(
    () => (searchQuery.trim() ? searchWorkspaceNavigation(searchQuery).slice(0, 8) : []),
    [searchQuery]
  );
  const showSearch = isSearchOpen && searchQuery.trim().length > 0;
  const safeSearchIndex = Math.min(activeSearchIndex, Math.max(searchResults.length - 1, 0));

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  const handleSearchKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Escape' && isSearchOpen) {
      event.preventDefault();
      setIsSearchOpen(false);
      return;
    }
    if (!showSearch || searchResults.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveSearchIndex((index) => nextSelectionIndex(index, 'next', searchResults.length));
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveSearchIndex((index) => nextSelectionIndex(index, 'previous', searchResults.length));
    } else if (event.key === 'Enter' && searchResults[safeSearchIndex]) {
      event.preventDefault();
      setIsSearchOpen(false);
      router.push(searchResults[safeSearchIndex].href);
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
    <div className="page-shell space-y-8 @container">
      <header className="dashboard-hero">
        <div>
          <h1 className="text-[clamp(1.65rem,5cqw,2.75rem)] font-semibold leading-tight tracking-[-.045em]">Security workbench</h1>
        </div>

        <div className="relative w-full text-left" onBlur={handleSearchBlur} onKeyDown={handleSearchKeyDown}>
          <Search size={16} className="absolute left-4 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <input
            value={searchQuery}
            onChange={(event) => {
              setSearchQuery(event.target.value);
              setActiveSearchIndex(0);
              setIsSearchOpen(true);
            }}
            onFocus={() => setIsSearchOpen(true)}
            placeholder="Search workspaces and tools"
            aria-label="Jump to a workflow, workspace, or tool"
            aria-expanded={showSearch}
            aria-controls="dashboard-search-results"
            aria-activedescendant={showSearch && searchResults[safeSearchIndex] ? `dashboard-result-${safeSearchIndex}` : undefined}
            role="combobox"
            aria-autocomplete="list"
            className="input-cyber py-3 pl-12 pr-4 text-sm"
          />
          {showSearch && (
            <div
              id="dashboard-search-results"
              role="listbox"
              aria-label="Search results"
              className="glass-card absolute z-20 mt-2 w-full overflow-hidden border border-[color:var(--accent-border)] py-2 shadow-[0_20px_60px_rgba(0,0,0,0.4)]"
            >
              {searchResults.length > 0 ? (
                searchResults.map((result, index) => {
                  const active = index === safeSearchIndex;
                  return (
                    <div
                      key={`${result.kind}-${result.id}`}
                      id={`dashboard-result-${index}`}
                      role="option"
                      aria-selected={active}
                    >
                      <button
                        type="button"
                        className={`flex w-full items-center gap-3 px-4 py-3 text-left transition-colors ${
                          active ? 'bg-surface-hover text-foreground' : 'hover:bg-surface-hover focus-visible:bg-surface-hover'
                        }`}
                        onMouseEnter={() => setActiveSearchIndex(index)}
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
                    </div>
                  );
                })
              ) : (
                <div className="px-4 py-8 text-center text-sm text-muted-foreground" role="status">
                  No workspace or capability matched &quot;{searchQuery}&quot;.
                </div>
              )}
            </div>
          )}
        </div>
      </header>

      {entries.length > 0 && (
        <section aria-labelledby="recent-activity">
          <div className="mb-4 flex items-center justify-between">
            <h2 id="recent-activity" className="text-xl font-semibold">Recent activity</h2>
            <Link href="/history" className="text-xs text-muted-foreground hover:text-cyber-cyan">View history</Link>
          </div>
          <div className="glass-card divide-y divide-border">
            {entries.slice(0, 4).map((entry) => {
              const matchedTool = allToolMetadata.find((tool) => tool.id === entry.toolId);
              const href = matchedTool ? getWorkspaceToolHref(matchedTool) : '/history';
              return (
                <Link
                  key={entry.id}
                  href={href}
                  className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-surface-hover"
                >
                  <Globe2 size={15} className="shrink-0 text-muted-foreground" aria-hidden="true" />
                  <span className="min-w-0 flex-1 truncate text-sm font-medium">{entry.toolName}</span>
                  <span className="text-xs text-muted-foreground">
                    {formatDate(entry.createdAt)}
                  </span>
                  <ArrowRight size={13} className="shrink-0 text-muted-foreground" aria-hidden="true" />
                </Link>
              );
            })}
          </div>
        </section>
      )}

      <section aria-labelledby="goal-entry-points">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 id="goal-entry-points" className="text-xl font-semibold">Start an investigation</h2>
          </div>
          <Link href="/workspaces" className="flex items-center gap-1 text-sm text-cyber-cyan hover:text-foreground">
            Browse workspace catalog <ArrowRight size={13} />
          </Link>
        </div>
        <div className="grid gap-3 @min-[40rem]:grid-cols-2">
          {goalEntries.map((goal) => {
            const Icon = goal.icon;
            return (
              <article key={goal.title} data-workspace={goal.href.split("/").pop()} className="investigation glass-card relative grid grid-cols-[auto_minmax(0,1fr)] grid-rows-[auto_1fr_auto] gap-x-3 px-4 pt-4 pb-2">
                <div className="workspace-glyph row-span-3">
                  <Icon size={20} aria-hidden="true" />
                </div>
                <h3 className="text-base font-semibold tracking-tight">{goal.title}</h3>
                <p className="col-start-2 mt-1 text-sm leading-6 text-muted-foreground">{goal.description}</p>
                <div className="col-start-2 mt-1 flex flex-wrap items-center gap-x-4">
                  <Link href={goal.href} className="inline-flex min-h-11 items-center gap-2 text-sm font-medium text-[color:var(--workspace-ink)] after:absolute after:inset-0 hover:underline">
                    {goal.action} <ArrowRight size={13} />
                  </Link>
                  {goal.secondary && (
                    <Link href={goal.secondary.href} className="relative inline-flex min-h-11 items-center text-sm underline underline-offset-4 text-muted-foreground hover:text-cyber-cyan">
                      {goal.secondary.label}
                    </Link>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      </section>

      <section aria-labelledby="priority-workspaces">
        <div className="mb-4">
          <h2 id="priority-workspaces" className="text-xl font-semibold">Browse by workspace</h2>
          <p className="mt-1 text-sm text-muted-foreground">Open a frequently used workspace directly.</p>
        </div>
        <ul className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,18rem),1fr))] gap-x-6 border-t border-border">
          {priorityWorkspaces.map((workspace) => (
            <li data-workspace={workspace.id} key={workspace.id} className="border-b border-border">
              <Link
                href={workspace.canonicalPath}
                className="group flex h-full items-start gap-3 rounded-sm px-2 py-3 hover:bg-surface-hover focus-visible:bg-surface-hover"
              >
                <span className="mt-0.5 shrink-0 text-[color:var(--workspace-ink)]" aria-hidden="true">
                  <WorkspaceIcon name={workspace.icon} size={18} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="line-clamp-2 text-sm font-semibold group-hover:text-cyber-cyan">{workspace.name}</span>
                  <span className="mt-1 block text-xs leading-5 text-muted-foreground">{workspace.goal}</span>
                </span>
                <ArrowRight size={14} className="mt-1 shrink-0 text-muted-foreground" aria-hidden="true" />
              </Link>
            </li>
          ))}
        </ul>
      </section>


    </div>
  );
}
