'use client';

import { ChevronRight } from 'lucide-react';
import { usePathname } from 'next/navigation';
import { CommandPaletteTrigger } from '@/components/layout/CommandPalette';

function pageContext(pathname: string) {
  if (pathname === '/dashboard' || pathname === '/') return { section: 'Console', page: 'Dashboard' };
  if (pathname === '/workspaces') return { section: 'Console', page: 'Workspaces' };
  if (pathname.startsWith('/workspaces/')) return { section: 'Workspace', page: 'Analysis console' };
  if (pathname.startsWith('/labs/')) return { section: 'Security Labs', page: 'Practice environment' };
  if (pathname === '/labs') return { section: 'Console', page: 'Security Labs' };
  if (pathname === '/audit') return { section: 'Console', page: 'Website Audit' };
  if (pathname === '/favorites') return { section: 'Library', page: 'Favorites' };
  if (pathname === '/reports') return { section: 'Library', page: 'Reports' };
  if (pathname === '/history') return { section: 'Library', page: 'History' };
  if (pathname === '/docs') return { section: 'Reference', page: 'HTTP API' };
  if (pathname === '/changelog') return { section: 'Reference', page: 'Changelog' };
  if (pathname === '/settings') return { section: 'System', page: 'Settings' };
  if (pathname === '/about') return { section: 'System', page: 'About CyberKit' };
  return { section: 'CyberKit', page: 'Security console' };
}

export default function ConsoleHeader() {
  const pathname = usePathname();
  const context = pageContext(pathname);

  return (
    <header className="console-header hidden md:flex">
      <div className="flex min-w-0 items-center gap-2">
        <p className="console-eyebrow">{context.section}</p>
        <ChevronRight size={13} className="text-muted-foreground" aria-hidden="true" />
        <p className="truncate text-sm font-semibold text-foreground">{context.page}</p>
      </div>
      <div className="ml-auto flex items-center gap-3">
        <div className="hidden items-center gap-2 text-xs text-muted-foreground lg:flex">
          <span className="status-dot status-dot-online" aria-hidden="true" />
          Local-first session
        </div>
        <CommandPaletteTrigger />
      </div>
    </header>
  );
}
