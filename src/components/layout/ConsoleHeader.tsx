'use client';

import { ChevronRight } from 'lucide-react';
import { usePathname } from 'next/navigation';
import { CommandPaletteTrigger } from '@/components/layout/CommandPalette';

import { pageContext } from '@/lib/navigation';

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
