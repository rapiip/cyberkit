'use client';

import { useSyncExternalStore } from 'react';
import { ChevronRight, Moon, Sun } from 'lucide-react';
import { usePathname } from 'next/navigation';
import { CommandPaletteTrigger } from '@/components/layout/CommandPalette';
import {
  getServerThemePreferenceSnapshot,
  readThemePreference,
  saveThemePreference,
  subscribeThemePreference,
} from '@/components/ThemeProvider';
import { pageContext } from '@/lib/navigation';

export function ThemeToggleButton() {
  const theme = useSyncExternalStore(
    subscribeThemePreference,
    readThemePreference,
    getServerThemePreferenceSnapshot
  );

  const isLight =
    theme === 'light' ||
    (theme === 'system' &&
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-color-scheme: light)').matches);

  const handleToggle = () => {
    saveThemePreference(isLight ? 'dark' : 'light');
  };

  return (
    <button
      type="button"
      onClick={handleToggle}
      aria-label={isLight ? 'Switch to Dark theme' : 'Switch to Light theme'}
      title={isLight ? 'Switch to Dark theme' : 'Switch to Light theme'}
      className="flex min-h-11 min-w-11 shrink-0 items-center justify-center gap-1.5 rounded-md border border-border bg-surface px-2.5 py-1.5 text-xs text-muted-foreground transition-all hover:border-[color:var(--accent-border)] hover:bg-surface-hover hover:text-foreground md:min-h-9 md:min-w-9"
    >
      {isLight ? (
        <Moon size={14} aria-hidden="true" />
      ) : (
        <Sun size={14} aria-hidden="true" />
      )}
      <span className="hidden lg:inline">{isLight ? 'Dark' : 'Light'}</span>
    </button>
  );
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
      <div className="ml-auto flex items-center gap-2.5">
        <div className="hidden items-center gap-2 text-xs text-muted-foreground lg:flex">
          <span className="status-dot status-dot-online" aria-hidden="true" />
          Local-first session
        </div>
        <ThemeToggleButton />
        <CommandPaletteTrigger />
      </div>
    </header>
  );
}
