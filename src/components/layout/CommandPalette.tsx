'use client';

import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useRouter } from 'next/navigation';
import { AnimatePresence, motion } from 'framer-motion';
import { Command, Search, Terminal, X } from 'lucide-react';
import {
  readThemePreference,
  saveThemePreference,
} from '@/components/ThemeProvider';
import {
  nextSelectionIndex,
  parseValueCommand,
  searchWorkspaceNavigation,
} from '@/lib/tools/workspace-navigation';
import { searchAppPages } from '@/lib/pages';

interface PaletteEntry {
  key: string;
  name: string;
  description: string;
  href?: string;
  onSelect?: () => void;
  badge: string;
}

export default function CommandPalette() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const router = useRouter();
  const valueCommand = useMemo(() => parseValueCommand(query), [query]);
  const searchResults = useMemo(() => searchWorkspaceNavigation(query).slice(0, 8), [query]);
  const pageResults = useMemo(() => searchAppPages(query), [query]);

  const closePalette = useCallback(() => {
    setOpen(false);
    setQuery('');
    setSelectedIndex(0);
  }, []);

  const toggleTheme = useCallback(() => {
    const current = readThemePreference();
    const isLight =
      current === 'light' ||
      (current === 'system' &&
        typeof window !== 'undefined' &&
        window.matchMedia('(prefers-color-scheme: light)').matches);
    saveThemePreference(isLight ? 'dark' : 'light');
    closePalette();
  }, [closePalette]);

  /**
   * A value command ("dns example.com") is promoted above plain navigation
   * matches so pressing Enter runs the capability instead of merely opening it.
   * Static pages follow the workspace and capability hits: "settings" and
   * "changelog" are destinations, not capabilities, so they never outrank a
   * capability that matched the same query.
   */
  const entries = useMemo<PaletteEntry[]>(() => {
    const base: PaletteEntry[] = searchResults.map((result) => ({
      key: `${result.kind}-${result.id}`,
      name: result.name,
      description:
        result.kind === 'tool' ? `Capability in ${result.workspaceName}` : result.description,
      href: result.href,
      badge: result.kind,
    }));
    const pages: PaletteEntry[] = pageResults.map((page) => ({
      key: `page-${page.href}`,
      name: page.name,
      description: page.description,
      href: page.href,
      badge: 'page',
    }));

    const trimmedQuery = query.trim().toLowerCase();
    const themeAction: PaletteEntry = {
      key: 'action-toggle-theme',
      name: 'Toggle Theme (Light / Dark)',
      description: 'Switch the CyberKit console between Light and Dark mode',
      onSelect: toggleTheme,
      badge: 'action',
    };
    const matchesThemeQuery =
      trimmedQuery === '' ||
      ['theme', 'light', 'dark', 'toggle', 'appearance', 'mode'].some(
        (keyword) => keyword.includes(trimmedQuery) || trimmedQuery.includes(keyword)
      );

    const combined = matchesThemeQuery
      ? trimmedQuery === ''
        ? [...base, ...pages].slice(0, 7).concat(themeAction)
        : [themeAction, ...base, ...pages].slice(0, 8)
      : [...base, ...pages].slice(0, 8);

    if (!valueCommand) return combined;
    return [
      {
        key: 'value-command',
        name: `Run ${valueCommand.tool.name}`,
        description: `Prefill with ${valueCommand.value}`,
        href: valueCommand.href,
        badge: 'run',
      },
      ...combined.slice(0, 7),
    ];
  }, [searchResults, pageResults, valueCommand, query, toggleTheme]);

  const safeSelectedIndex = Math.min(selectedIndex, Math.max(entries.length - 1, 0));

  useEffect(() => {
    if (open) return;
    const prev = previousFocusRef.current;
    if (!prev) return;
    previousFocusRef.current = null;
    if (prev.isConnected) {
      const timer = window.setTimeout(() => prev.focus(), 0);
      return () => window.clearTimeout(timer);
    }
  }, [open]);

  useEffect(() => {
    const handleGlobalKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (open) {
          closePalette();
        } else {
          previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
          setOpen(true);
        }
        return;
      }
      if (!open) return;
      if (event.key === 'Escape') {
        closePalette();
        return;
      }
      if (event.key === 'Tab') {
        const dialog = dialogRef.current;
        if (!dialog) return;
        const focusable = dialog.querySelectorAll<HTMLElement>(
          'button, input, [href], [tabindex]:not([tabindex="-1"])'
        );
        if (!focusable.length) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        const active = document.activeElement;
        if (!dialog.contains(active)) {
          event.preventDefault();
          (event.shiftKey ? last : first).focus();
        } else if (event.shiftKey && active === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && active === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', handleGlobalKey);
    return () => window.removeEventListener('keydown', handleGlobalKey);
  }, [closePalette, open]);

  // The palette covers the page, so the page behind it must not scroll.
  useEffect(() => {
    if (!open) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => inputRef.current?.focus(), 30);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const el = document.getElementById(`command-result-${safeSelectedIndex}`);
    el?.scrollIntoView({ block: 'nearest' });
  }, [open, safeSelectedIndex]);

  const activateEntry = (entry: PaletteEntry) => {
    if (entry.onSelect) {
      entry.onSelect();
      return;
    }
    if (entry.href) {
      router.push(entry.href);
      closePalette();
    }
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setSelectedIndex((index) => nextSelectionIndex(index, 'next', entries.length));
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setSelectedIndex((index) => nextSelectionIndex(index, 'previous', entries.length));
    } else if (event.key === 'Enter' && entries[safeSelectedIndex]) {
      activateEntry(entries[safeSelectedIndex]);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
              className="fixed inset-0 z-50 flex items-start justify-center bg-[#050709]/80 px-3 pt-[8vh] backdrop-blur-md lg:pt-[12vh]"
              onClick={closePalette}
        >
          <motion.div
            ref={dialogRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="command-palette-title"
            initial={{ opacity: 0, scale: 0.96, y: -12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -12 }}
            className="glass-card w-full max-w-xl overflow-hidden border border-[color:var(--accent-border)] shadow-[0_30px_80px_rgba(0,0,0,0.45)]"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="flex items-center gap-3 border-b border-border px-4 py-4">
              <span id="command-palette-title" className="sr-only">Search CyberKit workspaces</span>
              <Search size={18} className="shrink-0 text-cyber-cyan" />
              <input
                ref={inputRef}
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setSelectedIndex(0);
                }}
                onKeyDown={handleKeyDown}
                placeholder="Jump to a workflow, workspace, or tool"
                aria-label="Jump to a workflow, workspace, or tool"
                role="combobox"
                aria-expanded="true"
                aria-controls="command-palette-results"
                aria-activedescendant={entries[safeSelectedIndex] ? `command-result-${safeSelectedIndex}` : undefined}
                className="flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
              />
              <button type="button" onClick={closePalette} aria-label="Close command palette" className="p-1 text-muted-foreground hover:text-foreground">
                <X size={16} />
              </button>
            </div>

            <div id="command-palette-results" role="listbox" className="max-h-80 overflow-y-auto p-2">
              {entries.length > 0 ? (
                entries.map((entry, index) => {
                  const active = index === safeSelectedIndex;
                  return (
                    <button
                      key={entry.key}
                      id={`command-result-${index}`}
                      type="button"
                      role="option"
                      aria-selected={active}
                      className={`relative flex w-full items-center gap-3 rounded-xl border px-3 py-3 text-left transition-colors ${
                        active
                          ? 'border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] text-foreground'
                          : 'border-transparent hover:border-[color:var(--accent-border)] hover:bg-surface-hover'
                      }`}
                      onMouseEnter={() => setSelectedIndex(index)}
                      onClick={() => activateEntry(entry)}
                    >
                      <span className="min-w-0 flex-1">
                        <span className="block text-sm font-medium">{entry.name}</span>
                        <span className="block truncate text-xs text-muted-foreground">
                          {entry.description}
                        </span>
                      </span>
                      <span className="badge badge-cyan capitalize">{entry.badge}</span>
                    </button>
                  );
                })
              ) : (
                <div className="px-4 py-10 text-center text-sm text-muted-foreground">
                  <Terminal size={24} className="mx-auto mb-2 opacity-40" />
                  No workspace, capability, or page matched &quot;{query}&quot;.
                </div>
              )}
            </div>

            <div className="flex flex-wrap gap-4 border-t border-border bg-[color:var(--panel-subtle)] px-4 py-2 text-xs text-muted-foreground">
              <span>↑↓ navigate</span>
              <span>↵ open</span>
              <span>esc close</span>
              <span className="hidden sm:inline">try: whois example.com</span>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

const subscribeNoop = () => () => {};
const getIsMacClient = () => /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
const getIsMacServer = () => false;

export function CommandPaletteTrigger() {
  const isMac = useSyncExternalStore(subscribeNoop, getIsMacClient, getIsMacServer);

  return (
    <button
      type="button"
      onClick={() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }))}
      className="flex min-h-11 min-w-11 shrink-0 items-center justify-center gap-2 rounded-md border border-border bg-surface px-3 py-1.5 md:min-h-9 text-xs text-muted-foreground transition-all hover:border-[color:var(--accent-border)] hover:bg-surface-hover hover:text-foreground"
      aria-label="Open command palette"
    >
      <Search size={14} aria-hidden="true" />
      <span className="hidden sm:inline">Search workflows</span>
      <kbd className="hidden items-center gap-0.5 rounded border border-border bg-muted px-1.5 py-0.5 text-xs sm:flex">
        {isMac ? <Command size={10} aria-hidden="true" /> : <span>Ctrl</span>} K
      </kbd>
    </button>
  );
}
