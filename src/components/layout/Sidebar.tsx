'use client';

import Link from 'next/link';
import BrandMark from '@/components/BrandMark';
import { CommandPaletteTrigger } from '@/components/layout/CommandPalette';
import { ThemeToggleButton } from '@/components/layout/ConsoleHeader';
import { usePathname } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ChevronLeft, ChevronRight, Menu, X } from 'lucide-react';
import {
  pageContext,
  primaryNavigation,
  secondaryNavigation,
  type NavigationItem,
} from '@/lib/navigation';
import { navigationIcons } from '@/components/icons';

export default function Sidebar() {
  const pathname = usePathname();
  const context = pageContext(pathname);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const openButtonRef = useRef<HTMLButtonElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const mobileDialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!mobileOpen) return;
    const focusTimer = window.setTimeout(() => closeButtonRef.current?.focus(), 0);
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileOpen(false);
        openButtonRef.current?.focus();
      }
    };
    const trapFocus = (event: KeyboardEvent) => {
      if (event.key !== 'Tab') return;
      const dialog = mobileDialogRef.current;
      if (!dialog) return;
      const focusable = dialog.querySelectorAll<HTMLElement>(
        'button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
      );
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      // Focus can escape to the page behind the drawer; pull it back in.
      if (!dialog.contains(active)) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
        return;
      }
      if (event.shiftKey && active === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    };
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', closeOnEscape);
    window.addEventListener('keydown', trapFocus);
    return () => {
      window.clearTimeout(focusTimer);
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', closeOnEscape);
      window.removeEventListener('keydown', trapFocus);
    };
  }, [mobileOpen]);

  const isActive = (href: string) => {
    if (href === '/dashboard') return pathname === '/dashboard' || pathname === '/';
    if (href === '/workspaces') return pathname === '/workspaces';
    return pathname.startsWith(href);
  };

  const renderNavigation = (items: NavigationItem[], isCollapsed: boolean, isMobile: boolean) =>
    items.map((item) => {
      const Icon = navigationIcons[item.icon];
      const active = isActive(item.href);
      return (
        <Link
          key={item.href}
          href={item.href}
          onClick={() => setMobileOpen(false)}
          aria-current={active ? 'page' : undefined}
          aria-label={item.label}
          title={isCollapsed ? item.label : undefined}
          className={`group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
            active ? 'text-cyber-cyan' : 'text-muted-foreground hover:bg-surface-hover hover:text-foreground'
          }`}
        >
          {active && (
            <motion.span
              layoutId={!isMobile ? 'desktopNavIndicator' : undefined}
              className="absolute inset-0 rounded-lg border border-cyber-cyan/18 bg-cyber-cyan/10"
            />
          )}
          <Icon size={18} className="relative z-10 shrink-0" aria-hidden="true" />
          {!isCollapsed && <span className="relative z-10 whitespace-nowrap">{item.label}</span>}
        </Link>
      );
    });

  const sidebarContent = (isCollapsed: boolean, isMobile: boolean) => (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="flex h-[68px] shrink-0 items-center border-b border-border px-5">
        <Link href="/" aria-label="CyberKit home" className="flex items-center gap-2">
          <BrandMark />
          {!isCollapsed && <span className="text-[23px] font-semibold tracking-[-.065em]">CyberKit</span>}
        </Link>
      </div>

      <nav aria-label="Primary navigation" className="flex-1 overflow-y-auto px-2 py-4 scrollbar-thin">
        {!isCollapsed && <p className="app-section-label px-3 pb-2">Console</p>}
        <div className="space-y-1">{renderNavigation(primaryNavigation, isCollapsed, isMobile)}</div>

        <div className="my-4 border-t border-border/70" />
        {!isCollapsed && <p className="app-section-label px-3 pb-2">Tools &amp; library</p>}
        <div className="space-y-1">{renderNavigation(secondaryNavigation, isCollapsed, isMobile)}</div>
      </nav>

      <div className="hidden shrink-0 border-t border-border px-2 py-3 md:flex">
        <button
          type="button"
          onClick={() => setCollapsed((value) => !value)}
          className="btn-ghost flex w-full items-center justify-center gap-2 rounded-lg py-2 text-xs"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronRight size={16} /> : <><ChevronLeft size={16} /><span>Collapse</span></>}
        </button>
      </div>
    </div>
  );

  return (
    <>
      <div className="fixed inset-x-0 top-0 z-30 flex h-14 items-center justify-between border-b border-border bg-surface px-3 md:hidden">
        <div className="flex min-w-0 flex-1 items-center gap-1">
          <button ref={openButtonRef} type="button"
          className="grid size-11 shrink-0 place-items-center rounded-md text-foreground"
          onClick={() => setMobileOpen(true)} aria-label="Open navigation menu" aria-expanded={mobileOpen}>
          <Menu size={20} />
          </button>
          <span className="truncate pr-2 text-base font-semibold tracking-tight">{context.short ?? context.page}</span>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <ThemeToggleButton />
          <CommandPaletteTrigger />
        </div>
      </div>

      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-40 bg-black/72 backdrop-blur-sm md:hidden"
            onClick={() => {
              setMobileOpen(false);
              openButtonRef.current?.focus();
            }}
          >
            <motion.aside
              ref={mobileDialogRef}
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              role="dialog"
              aria-modal="true"
              aria-label="Mobile navigation"
              className="relative h-full w-[260px] max-w-[85vw] border-r border-border bg-[var(--surface)] shadow-2xl isolate"
              style={{ backgroundColor: 'var(--surface)' }}
              onClick={(event) => event.stopPropagation()}
            >
              <button
                ref={closeButtonRef}
                type="button"
                className="absolute right-2 top-3 z-10 grid size-11 place-items-center text-muted-foreground hover:text-foreground"
                onClick={() => {
                  setMobileOpen(false);
                  openButtonRef.current?.focus();
                }}
                aria-label="Close navigation menu"
              >
                <X size={20} />
              </button>
              {sidebarContent(false, true)}
            </motion.aside>
          </motion.div>
        )}
      </AnimatePresence>

      <motion.aside
        initial={false}
        animate={{ width: collapsed ? 72 : 232 }}
        transition={{ type: 'spring', stiffness: 220, damping: 26 }}
        className="fixed left-0 top-0 z-30 hidden h-screen flex-col border-r border-border bg-surface md:flex"
      >
        {sidebarContent(collapsed, false)}
      </motion.aside>
      <motion.div
        initial={false}
        animate={{ width: collapsed ? 72 : 232 }}
        transition={{ type: 'spring', stiffness: 220, damping: 26 }}
        className="hidden shrink-0 md:block"
      />
    </>
  );
}
