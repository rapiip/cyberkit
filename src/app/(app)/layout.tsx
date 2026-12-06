import Sidebar from '@/components/layout/Sidebar';
import CommandPalette from '@/components/layout/CommandPalette';
import ConsoleHeader from '@/components/layout/ConsoleHeader';

/**
 * Application shell for every console route.
 *
 * This is a nested layout: the surrounding `<html>`/`<body>` elements are owned
 * by `src/app/layout.tsx`.
 */
export default function AppShellLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <div className="flex min-h-full">
      <a href="#main-content" className="skip-link">Skip to main content</a>
      <Sidebar />
      <div className="flex min-h-screen min-w-0 flex-1 flex-col overflow-x-hidden pt-14 md:pt-0">
        <ConsoleHeader />
        <main id="main-content" className="min-w-0 flex-1">
          {children}
        </main>
      </div>
      <CommandPalette />
    </div>
  );
}
