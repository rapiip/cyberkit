'use client';

import { useEffect } from 'react';
import Link from 'next/link';
import { AlertOctagon, RotateCcw } from 'lucide-react';
import StatePanel from '@/components/ui/StatePanel';

/**
 * Next.js 16 error boundary: narrows `error: unknown` safely and uses `retry`
 * so transient data/render errors re-fetch instead of re-rendering stale state.
 */
export default function ErrorBoundary({ error, retry }: { error: unknown; retry: () => void }) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  const errorMessage = error instanceof Error ? error.message : 'Unknown error';
  const digest =
    error instanceof Error && 'digest' in error && typeof (error as { digest?: unknown }).digest === 'string'
      ? (error as { digest: string }).digest
      : undefined;

  return (
    <main className="flex min-h-screen items-center justify-center p-4 md:p-8">
      <div className="w-full max-w-lg">
        <StatePanel
          tone="error"
          headingAs="h1"
          icon={<AlertOctagon size={24} />}
          title="Something went wrong"
          description="CyberKit could not render this view. Retry the view or return to the dashboard."
          action={
            <div className="flex flex-wrap items-center justify-center gap-3">
              <button type="button" onClick={() => retry()} className="btn-cyber btn-primary">
                <RotateCcw size={15} aria-hidden="true" /> Retry
              </button>
              <Link href="/dashboard" className="btn-cyber btn-secondary">
                Go to Dashboard
              </Link>
            </div>
          }
        />
        {process.env.NODE_ENV === 'development' && (
          <p className="mt-4 rounded-xl border border-status-fail/20 bg-status-fail/5 px-3 py-2 text-center font-mono text-xs text-muted-foreground" role="alert">
            {errorMessage}
            {digest ? ` (digest: ${digest})` : ''}
          </p>
        )}
      </div>
    </main>
  );
}
