'use client';

import { useEffect } from 'react';

/**
 * Root-level Next.js 16 global error boundary for fatal failures inside the root layout.
 */
export default function GlobalError({
  error,
  retry,
}: {
  error: unknown;
  retry: () => void;
}) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <html lang="en">
      <body style={{ margin: 0, background: '#15151c', color: '#f5f3fa', fontFamily: 'system-ui, sans-serif' }}>
        <main style={{ display: 'flex', minHeight: '100vh', alignItems: 'center', justifyContent: 'center', padding: '24px' }}>
          <div style={{ maxWidth: '460px', width: '100%', padding: '32px', borderRadius: '12px', border: '1px solid #393643', background: '#20202b', textAlign: 'center' }}>
            <h1 style={{ margin: '0 0 12px', fontSize: '20px' }}>Something went wrong</h1>
            <p style={{ margin: '0 0 20px', fontSize: '14px', color: '#b2adbf' }}>
              CyberKit encountered an unexpected root error. Try reloading the view.
            </p>
            <button
              type="button"
              onClick={() => retry()}
              style={{ padding: '10px 20px', borderRadius: '7px', border: 'none', background: '#bdaaff', color: '#15151c', fontWeight: 600, cursor: 'pointer' }}
            >
              Retry
            </button>
          </div>
        </main>
      </body>
    </html>
  );
}
