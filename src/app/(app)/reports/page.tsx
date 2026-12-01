import type { Metadata } from 'next';
import ReportsClient from './ReportsClient';

export const metadata: Metadata = {
  title: 'Saved Reports',
  description: 'Review saved reports and export them as Markdown, JSON, or PDF.',
  alternates: {
    canonical: '/reports',
  },
};

export default function Page() {
  return <ReportsClient />;
}
