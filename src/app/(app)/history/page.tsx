import type { Metadata } from 'next';
import HistoryClient from './HistoryClient';

export const metadata: Metadata = {
  title: 'Scan History',
  description: 'Review the capability runs recorded in this browser and jump back to any panel.',
  alternates: {
    canonical: '/history',
  },
};

export default function Page() {
  return <HistoryClient />;
}
