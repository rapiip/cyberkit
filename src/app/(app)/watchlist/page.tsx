import type { Metadata } from 'next';
import WatchlistClient from './WatchlistClient';

export const metadata: Metadata = {
  title: 'Watchlist',
  description: 'Track security posture for a set of targets and re-audit them on a schedule.',
  alternates: {
    canonical: '/watchlist',
  },
};

export default function WatchlistPage() {
  return <WatchlistClient />;
}
