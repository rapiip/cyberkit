import type { Metadata } from 'next';
import StoredXssClient from './StoredXssClient';

export const metadata: Metadata = {
  title: 'Stored XSS Lab',
  description:
    'Persist a training payload in a simulated guestbook and learn why output encoding and historical data cleanup are both required to remove stored XSS.',
  alternates: {
    canonical: '/labs/stored-xss',
  },
};

export default function Page() {
  return <StoredXssClient />;
}
