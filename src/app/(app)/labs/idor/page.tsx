import type { Metadata } from 'next';
import IdorClient from './IdorClient';

export const metadata: Metadata = {
  title: 'IDOR Lab',
  description:
    'Request a simulated invoice by identifier and see how a missing ownership check turns a direct object reference into broken access control.',
  alternates: {
    canonical: '/labs/idor',
  },
};

export default function Page() {
  return <IdorClient />;
}
