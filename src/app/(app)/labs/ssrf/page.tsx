import type { Metadata } from 'next';
import SsrfClient from './SsrfClient';

export const metadata: Metadata = {
  title: 'SSRF Lab',
  description:
    'Probe a simulated URL preview fetcher to reach cloud metadata and loopback services, then enable DNS and private-IP egress guards.',
  alternates: {
    canonical: '/labs/ssrf',
  },
};

export default function Page() {
  return <SsrfClient />;
}
