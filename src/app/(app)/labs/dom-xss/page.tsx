import type { Metadata } from 'next';
import DomXssClient from './DomXssClient';

export const metadata: Metadata = {
  title: 'DOM XSS Lab',
  description:
    'Trace a client-side source-to-sink path where a URL fragment reaches an HTML-parsing sink, and learn why server-side filtering never sees the payload.',
  alternates: {
    canonical: '/labs/dom-xss',
  },
};

export default function Page() {
  return <DomXssClient />;
}
