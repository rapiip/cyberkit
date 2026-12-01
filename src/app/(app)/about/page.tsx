import type { Metadata } from 'next';
import AboutClient from './AboutClient';

export const metadata: Metadata = {
  title: 'About',
  description:
    'What CyberKit is, which capabilities it bundles, and the local-first design that keeps analysis in your browser.',
  alternates: {
    canonical: '/about',
  },
};

export default function Page() {
  return <AboutClient />;
}
