import type { Metadata } from 'next';
import XssClient from './XssClient';
import { getLabById } from '@/lib/labs';

const lab = getLabById('xss');

export const metadata: Metadata = {
  title: lab?.name ?? 'XSS Lab',
  description: lab?.description,
  alternates: {
    canonical: '/labs/xss',
  },
};

export default function Page() {
  return <XssClient />;
}
