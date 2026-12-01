import type { Metadata } from 'next';
import CsrfClient from './CsrfClient';
import { getLabById } from '@/lib/labs';

const lab = getLabById('csrf');

export const metadata: Metadata = {
  title: lab?.name ?? 'CSRF Lab',
  description: lab?.description,
  alternates: {
    canonical: '/labs/csrf',
  },
};

export default function Page() {
  return <CsrfClient />;
}
