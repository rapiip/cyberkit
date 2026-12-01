import type { Metadata } from 'next';
import SqlInjectionClient from './SqlInjectionClient';
import { getLabById } from '@/lib/labs';

const lab = getLabById('sql-injection');

export const metadata: Metadata = {
  title: lab?.name ?? 'SQL Injection Lab',
  description: lab?.description,
  alternates: {
    canonical: '/labs/sql-injection',
  },
};

export default function Page() {
  return <SqlInjectionClient />;
}
