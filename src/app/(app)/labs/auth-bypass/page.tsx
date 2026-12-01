import type { Metadata } from 'next';
import AuthBypassClient from './AuthBypassClient';
import { getLabById } from '@/lib/labs';

const lab = getLabById('auth-bypass');

export const metadata: Metadata = {
  title: lab?.name ?? 'Authentication Bypass Lab',
  description: lab?.description,
  alternates: {
    canonical: '/labs/auth-bypass',
  },
};

export default function Page() {
  return <AuthBypassClient />;
}
