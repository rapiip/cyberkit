import type { Metadata } from 'next';
import DashboardClient from './DashboardClient';

export const metadata: Metadata = {
  title: 'Dashboard',
  description:
    'Start a CyberKit workflow, jump to a workspace, or search every capability from one console.',
  alternates: {
    canonical: '/dashboard',
  },
};

export default function Page() {
  return <DashboardClient />;
}
