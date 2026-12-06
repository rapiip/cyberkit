import type { Metadata } from 'next';
import JwtLabClient from './JwtLabClient';

export const metadata: Metadata = {
  title: 'JWT Manipulation Lab',
  description:
    'Modify JWT claims and test alg=none downgrades against an unverified endpoint, then enable strict algorithm allowlisting and signature verification.',
  alternates: {
    canonical: '/labs/jwt',
  },
};

export default function Page() {
  return <JwtLabClient />;
}
