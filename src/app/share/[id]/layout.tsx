import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Encrypted Shared Report',
  description: 'Client-side decrypted security report view. Ciphertext is decrypted locally using the URL fragment key.',
  robots: {
    index: false,
    follow: false,
  },
};

export default function ShareLayout({ children }: { children: React.ReactNode }) {
  return children;
}
