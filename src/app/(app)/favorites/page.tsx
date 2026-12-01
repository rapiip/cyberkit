import type { Metadata } from 'next';
import FavoritesClient from './FavoritesClient';

export const metadata: Metadata = {
  title: 'Favorites',
  description: 'Starred CyberKit capability panels, kept locally in this browser.',
  alternates: {
    canonical: '/favorites',
  },
};

export default function Page() {
  return <FavoritesClient />;
}
