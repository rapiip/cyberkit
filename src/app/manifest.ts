import type { MetadataRoute } from 'next';

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: 'CyberKit',
    short_name: 'CyberKit',
    description: 'A unified cybersecurity toolkit for defensive analysis and learning.',
    start_url: '/',
    display: 'standalone',
    background_color: '#15151c',
    theme_color: '#15151c',
    icons: [
      {
        src: '/icon.svg',
        sizes: 'any',
        type: 'image/svg+xml',
        purpose: 'any',
      },
      {
        src: '/icon.svg',
        sizes: 'any',
        type: 'image/svg+xml',
        purpose: 'maskable',
      },
    ],
  };
}
