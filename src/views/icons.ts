/** Small inline line icons (14-18px, stroke=currentColor) — no external font/icon dependency. */
export const ICONS: Record<string, string> = {
  shield: `<path d="M9 1.5 15 3.8v4.6c0 4-2.6 7.1-6 8.1-3.4-1-6-4.1-6-8.1V3.8L9 1.5Z"/>`,
  server: `<rect x="2" y="3" width="14" height="4.5" rx="1"/><rect x="2" y="10.5" width="14" height="4.5" rx="1"/><circle cx="5" cy="5.25" r="0.6" fill="currentColor" stroke="none"/><circle cx="5" cy="12.75" r="0.6" fill="currentColor" stroke="none"/>`,
  link: `<path d="M7.5 10.5 10.5 7.5"/><path d="M6 12 3.5 14.5a2.1 2.1 0 0 1-3-3L3 9"/><path d="M12 6 14.5 3.5a2.1 2.1 0 0 0-3-3L9 3"/>`,
  globe: `<circle cx="9" cy="9" r="7.3"/><path d="M1.7 9h14.6"/><path d="M9 1.7a11 11 0 0 1 0 14.6"/><path d="M9 1.7a11 11 0 0 0 0 14.6"/>`,
  pin: `<path d="M9 16.5S3.5 10.8 3.5 6.8a5.5 5.5 0 0 1 11 0c0 4-5.5 9.7-5.5 9.7Z"/><circle cx="9" cy="6.8" r="2" fill="currentColor" stroke="none"/>`,
  gauge: `<path d="M3 13a6.5 6.5 0 1 1 12 0"/><path d="M9 13 11.5 8.5"/><circle cx="9" cy="13" r="0.9" fill="currentColor" stroke="none"/>`,
  mail: `<rect x="2" y="4" width="14" height="10" rx="1.5"/><path d="M2.5 5 9 10 15.5 5"/>`,
  refresh: `<path d="M3 9a6 6 0 0 1 10.2-4.2M15 9a6 6 0 0 1-10.2 4.2"/><path d="M13.2 2.6V5.4H10.4"/><path d="M4.8 15.4V12.6H7.6"/>`,
  download: `<path d="M9 2v9.5"/><path d="M5.5 8 9 11.5 12.5 8"/><path d="M3 14.5h12"/>`,
  chevron: `<path d="M6 4 11 9l-5 5"/>`,
  warning: `<path d="M9 2 1 15.5h16L9 2Z"/><path d="M9 7v4"/><circle cx="9" cy="13" r="0.6" fill="currentColor" stroke="none"/>`,
};

export function icon(name: keyof typeof ICONS, size = 16): string {
  return `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] ?? ''}</svg>`;
}
