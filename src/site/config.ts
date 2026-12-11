/**
 * Build-time settings for the public site (Cloudflare Pages: Settings > Environment variables).
 *   VITE_CONSOLE_URL   where the console runs, e.g. https://console.costorah.com (no trailing slash).
 *                      Unset: the log-in card says sign-in is not open yet.
 *   VITE_SSO_PROVIDER  google (default) or microsoft: the label on the sign-in button. The console decides which
 *                      provider it really uses (CONSOLE_OIDC) and who may enter (admin_users).
 *   VITE_CONTACT_URL   where "Book a demo" goes. Unset: an e-mail to costorah@gmail.com.
 */
export const CONSOLE_URL = (import.meta.env.VITE_CONSOLE_URL || '').replace(/\/+$/, '');
export const SSO_PROVIDER: 'google' | 'microsoft' =
  (import.meta.env.VITE_SSO_PROVIDER || 'google').toLowerCase() === 'microsoft' ? 'microsoft' : 'google';
export const CONTACT_URL = import.meta.env.VITE_CONTACT_URL || 'mailto:costorah@gmail.com?subject=Costorah%20demo';
export const REPO_URL = 'https://github.com/muhammedimrans/Costorah_AINEB';
export const repoFile = (path: string) => `${REPO_URL}/blob/main/${path}`;
