/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "internal" builds the explainer site; anything else builds the public site */
  readonly VITE_SITE?: string;
  readonly VITE_CONSOLE_URL?: string;
  readonly VITE_SSO_PROVIDER?: string;
  readonly VITE_CONTACT_URL?: string;
}
