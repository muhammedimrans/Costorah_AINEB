import React from 'react';

export const BRAND = { name: 'Costorah', product: 'AINEB' } as const;

/**
 * The mark: an open ring (the gateway, the only way out) holding one node (the agent) on a tether to its edge.
 * Every agent is bound to someone; nothing leaves except through the ring's one opening.
 */
export const LogoMark: React.FC<{ size?: number; animate?: boolean; className?: string }> = ({ size = 32, animate = false, className }) => (
  <svg width={size} height={size} viewBox="0 0 64 64" className={className} role="img" aria-label={`${BRAND.name} ${BRAND.product} logo`}>
    <path
      d="M48.85 46.14 A22 22 0 1 1 48.85 17.86"
      fill="none"
      stroke="#5ed6b9"
      strokeWidth="7"
      strokeLinecap="round"
      className={animate ? 'logo-ring' : undefined}
      pathLength={100}
    />
    <path d="M48.85 17.86 L36.2 28.6" stroke="#5ed6b9" strokeWidth="3.2" strokeLinecap="round" className={animate ? 'logo-tether' : undefined} />
    <circle cx="32" cy="32" r="6.5" fill="#ece9f4" className={animate ? 'logo-node' : undefined} />
  </svg>
);

export const Logo: React.FC<{ animate?: boolean }> = ({ animate = true }) => (
  <span className="inline-flex items-center gap-2.5">
    <LogoMark size={30} animate={animate} />
    <span className="leading-none">
      <span className="block font-display text-[17px] font-semibold tracking-[-0.01em] text-[#ece9f4]">{BRAND.name}</span>
      <span className="block text-[11px] font-medium tracking-[0.02em] text-[#a7a0bd] mt-0.5">{BRAND.product} agent gateway</span>
    </span>
  </span>
);
