import React, { useState } from 'react';

/** Shared look of the public site and the console: warm grey page, white rounded cards, lime accent, black cards. */
export const C = {
  page: '#ECEBE7',
  ink: '#141414',
  body: '#3D3C39',
  muted: '#6B6A66',
  chip: '#F2F1EE',
  line: '#E4E3DF',
  accent: '#CFF26A',
  alert: '#F28A2E',
  hold: '#FFD36B',
  pass: '#2FA36B',
  gradient: 'linear-gradient(160deg, #FF9F5A 0%, #FFD36B 48%, #CFF26A 100%)',
} as const;

export const focus = 'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#141414]';
export const pill = 'rounded-full bg-white px-4 py-2 text-sm font-semibold';
export const btnDark = `inline-flex items-center justify-center gap-2 rounded-full bg-[#141414] px-[18px] py-2.5 font-semibold text-white ${focus}`;
export const btnLight = `inline-flex items-center justify-center gap-2 rounded-full bg-[#F2F1EE] px-[18px] py-2.5 font-semibold ${focus}`;
export const btnAccent = `inline-flex items-center justify-center gap-2 rounded-full bg-[#CFF26A] px-[18px] py-2.5 font-semibold text-[#141414] ${focus}`;
export const link = `rounded font-semibold underline underline-offset-2 ${focus}`;

export const Card: React.FC<React.HTMLAttributes<HTMLDivElement> & { tone?: 'white' | 'dark' | 'accent' | 'chip' }> = ({
  tone = 'white',
  className = '',
  ...rest
}) => {
  const t =
    tone === 'dark' ? 'bg-[#141414] text-white' : tone === 'accent' ? 'bg-[#CFF26A]' : tone === 'chip' ? 'bg-[#F2F1EE]' : 'bg-white';
  return <div className={`min-w-0 rounded-[22px] p-[26px] ${t} ${className}`} {...rest} />;
};

/** The top of an inner page: a short title and one paragraph, left aligned like the home page hero. */
export const PageHead: React.FC<{ kicker: string; title: string; children?: React.ReactNode }> = ({ kicker, title, children }) => (
  <section className="mx-auto max-w-[1280px] px-[18px] pb-10 pt-14 sm:pt-[72px]">
    <span className={`${pill} inline-flex items-center gap-2 py-1.5`}>
      <span className="h-2 w-2 rounded-full bg-[#2FA36B]" aria-hidden="true" />
      {kicker}
    </span>
    <h1 className="mt-[22px] max-w-[18em] text-[clamp(38px,4.6vw,64px)] font-bold leading-[1.04] tracking-[-0.03em] [font-family:inherit]">
      {title}
    </h1>
    {children && <div className="mt-[22px] max-w-[36em] text-[19px] text-[#3D3C39]">{children}</div>}
  </section>
);

export const Section: React.FC<{ id?: string; title?: string; intro?: React.ReactNode; children: React.ReactNode }> = ({
  id,
  title,
  intro,
  children,
}) => (
  <section id={id} className="mx-auto max-w-[1280px] scroll-mt-6 px-[18px] pb-12">
    {title && <h2 className="text-[28px] font-bold tracking-[-0.02em] [font-family:inherit]">{title}</h2>}
    {intro && <p className="mt-2 max-w-[44em] text-[#3D3C39]">{intro}</p>}
    <div className={title || intro ? 'mt-6' : ''}>{children}</div>
  </section>
);

export const H3: React.FC<{ children: React.ReactNode; className?: string }> = ({ children, className = '' }) => (
  <h3 className={`text-[22px] font-bold leading-tight [font-family:inherit] ${className}`}>{children}</h3>
);

const mono = "[font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace]";

/** Commands to copy. Dark, like the console's black cards. */
export const Code: React.FC<{ text: string; label?: string }> = ({ text, label = 'Copy commands' }) => {
  const [done, setDone] = useState(false);
  return (
    <div className="relative mt-3">
      <pre className={`overflow-x-auto rounded-2xl bg-[#141414] p-4 pr-20 text-[13px] leading-relaxed text-[#ECEBE7] ${mono}`}>
        <code>{text}</code>
      </pre>
      <button
        type="button"
        onClick={() =>
          navigator.clipboard?.writeText(text).then(() => {
            setDone(true);
            setTimeout(() => setDone(false), 1500);
          })
        }
        aria-label={done ? 'Copied' : label}
        className="absolute right-2.5 top-2.5 cursor-pointer rounded-full bg-white/10 px-3 py-1 text-xs font-semibold text-white hover:bg-white/20 focus-visible:outline-2 focus-visible:outline-white"
      >
        {done ? 'Copied' : 'Copy'}
      </button>
    </div>
  );
};

export const Inline: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <code className={`rounded-md bg-[#F2F1EE] px-1.5 py-0.5 text-[0.9em] ${mono}`}>{children}</code>
);
