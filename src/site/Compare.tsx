import React from 'react';
import { CONTACT_URL } from './config';
import { link } from './ui';

/**
 * "How Costorah compares": a plain table next to the closest products, built only from what each vendor documents
 * publicly. Every cell for another product says what its own page says, or "Not stated" when the pages we read do not
 * say. Re-read the sources and change READ_ON when you edit a cell.
 */
const READ_ON = '12 December 2026';

type Cell = { yes?: boolean; text: string };

const VENDORS = [
  { name: 'Costorah', sub: 'This product' },
  { name: 'Microsoft Entra Agent ID', sub: 'Microsoft', href: 'https://learn.microsoft.com/entra/agent-id/identity-platform/what-is-agent-id' },
  { name: 'Okta Agent Gateway', sub: 'Okta', href: 'https://www.okta.com/blog/product-innovation/agent-gateway-runtime-governance/' },
  { name: 'Aembit', sub: 'Aembit', href: 'https://docs.aembit.io/get-started/use-cases/ai-agents/' },
];

const NOT_STATED: Cell = { text: 'Not stated in the pages we read' };

const ROWS: { label: string; cells: [Cell, Cell, Cell, Cell] }[] = [
  {
    label: 'Ties each agent to a person',
    cells: [
      { yes: true, text: 'Yes. The pass names the person the agent works for.' },
      { yes: true, text: 'Yes. Agents can act on behalf of a user.' },
      { yes: true, text: 'Yes. Each call is mapped to an agent and a user.' },
      { yes: true, text: 'Yes. The user and the agent are combined in one decision.' },
    ],
  },
  {
    label: 'Stops one agent, person or pass',
    cells: [
      { yes: true, text: 'Yes. About 20 ms (median, one region), measured on Google Cloud.' },
      { yes: true, text: 'Yes. Disable an identity or block with Conditional Access. Timing not stated.' },
      { yes: true, text: 'Yes. "Instant revocation" at the gateway. Timing not stated.' },
      { yes: true, text: 'Yes. Revoke by policy for a user, an agent type or both. Timing not stated.' },
    ],
  },
  {
    label: 'Record of every action',
    cells: [
      { yes: true, text: 'Signed, hash-chained log, one per project.' },
      { yes: true, text: 'Agent activity is logged as coming from an AI agent.' },
      { yes: true, text: 'An auditable record. Signing not stated.' },
      { yes: true, text: 'Logs show the user and the agent. Signing not stated.' },
    ],
  },
  {
    label: "Risky actions wait for a person's yes",
    cells: [{ yes: true, text: 'Yes. Built in: approve or deny in the console.' }, NOT_STATED, NOT_STATED, NOT_STATED],
  },
  {
    label: 'Where it runs',
    cells: [
      { yes: true, text: 'Your laptop, your cloud account or your own servers.' },
      { text: 'Cloud service in your Microsoft Entra tenant.' },
      { text: "Okta's cloud. A bridge in your own infrastructure is offered through Professional Services." },
      NOT_STATED,
    ],
  },
];

/** The comparison frame on the home page. */
export const Compare: React.FC = () => (
  <section id="compare" aria-labelledby="compare-title" className="mx-auto max-w-[1280px] scroll-mt-6 px-[18px] pb-12">
    <div className="min-w-0 rounded-[22px] bg-white p-[26px]">
      <h2 id="compare-title" className="[font-family:inherit] text-[28px] font-bold tracking-[-0.02em]">
        How Costorah compares
      </h2>
      <p className="mt-2 max-w-[46em] text-[#3D3C39]">
        Next to the closest products from Microsoft, Okta and Aembit, using only what each one documents publicly. We read their pages on{' '}
        {READ_ON}.
      </p>

      <p className="mt-4 text-sm font-semibold text-[#6B6A66] xl:hidden">Swipe the table sideways to see all four products.</p>
      <div className="mt-3 overflow-x-auto rounded-2xl xl:mt-6" tabIndex={0} role="region" aria-label="Comparison table, scrolls sideways on small screens">
        <table className="w-full min-w-[980px] border-separate border-spacing-0 text-left text-[15px] leading-snug">
          <caption className="sr-only">
            Costorah compared with Microsoft Entra Agent ID, Okta Agent Gateway and Aembit, based on their public documentation
          </caption>
          <thead>
            <tr>
              <td className="w-[17%] rounded-tl-2xl bg-[#F2F1EE] p-3.5" />
              {VENDORS.map((v, i) => (
                <th
                  key={v.name}
                  scope="col"
                  className={`p-3.5 align-bottom ${i === 0 ? 'bg-[#CFF26A]' : 'bg-[#F2F1EE]'} ${i === VENDORS.length - 1 ? 'rounded-tr-2xl' : ''}`}
                >
                  <span className="block text-[17px] font-bold">{v.name}</span>
                  {v.href ? (
                    <a href={v.href} className={`${link} text-[13px] font-semibold`} rel="noopener noreferrer">
                      Source
                    </a>
                  ) : (
                    <span className="text-[13px] font-semibold text-[#3D3C39]">{v.sub}</span>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {ROWS.map((r, ri) => (
              <tr key={r.label}>
                <th scope="row" className={`border-t border-[#E4E3DF] p-3.5 align-top font-semibold ${ri === ROWS.length - 1 ? 'rounded-bl-2xl' : ''}`}>
                  {r.label}
                </th>
                {r.cells.map((c, ci) => (
                  <td
                    key={ci}
                    className={`border-t border-[#E4E3DF] p-3.5 align-top ${
                      ci === 0 ? 'bg-[#CFF26A]/35 font-semibold text-[#141414]' : c.text.startsWith('Not stated') ? 'text-[#6B6A66]' : 'text-[#3D3C39]'
                    }`}
                  >
                    {c.text}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p className="mt-5 max-w-[60em] text-sm text-[#6B6A66]">
        This compares what each vendor documents, not how mature each product is. Microsoft and Okta are large, established companies with
        certifications, support teams and many ready-made integrations; Costorah is new. "Not stated" means the pages we read did not say,
        not that the feature is missing. Something out of date?{' '}
        <a href={CONTACT_URL} className={link}>
          Tell us
        </a>{' '}
        and we will fix it.
      </p>
    </div>
  </section>
);
