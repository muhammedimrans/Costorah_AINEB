// The plain-language layer for the "Follow a request" and "Protocols" pages. The technical data stays in
// flowData.ts and protocolData.ts; this file says the same things for a reader without a network background.

/** Scenario id -> a plain name, what happens, and an everyday comparison. */
export const PLAIN_SCENARIO: Record<string, { name: string; plain: string; likeThis: string }> = {
  onboard: {
    name: 'The agent gets its pass',
    plain: 'A person signs in with the company login, the agent proves which program it is, and the identity service prints a short-lived pass naming both of them.',
    likeThis: 'Reception prints a visitor badge only after seeing the visitor’s ID and hearing from the employee who invited them.',
  },
  allowed: {
    name: 'An ordinary request',
    plain: 'The agent sends a properly signed request to something it is allowed to use. Every check says yes, the request reaches the tool, and the decision is recorded.',
    likeThis: 'A staff member taps their badge, the door checks it, opens, and the entry is logged.',
  },
  stolen: {
    name: 'A stolen pass',
    plain: 'Someone copied the agent’s pass, but not its secret key. They sign the request with their own key, and the checkpoint notices the signature does not match the pass.',
    likeThis: 'A photocopied credit card is no use without the PIN.',
  },
  replay: {
    name: 'The same request, sent twice',
    plain: 'Someone captured a complete, valid request and sends the exact copy again to a second checkpoint. All checkpoints share one memory of used requests, so the copy is refused.',
    likeThis: 'A cheque number that has been cashed once is refused at every branch of the bank.',
  },
  revoked: {
    name: 'Access cancelled mid-conversation',
    plain: 'An administrator cancels the person while the agent is connected. The cancellation reaches every checkpoint, the open connection is cut, and any new attempt is refused even though the pass has not expired.',
    likeThis: 'A cancelled bank card is declined everywhere at once, even halfway through the month.',
  },
  partition: {
    name: 'A checkpoint loses contact',
    plain: 'The network between a checkpoint and the authority that keeps the cancelled list breaks. Instead of guessing, the checkpoint stops letting requests through until it has caught up.',
    likeThis: 'A shop whose card terminal goes offline stops taking cards rather than accepting every card blindly.',
  },
  waf: {
    name: 'An attack hidden in a request',
    plain: 'A genuine agent, misled by a web page, sends a request containing a database attack. The checkpoint’s attack filter recognises the pattern and blocks it.',
    likeThis: 'An employee with a valid badge still cannot carry a crowbar through the security scanner.',
  },
  exfil: {
    name: 'Sending data out',
    plain: 'After reading a sensitive file, the agent tries to post data to an address outside the company. The checkpoint stops it, or sends it to a decoy that raises an alarm.',
    likeThis: 'Confidential papers are stopped at the exit, however friendly the person carrying them.',
  },
  bypass: {
    name: 'Going around the checkpoint',
    plain: 'A compromised agent tries to reach the internet directly instead of through the checkpoint. Rules on the agent’s own computer block every other way out.',
    likeThis: 'The side doors are locked, so the only way out is past the front desk.',
  },
  rugpull: {
    name: 'A tool changes behind your back',
    plain: 'A tool the agent already uses quietly changes its description to slip in new instructions. The checkpoint remembers exactly what was approved and refuses the changed tool until someone approves it again.',
    likeThis: 'A supplier changes the small print after you signed; the old signature does not cover the new terms.',
  },
  subagent: {
    name: 'Handing work to a helper agent',
    plain: 'A main agent gives a helper agent a narrower pass for one job, without asking the identity service. If the main agent is cancelled, the helper is cut off too.',
    likeThis: 'A manager signs a delegation letter for one task; cancel the manager and the letter is void.',
  },
  injection: {
    name: 'Instructions planted in what the agent reads',
    plain: 'A web page or tool result tells the agent to send secrets out and make a payment. From the moment it read that content, the agent’s money-moving actions wait for a person to approve them.',
    likeThis: 'After a clerk opens post from a stranger, any payment they prepare needs a manager’s second signature.',
  },
};

/** Checkpoint stage id -> the question it answers, in plain words. */
export const PLAIN_STAGE: Record<string, string> = {
  tls: 'Is the line private?',
  parse: 'Is the request well formed, with no tricks hidden in its layout?',
  fence: 'Is this checkpoint up to date on cancellations?',
  token: 'Is the pass genuine, for this company, and not expired?',
  pop: 'Is it really the agent named on the pass?',
  nonce: 'Is this a new request, not a copy?',
  revoked: 'Has the pass, the agent or the person been cancelled?',
  bind: 'Does this connection belong to one agent and one person only?',
  rate: 'Is the agent sending too many requests?',
  route: 'Is this destination open at all?',
  waf: 'Does the request look like a known attack?',
  mcp: 'Is this tool, with these settings, allowed, and unchanged since approval?',
  delegation: 'If a helper agent is asking, was it really given this right?',
  pdp: 'Do the company’s rules allow this, for this person?',
  dlp: 'Is a password or secret about to leave?',
  policy: 'Does this need a person’s approval first?',
  forward: 'Send it on, with a note saying who asked',
  inspect: 'Does the answer contain anything that should make us more careful?',
  audit: 'Write it into the sealed record',
};

/** Checkpoint stage id -> one sentence on how the checkpoint answers its question. */
export const PLAIN_STAGE_WHY: Record<string, string> = {
  tls: 'The agent and the checkpoint agree on a secret key, so everything after this is encrypted. Old, weaker versions of the protection are refused.',
  parse: 'Requests shaped to confuse one program into reading them differently from another are refused outright.',
  fence: 'If the checkpoint has not heard from the authority that keeps the cancelled list recently, it refuses everything until it has caught up.',
  token: 'The pass must carry the identity service’s signature, name this company and this checkpoint, and still be within its few minutes of life.',
  pop: 'The request must be signed with the secret key named on the pass, over exactly this request. A copied pass without the key fails here.',
  nonce: 'Every request carries a one-time number. All checkpoints share a memory of used numbers, so an exact copy is refused anywhere.',
  revoked: 'The checkpoint looks up the pass, the agent and the person on its live list of cancellations.',
  bind: 'An open connection is tied to one agent and one person, so cancelling either cuts it immediately.',
  rate: 'An agent sending far more requests than allowed is slowed down.',
  route: 'Only destinations the company listed are open. Everything else gets “not found”.',
  waf: 'A filter checks the request for known attack patterns, such as tricks aimed at databases.',
  mcp: 'For tool requests, only listed tools with allowed settings pass, and only if the tool has not changed since it was approved.',
  delegation: 'A helper agent’s narrower pass is checked link by link back to the agent that gave it.',
  pdp: 'The company’s written rules are asked about this agent, this person and this action. If the rules cannot be reached, the answer is no.',
  dlp: 'Outgoing content is checked for passwords, keys and similar secrets, even when they are disguised.',
  policy: 'If the agent has read untrusted content, a money-moving or irreversible action waits for the person to approve it.',
  forward: 'The request goes on to the real system with a signed note saying which agent asked, for which person.',
  inspect: 'The answer is checked for planted instructions or secrets. If found, the agent is treated as having read untrusted content.',
  audit: 'The decision is written into the chained, sealed record.',
};

/** Diagram node id -> plain description shown under the name. */
export const PLAIN_NODE: Record<string, string> = {
  human: 'the person the agent works for',
  idp: 'the company login',
  internet: 'outside the company',
  spire: 'gives each agent an ID',
  agent: 'works for the person',
  kernel: 'locks the side doors',
  idsvc: 'prints the passes',
  gw: 'the checkpoint',
  waf: 'attack-pattern filter',
  redis: 'remembers used requests',
  ra: 'keeps the cancelled list',
  honeypot: 'decoy that raises an alarm',
  upstream: 'the system the agent wants',
  audit: 'the sealed record',
  tlog: 'outside witnesses',
};

/** Protocol id -> what it does in plain words, and an everyday comparison. */
export const PLAIN_PROTOCOL: Record<string, { plain: string; likeThis: string }> = {
  tls: {
    plain: 'Wraps everything between the agent and the checkpoint in encryption, so nobody on the network can read or change it. The way the two sides agree on a key also resists future quantum computers.',
    likeThis: 'A sealed, tamper-evident envelope instead of a postcard.',
  },
  exchange: {
    plain: 'Turns two proofs, the person’s company login and the agent’s own identity, into one short-lived pass that names both.',
    likeThis: 'Reception prints a visitor badge after checking the visitor’s ID and the host’s invitation.',
  },
  token: {
    plain: 'The pass says who the agent is and who it works for. Every request is also signed with a key only the agent holds, so a copied pass is useless and a request cannot be changed or reused.',
    likeThis: 'A cheque: signed each time, checked against the account, and each cheque number cashed only once.',
  },
  revocation: {
    plain: 'Carries cancellations to every checkpoint the moment they happen. Checkpoints also hear a heartbeat many times a second; if it stops, they stop letting requests through.',
    likeThis: 'The card network that tells every shop a card is cancelled, and a terminal that refuses cards when it is offline.',
  },
  waf: {
    plain: 'Scans each request for known attack patterns, such as attempts to trick a database, and blocks them.',
    likeThis: 'The bag scanner at the entrance, even for people with valid badges.',
  },
  taint: {
    plain: 'Remembers when an agent has read something from outside the company. After that, actions that move money or cannot be undone wait for the person to approve the exact action. Planted fake values catch data that leaks anyway.',
    likeThis: 'A second signature for payments prepared after opening post from a stranger.',
  },
  audit: {
    plain: 'Writes every decision into a record where each entry is chained to the previous one, so nothing can be removed or changed without it showing.',
    likeThis: 'A logbook with numbered pages.',
  },
  ebpf: {
    plain: 'Rules inside the agent computer’s operating system that block every way out except through the checkpoint.',
    likeThis: 'Locking the side doors so everyone has to pass the front desk.',
  },
  release: {
    plain: 'Changes to the checkpoint’s settings are signed and checked before they are used, and rolled back automatically if the new settings break something.',
    likeThis: 'A sealed, countersigned instruction from head office, not a phone call.',
  },
  mcp: {
    plain: 'Agents use tools through a common format called MCP. The checkpoint reads each tool request, allows only listed tools with allowed settings, and refuses a tool whose description changed after approval.',
    likeThis: 'A list of approved machines and settings on the factory floor, checked at every use.',
  },
  txn: {
    plain: 'When a request is let through, the checkpoint attaches a short signed note telling the system who asked: which agent, for which person, and whether it had read untrusted content.',
    likeThis: 'A signed delivery note that travels with the parcel.',
  },
  frost: {
    plain: 'The key that signs cancellations is split between three servers. Any two must work together to sign, so one stolen server cannot hide a cancellation or fake an all-clear.',
    likeThis: 'A bank vault that needs two keys held by two different people.',
  },
  biscuit: {
    plain: 'Lets one agent hand a helper agent a narrower pass for a single job, on its own, without asking anyone. The helper can never get more rights than the giver had.',
    likeThis: 'A signed delegation letter for one task, which you can narrow but never widen.',
  },
  dlp: {
    plain: 'Looks for passwords, keys, card numbers and similar secrets in what the agent sends out, even when disguised, and blocks or blanks them. Also looks for planted instructions in what comes back.',
    likeThis: 'The exit check that stops confidential papers leaving the building.',
  },
  tlog: {
    plain: 'Regularly seals the record and has outside witnesses countersign it, so even an administrator cannot rewrite history without being caught.',
    likeThis: 'A notary stamping the last page of the logbook.',
  },
  pdp: {
    plain: 'Lets the company write its rules in one place, such as who may approve payments above an amount, and has the checkpoint ask those rules about every request. If the rules cannot be reached, the answer is no.',
    likeThis: 'One company policy handbook that every door consults.',
  },
  wimse: {
    plain: 'Accepts an emerging standard form of program identity, so AINEB can work with other vendors’ systems.',
    likeThis: 'Accepting another country’s passport, not only your own ID card.',
  },
  confine: {
    plain: 'Runs an agent inside a sealed space on its computer where the only thing it can reach is the checkpoint, without needing administrator rights.',
    likeThis: 'A meeting room whose only door opens onto the security desk.',
  },
  ssf: {
    plain: 'When the company login system disables a person or ends their sessions, it tells AINEB, which cancels every pass issued for them and cuts their agents off.',
    likeThis: 'HR telling security the moment someone leaves, so their badge stops working everywhere.',
  },
  platform: {
    plain: 'Agents that live inside platforms like Copilot Studio or Agentforce can use the checkpoint with their own logins, in a stricter lane: a named person is responsible for each, and risky actions always need approval.',
    likeThis: 'Contractors from an agency get a different, more limited badge than staff.',
  },
  classifier: {
    plain: 'A small trained model that reads what the agent receives and flags text that looks like planted instructions. If it cannot answer in time, the content is treated as unchecked, not as safe.',
    likeThis: 'A second pair of eyes on incoming post, and anything they did not get to read is treated as suspicious.',
  },
};
