import secrets from './secrets.js';
import injection from './injection.js';
import web from './web.js';
import crypto from './crypto.js';
import ai from './ai.js';
import infra from './infra.js';
import audits from './audits.js';
import flows from './flows.js';
import regex from './regex.js';

const CATEGORY = { SEC: 'secrets', INJ: 'injection', WEB: 'web', CRY: 'crypto', AI: 'ai', CI: 'ci', IAC: 'infrastructure', AGT: 'agent', RUN: 'reliability', MIG: 'migrations', FLOW: 'data-flow', DOS: 'denial-of-service' };

export const RULES = [...secrets, ...injection, ...web, ...crypto, ...ai, ...infra, ...audits, ...flows, ...regex].map((r) => ({
  category: CATEGORY[r.id.split('-')[1]] || 'other',
  ...r,
}));

const ids = new Set();
for (const r of RULES) {
  if (ids.has(r.id)) throw new Error(`duplicate rule id ${r.id}`);
  ids.add(r.id);
}

export function rulesFor(lang) {
  return RULES.filter((r) => r.pattern && (r.langs.includes('*') || (lang && r.langs.includes(lang))));
}
