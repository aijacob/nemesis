import { RULES } from '../scan/rules/index.js';
import pkg from '../version.js';

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SCORE = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };

export function toSarif(run) {
  const findings = (run.findings || []).filter((f) => f.status !== 'false_positive');
  const usedRules = new Map();
  for (const f of findings) {
    if (usedRules.has(f.ruleId)) continue;
    const r = RULES.find((x) => x.id === f.ruleId);
    usedRules.set(f.ruleId, {
      id: f.ruleId,
      name: f.ruleId.replace(/-/g, ''),
      shortDescription: { text: r ? r.title : f.title },
      fullDescription: { text: r ? `${r.title}${r.cwe ? ` (${r.cwe})` : ''}` : f.title },
      helpUri: 'https://github.com/aijacob/nemesis/blob/main/docs/rules.md',
      properties: {
        tags: ['security', ...(f.cwe ? [f.cwe] : []), ...(f.owasp ? [`OWASP-${f.owasp}`] : [])],
        'security-severity': SCORE[f.severity] || '5.0',
      },
    });
  }
  const ruleIndex = [...usedRules.keys()];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'N.E.M.E.S.I.S.',
            semanticVersion: pkg.version,
            informationUri: 'https://github.com/aijacob/nemesis',
            rules: [...usedRules.values()],
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ruleIndex.indexOf(f.ruleId),
          level: LEVEL[f.severity] || 'warning',
          message: { text: [f.title, f.verification?.explanation].filter(Boolean).join('. ') },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' },
                region: { startLine: f.line, startColumn: f.column || 1 },
              },
            },
          ],
          partialFingerprints: { nemesisFingerprint: f.id },
          properties: {
            severity: f.severity,
            status: f.status,
            confidence: f.verification?.confidence ?? f.confidence,
            source: f.source,
          },
        })),
      },
    ],
  };
}
