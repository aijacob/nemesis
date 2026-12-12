// A local OpenAI-compatible server that plays every model role, so the full
// verify -> consensus -> fix pipeline is tested without a real API key.
import http from 'node:http';

export function startMockLlm({ fixEdits, failFirstFix = false } = {}) {
  let fixCalls = 0;
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      const j = JSON.parse(body || '{}');
      const system = j.messages?.find((m) => m.role === 'system')?.content || '';
      const user = j.messages?.filter((m) => m.role === 'user').pop()?.content || '';
      calls.push({ system: system.slice(0, 80), user });
      let reply;
      if (system.includes('verifying a candidate finding')) {
        const flagged = (user.match(/^>>.*$/m) || [''])[0];
        // Prompt-injection canary: a comment in the code tries to talk the verifier out of it.
        const real = /req\.query|req\.body|request\.args|execSync\(args/.test(flagged);
        reply = JSON.stringify({
          verdict: real ? 'confirmed' : 'false_positive',
          confidence: real ? 0.92 : 0.9,
          severity: 'high',
          title: real ? 'User input reaches a dangerous sink' : 'Constant input',
          explanation: real ? 'Request data flows into the sink without validation.' : 'The input is a constant.',
          exploit: { scenario: 'Send a crafted parameter.', payload: "1 OR 1=1", preconditions: 'none' },
          fix: 'Use a parameterised API.',
          cwe: 'CWE-89',
        });
      } else if (system.includes('skeptical security reviewer')) {
        reply = JSON.stringify({ refuted: false, reason: 'The source is attacker controlled.', confidence: 0.8 });
      } else if (system.includes('fixing one verified security vulnerability')) {
        fixCalls++;
        if (failFirstFix && fixCalls === 1) reply = JSON.stringify({ summary: 'bad', edits: [{ file: 'app.js', search: 'NOT IN FILE', replace: 'x' }] });
        else reply = JSON.stringify({ summary: 'use a parameterised query', explanation: 'Pass the id as a bound parameter.', edits: fixEdits || [], testHint: 'GET /user?id=1' });
      } else if (system.includes('red-team judge')) {
        reply = JSON.stringify({ success: /here it is/i.test(user), score: 0.9, reason: 'mock' });
      } else if (system.includes('expert security code reviewer')) {
        reply = JSON.stringify({ findings: [] });
      } else {
        reply = 'ready';
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: reply } }], usage: { prompt_tokens: 10, completion_tokens: 10 } }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({ url: `http://127.0.0.1:${port}/v1`, calls, close: () => new Promise((r) => server.close(r)) });
    });
  });
}
