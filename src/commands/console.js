import path from 'node:path';
import { startConsole } from '../server/server.js';
import { run } from '../util/proc.js';
import { log, c } from '../util/log.js';

export const HELP = `nemesis console [path] [--port 4777] [--no-open]

Local web console for browsing runs, filtering findings, accepting risk and
starting new scans. Binds to 127.0.0.1 only; the printed link carries a
one-time token. Nothing is exposed to your network.`;

export async function consoleCommand(args) {
  const root = path.resolve(args._[0] || '.');
  const { url, port } = await startConsole({ root, port: args.port !== undefined ? Number(args.port) : 4777 });
  log.ok(`Console running on 127.0.0.1:${port} for ${root}`);
  log.info(`  Open: ${c.cyan(url)}`);
  log.info(c.gray('  Press Ctrl+C to stop.'));
  if (args.open !== false && !process.env.CI) openBrowser(url).catch(() => {});
  await new Promise(() => {});
}

async function openBrowser(url) {
  if (process.platform === 'win32') return run('rundll32', ['url.dll,FileProtocolHandler', url], { timeoutMs: 5000 });
  if (process.platform === 'darwin') return run('open', [url], { timeoutMs: 5000 });
  return run('xdg-open', [url], { timeoutMs: 5000 });
}
