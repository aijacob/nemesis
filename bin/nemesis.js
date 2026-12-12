#!/usr/bin/env node
import { main } from '../src/cli.js';

const major = Number(process.versions.node.split('.')[0]);
if (major < 20) {
  process.stderr.write(`nemesis needs Node.js 20 or newer (found ${process.versions.node}).\n`);
  process.exit(2);
}

main(process.argv.slice(2)).then(
  (code) => process.exit(typeof code === 'number' ? code : 0),
  (err) => {
    process.stderr.write(`\nnemesis: ${err && err.message ? err.message : String(err)}\n`);
    if (process.env.NEMESIS_DEBUG) process.stderr.write(`${err && err.stack}\n`);
    process.exit(2);
  }
);
