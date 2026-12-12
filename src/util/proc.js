import { spawn } from 'node:child_process';

// Run a program with an argument array. No shell, so no injection through
// branch names, file names or model output. Works the same on Windows.
export function run(cmd, args = [], { cwd, env, timeoutMs = 10 * 60 * 1000, input, allowFail = true } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(cmd, args, {
        cwd,
        env: env || process.env,
        shell: false,
        windowsHide: true,
      });
    } catch (e) {
      return reject(e);
    }
    let stdout = '';
    let stderr = '';
    const cap = 4 * 1024 * 1024;
    child.stdout.on('data', (d) => {
      if (stdout.length < cap) stdout += d;
    });
    child.stderr.on('data', (d) => {
      if (stderr.length < cap) stderr += d;
    });
    const t = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.on('error', (e) => {
      clearTimeout(t);
      if (e.code === 'ENOENT') e.message = `command not found: ${cmd}`;
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(t);
      const res = { code, stdout, stderr };
      if (code !== 0 && !allowFail) {
        const err = new Error(`${cmd} ${args.join(' ')} exited ${code}: ${stderr.trim() || stdout.trim()}`);
        err.result = res;
        return reject(err);
      }
      resolve(res);
    });
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

// The user's own test command (from config or --test) is the one place a shell
// is used, because test commands are written for a shell. It comes from the
// user, never from repository content or a model.
export function runShell(command, { cwd, timeoutMs = 15 * 60 * 1000 } = {}) {
  return new Promise((resolve) => {
    // nemesis-ignore NMS-INJ-011 (user-supplied test command, see above)
    const child = spawn(command, { cwd, shell: true, windowsHide: true, env: process.env });
    let out = '';
    const cap = 2 * 1024 * 1024;
    const add = (d) => {
      if (out.length < cap) out += d;
    };
    child.stdout.on('data', add);
    child.stderr.on('data', add);
    const t = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.on('error', (e) => {
      clearTimeout(t);
      resolve({ code: 127, output: String(e.message) });
    });
    child.on('close', (code) => {
      clearTimeout(t);
      resolve({ code, output: out });
    });
  });
}

export async function which(cmd) {
  const probe = process.platform === 'win32' ? ['where', [cmd]] : ['sh', ['-c', `command -v "${cmd.replace(/"/g, '')}"`]];
  try {
    const r = await run(probe[0], probe[1], { timeoutMs: 5000 });
    return r.code === 0 ? r.stdout.split(/\r?\n/)[0].trim() : null;
  } catch {
    return null;
  }
}
