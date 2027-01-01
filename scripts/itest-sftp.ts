// Integration test: SSH key auth + shell + SFTP against a real server.
// Usage: node --experimental-strip-types scripts/itest-sftp.ts <host> <port> <user> <keyPath>
// Creates temp files under /tmp on the server and cleans them up.
import { connect } from 'node:net';
import { readFileSync } from 'node:fs';
import { SSHClient, type SocketAdapter } from '../src/ssh/client.ts';
import { SFTPClient } from '../src/ssh/sftp.ts';

const [host, portArg, user, keyPath] = process.argv.slice(2);
if (!host || !portArg || !user || !keyPath) {
  console.error('usage: itest-sftp.ts <host> <port> <user> <keyPath>');
  process.exit(2);
}
const port = Number(portArg);
const privateKey = readFileSync(keyPath, 'utf8');

function nodeSocket(hostname: string, p: number): SocketAdapter {
  const socket = connect(p, hostname);
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      socket.on('data', (chunk: Buffer) => controller.enqueue(new Uint8Array(chunk)));
      socket.on('end', () => { try { controller.close(); } catch { /* noop */ } });
      socket.on('error', (err) => { try { controller.error(err); } catch { /* noop */ } });
    },
    cancel() { socket.destroy(); },
  });
  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      return new Promise<void>((resolve, reject) => {
        socket.write(chunk, (err) => (err ? reject(err) : resolve()));
      });
    },
    close() { socket.end(); },
    abort() { socket.destroy(); },
  });
  return { readable, writable, close: () => socket.destroy() };
}

const stamp = Date.now().toString(36);
const dir = `/tmp/webssh-itest-${stamp}`;
const file = `${dir}/note.txt`;
let failures = 0;
function check(name: string, ok: boolean, extra = ''): void {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${extra ? ` ${extra}` : ''}`);
  if (!ok) failures++;
}

const ssh = new SSHClient(nodeSocket(host, port), {
  hostKeyVerifier: async (info) => {
    console.log(`host key ${info.hostKeyType} ${info.fingerprint}`);
    return true;
  },
});

try {
  const t0 = Date.now();
  await ssh.connect({ username: user, authMethod: 'publickey', privateKey });
  check('ssh key auth', true, `${Date.now() - t0}ms`);

  // Shell exec via PTY shell
  const shell = await ssh.openChannel();
  let output = '';
  shell.onData = (data) => { output += new TextDecoder().decode(data); };
  await shell.requestPty(120, 40, 'xterm-256color');
  await shell.requestShell();
  await shell.send(new TextEncoder().encode('echo webssh-itest-ok\n'));
  const deadline = Date.now() + 10000;
  while (!output.includes('webssh-itest-ok') && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 100));
  }
  check('shell echo', output.includes('webssh-itest-ok'));
  shell.close();

  // SFTP
  const channel = await ssh.openChannel();
  await channel.requestSubsystem('sftp');
  const sftp = new SFTPClient(channel);
  const init = await sftp.init();
  check('sftp init', init.version === 3, `extensions=${Object.keys(init.extensions).join(',')}`);
  const cwd = await sftp.realpath('.');
  check('sftp realpath', cwd.startsWith('/'), cwd);

  await sftp.mkdir(dir);
  await sftp.createFileExclusive(file);
  const entries = await sftp.list(dir);
  check('sftp create+list', entries.some((e) => e.name === 'note.txt'));

  const content = new TextEncoder().encode('hello webssh\nsecond line\n');
  await sftp.writeFileAtomic(file, content, 0o600);
  const st = await sftp.stat(file);
  check('sftp write stat', st.size === content.length && (st.permissions & 0o777) === 0o600,
    `size=${st.size} mode=${(st.permissions & 0o7777).toString(8)}`);
  const back = await sftp.readFile(file, 1024 * 1024);
  check('sftp read back', new TextDecoder().decode(back) === 'hello webssh\nsecond line\n');

  const renamed = `${dir}/renamed.txt`;
  await sftp.rename(file, renamed);
  check('sftp rename', (await sftp.list(dir)).some((e) => e.name === 'renamed.txt'));

  await sftp.remove(renamed);
  await sftp.rmdir(dir);
  check('sftp cleanup', true);
} catch (err) {
  check('integration', false, err instanceof Error ? err.message : String(err));
} finally {
  ssh.close();
}
console.log(failures === 0 ? 'ALL PASS' : `${failures} FAILURES`);
process.exit(failures === 0 ? 0 : 1);
