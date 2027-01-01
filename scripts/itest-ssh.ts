// Integration test harness: connect to a real SSH server with key auth,
// open a shell, run `echo webssh-itest-ok`, and print what comes back.
//
// Usage:
//   node --experimental-strip-types scripts/itest-ssh.ts <host> <port> <user> <keyPath>
//
// All connection details come from argv; nothing is hard-coded. The host
// key fingerprint is printed and accepted (this is a test harness, not the
// product UI, which prompts the user).

import { readFileSync } from 'node:fs';
import { connect as netConnect, type Socket } from 'node:net';
import { SSHClient, type SocketAdapter } from '../src/ssh/client.ts';

function socketAdapter(socket: Socket): SocketAdapter {
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      socket.on('data', (chunk: Buffer) => {
        try {
          controller.enqueue(new Uint8Array(chunk));
        } catch {
          // stream already closed
        }
      });
      const close = () => {
        try {
          controller.close();
        } catch {
          // already closed
        }
      };
      socket.on('end', close);
      socket.on('error', close);
    },
    cancel() {
      socket.destroy();
    },
  });
  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      return new Promise<void>((resolve, reject) => {
        socket.write(chunk, (err) => (err ? reject(err) : resolve()));
      });
    },
    close() {
      socket.end();
    },
    abort() {
      socket.destroy();
    },
  });
  return {
    readable,
    writable,
    close() {
      socket.destroy();
    },
  };
}

async function main(): Promise<number> {
  const [host, portArg, user, keyPath] = process.argv.slice(2);
  if (!host || !portArg || !user || !keyPath) {
    console.error(
      'usage: node --experimental-strip-types scripts/itest-ssh.ts <host> <port> <user> <keyPath>',
    );
    return 2;
  }
  const port = Number(portArg);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`invalid port: ${portArg}`);
    return 2;
  }
  const privateKey = readFileSync(keyPath, 'utf8');

  const socket = netConnect(port, host);
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', resolve);
    socket.once('error', reject);
  });

  const client = new SSHClient(socketAdapter(socket), {
    hostKeyVerifier: async (info) => {
      console.log(`host key: ${info.hostKeyType} ${info.fingerprint}`);
      return true;
    },
    onClose: (reason) => {
      if (reason) console.log(`connection closed: ${reason}`);
    },
  });

  try {
    await client.connect({ username: user, authMethod: 'publickey', privateKey });
    console.log('authenticated');

    const channel = await client.openChannel();
    let output = '';
    const closed = new Promise<void>((resolve) => {
      channel.onClose = () => resolve();
    });
    channel.onData = (data) => {
      output += new TextDecoder().decode(data);
    };
    await channel.requestPty(80, 24, 'xterm-256color');
    await channel.requestShell();
    await channel.send(new TextEncoder().encode('echo webssh-itest-ok\nexit\n'));

    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        closed,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('timed out waiting for shell exit')), 15_000);
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }

    console.log('--- shell output ---');
    console.log(output.replace(/\r/g, ''));
    console.log('--------------------');
    console.log(`exit status: ${channel.exitStatus ?? '(none reported)'}`);
    if (!output.includes('webssh-itest-ok')) {
      console.error('FAIL: marker not found in shell output');
      return 1;
    }
    console.log('OK');
    return 0;
  } finally {
    client.close();
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(`FAIL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  },
);
