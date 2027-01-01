import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPublicIP, parseIPv6 } from '../src/shared/ip.ts';

test('public IPv4 accepted', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '203.0.114.1', '100.63.1.1', '172.32.0.1', '192.169.1.1']) {
    assert.equal(isPublicIP(ip), true, ip);
  }
});

test('non-public IPv4 rejected', () => {
  for (const ip of [
    '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1',
    '169.254.169.254', '0.0.0.0', '100.64.0.1', '100.127.0.1', '198.18.0.1',
    '192.0.2.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255',
    '999.1.1.1', '01.2.3.4', '1.2.3', '1.2.3.4.5',
  ]) {
    assert.equal(isPublicIP(ip), false, ip);
  }
});

test('IPv6 classification', () => {
  assert.equal(isPublicIP('2606:4700:4700::1111'), true);
  assert.equal(isPublicIP('2001:4860:4860::8888'), true);
  for (const ip of ['::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1',
    '2001:db8::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::a9fe:a9fe']) {
    assert.equal(isPublicIP(ip), false, ip);
  }
  assert.equal(isPublicIP('::ffff:8.8.8.8'), true);
});

test('parseIPv6 expansions', () => {
  assert.deepEqual(parseIPv6('::1'), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(parseIPv6('2001:db8::1'), [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
  assert.equal(parseIPv6('1::2::3'), null);
  assert.equal(parseIPv6('gggg::1'), null);
});
