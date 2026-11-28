// Unit tests for the snooze plugin's time handling.  Run: node --test tests/test_snooze_plugin.mjs
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { presetTime, parseWhen } = require('../webmail/plugins/hmail-snooze/index.js')._test;

const secs = (...args) => Math.floor(new Date(...args).getTime() / 1000);
// Wednesday 2 December 2026, 15:30 local time.
const NOW = new Date(2026, 11, 2, 15, 30, 0);

test('presets', () => {
  assert.equal(presetTime('hours', NOW), secs(2026, 11, 2, 18, 30));
  assert.equal(presetTime('tomorrow', NOW), secs(2026, 11, 3, 8, 0));
  assert.equal(presetTime('monday', NOW), secs(2026, 11, 7, 8, 0));
  assert.equal(presetTime('unknown', NOW), null);
});

test('"Monday" on a Monday or Sunday means the coming one', () => {
  assert.equal(presetTime('monday', new Date(2026, 11, 7, 7, 0)), secs(2026, 11, 14, 8, 0));
  assert.equal(presetTime('monday', new Date(2026, 11, 6, 23, 0)), secs(2026, 11, 7, 8, 0));
});

test('presets cross a month and year end', () => {
  assert.equal(presetTime('tomorrow', new Date(2026, 11, 31, 22, 0)), secs(2027, 0, 1, 8, 0));
});

test('typed times', () => {
  assert.equal(parseWhen('3h', NOW), secs(2026, 11, 2, 18, 30));
  assert.equal(parseWhen(' 2 D ', NOW), secs(2026, 11, 4, 15, 30));
  assert.equal(parseWhen('2026-12-24', NOW), secs(2026, 11, 24, 8, 0));
  assert.equal(parseWhen('2026-12-24 14:30', NOW), secs(2026, 11, 24, 14, 30));
  assert.equal(parseWhen('2026-12-24T09:05', NOW), secs(2026, 11, 24, 9, 5));
});

test('rejected input', () => {
  for (const bad of ['', 'soon', '0h', '2026-12-01', '2026-12-02 15:30', '2026-02-31', '2026-12-24 25:00', '2026-12-24 10:75', '3w']) {
    assert.equal(parseWhen(bad, NOW), null, bad);
  }
});
