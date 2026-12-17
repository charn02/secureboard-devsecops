import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, validateRegistration, validateTask, verifyPassword } from '../src/security.js';

test('password hashes verify without exposing the password', async () => {
  const password = 'SecurityFirst2026!';
  const hash = await hashPassword(password);
  assert.notEqual(hash, password);
  assert.equal(await verifyPassword(password, hash), true);
  assert.equal(await verifyPassword('incorrect-password', hash), false);
});

test('registration rejects weak credentials and malformed email', () => {
  const errors = validateRegistration({ name: 'x', email: 'not-an-email', password: 'short' });
  assert.ok(errors.length >= 3);
});

test('task validation blocks unexpected status values and oversized input', () => {
  const { errors } = validateTask({ title: 'x'.repeat(121), description: '', status: 'admin', priority: 'critical' });
  assert.equal(errors.length, 3);
});
