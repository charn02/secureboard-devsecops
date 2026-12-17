import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);

export const PASSWORD_MIN_LENGTH = 12;

export function newToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = await scrypt(password, salt, 64);
  return `${salt}:${derivedKey.toString('hex')}`;
}

export async function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  const derivedKey = await scrypt(password, salt, 64);
  const expected = Buffer.from(key, 'hex');
  return expected.length === derivedKey.length && crypto.timingSafeEqual(expected, derivedKey);
}

export function validateRegistration({ name, email, password }) {
  const errors = [];
  if (typeof name !== 'string' || !/^[\p{L}][\p{L}\p{N} .'-]{1,49}$/u.test(name.trim())) {
    errors.push('Name must be 2–50 characters and contain only normal name characters.');
  }
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    errors.push('Enter a valid email address.');
  }
  if (typeof password !== 'string' || password.length < PASSWORD_MIN_LENGTH || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    errors.push(`Password must be at least ${PASSWORD_MIN_LENGTH} characters and include a letter and number.`);
  }
  return errors;
}

export function validateTask(input) {
  const allowedStatuses = new Set(['todo', 'in_progress', 'done']);
  const allowedPriorities = new Set(['low', 'medium', 'high']);
  const title = typeof input.title === 'string' ? input.title.trim() : '';
  const description = typeof input.description === 'string' ? input.description.trim() : '';
  const status = typeof input.status === 'string' ? input.status : 'todo';
  const priority = typeof input.priority === 'string' ? input.priority : 'medium';
  const errors = [];
  if (!title || title.length > 120) errors.push('Title must be between 1 and 120 characters.');
  if (description.length > 500) errors.push('Description cannot exceed 500 characters.');
  if (!allowedStatuses.has(status)) errors.push('Invalid task status.');
  if (!allowedPriorities.has(priority)) errors.push('Invalid task priority.');
  return { errors, task: { title, description, status, priority } };
}

export function securityHeaders(nonce) {
  return {
    'Content-Security-Policy': `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store'
  };
}
