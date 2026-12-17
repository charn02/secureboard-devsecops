import { mkdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

mkdirSync('data', { recursive: true });
const db = new DatabaseSync('data/secureboard.sqlite');
db.exec(`
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  ) STRICT;
  CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('todo', 'in_progress', 'done')),
    priority TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  ) STRICT;
  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    ip TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  ) STRICT;
`);

// Lightweight migration for databases created before role-based administration.
const userColumns = db.prepare('PRAGMA table_info(users)').all();
if (!userColumns.some(column => column.name === 'role')) {
  db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member'");
}
// The first account is the initial workspace owner. This also upgrades an existing
// local development database that predates the administrator role.
if (!db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get()) {
  db.prepare("UPDATE users SET role = 'admin' WHERE id = (SELECT id FROM users ORDER BY id ASC LIMIT 1)").run();
}

export function createUser({ name, email, passwordHash }) {
  const isFirstUser = db.prepare('SELECT COUNT(*) AS count FROM users').get().count === 0;
  const result = db.prepare('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)').run(name, email, passwordHash, isFirstUser ? 'admin' : 'member');
  return getUserById(Number(result.lastInsertRowid));
}

export function getUserByEmail(email) {
  return db.prepare('SELECT id, name, email, password_hash AS passwordHash, role FROM users WHERE email = ?').get(email);
}

export function getUserById(id) {
  return db.prepare('SELECT id, name, email, role FROM users WHERE id = ?').get(id);
}

export function listTasks(userId) {
  return db.prepare('SELECT id, title, description, status, priority, created_at AS createdAt, updated_at AS updatedAt FROM tasks WHERE user_id = ? ORDER BY updated_at DESC').all(userId);
}

export function createTask(userId, task) {
  const result = db.prepare('INSERT INTO tasks (user_id, title, description, status, priority) VALUES (?, ?, ?, ?, ?)')
    .run(userId, task.title, task.description, task.status, task.priority);
  return db.prepare('SELECT id, title, description, status, priority, created_at AS createdAt, updated_at AS updatedAt FROM tasks WHERE id = ?').get(Number(result.lastInsertRowid));
}

export function updateTask(userId, taskId, task) {
  const result = db.prepare("UPDATE tasks SET title = ?, description = ?, status = ?, priority = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?")
    .run(task.title, task.description, task.status, task.priority, taskId, userId);
  if (result.changes === 0) return null;
  return db.prepare('SELECT id, title, description, status, priority, created_at AS createdAt, updated_at AS updatedAt FROM tasks WHERE id = ?').get(taskId);
}

export function audit(userId, eventType, ip) {
  db.prepare('INSERT INTO audit_log (user_id, event_type, ip) VALUES (?, ?, ?)').run(userId ?? null, eventType, ip);
}

export function adminOverview() {
  const counts = {
    users: db.prepare('SELECT COUNT(*) AS count FROM users').get().count,
    tasks: db.prepare('SELECT COUNT(*) AS count FROM tasks').get().count,
    auditEvents: db.prepare('SELECT COUNT(*) AS count FROM audit_log').get().count
  };
  const users = db.prepare(`SELECT u.id, u.name, u.email, u.role, u.created_at AS createdAt, COUNT(t.id) AS taskCount
    FROM users u LEFT JOIN tasks t ON t.user_id = u.id
    GROUP BY u.id ORDER BY u.created_at DESC`).all();
  const auditEvents = db.prepare(`SELECT a.id, a.event_type AS eventType, a.created_at AS createdAt,
    COALESCE(u.name, 'System') AS actor
    FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
    ORDER BY a.id DESC LIMIT 12`).all();
  return { counts, users, auditEvents };
}
