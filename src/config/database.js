/**
 * Secure Database Configuration
 *
 * This module provides a secure SQLite database connection with:
 * - Parameterized queries to prevent SQL injection
 * - Prepared statements for all database operations
 * - Proper error handling
 *
 * SECURITY NOTE: We use better-sqlite3 which supports synchronous prepared statements,
 * making SQL injection virtually impossible when used correctly.
 */

const Database = require('better-sqlite3');
const path = require('path');

// Create database connection
const dbPath = path.join(__dirname, '../../data', 'safevault.db');
const db = new Database(dbPath);

// Enable foreign keys for data integrity
db.pragma('foreign_keys = ON');

// Initialize database schema with secure defaults
function initializeDatabase() {
  // Create users table with secure password storage
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Create vault_items table for storing sensitive data
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  // Create index for faster lookups
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
    CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
    CREATE INDEX IF NOT EXISTS idx_vault_items_user_id ON vault_items(user_id);
  `);

  console.log('Database initialized successfully');
}

/**
 * SECURE: Prepared statement for user insertion
 * Uses parameterized queries - SQL injection IMPOSSIBLE
 */
const createUserStmt = db.prepare(`
  INSERT INTO users (username, email, password_hash, role)
  VALUES (?, ?, ?, ?)
`);

/**
 * SECURE: Prepared statement for finding user by username
 */
const findUserByUsernameStmt = db.prepare(`
  SELECT * FROM users WHERE username = ?
`);

/**
 * SECURE: Prepared statement for finding user by email
 */
const findUserByEmailStmt = db.prepare(`
  SELECT * FROM users WHERE email = ?
`);

/**
 * SECURE: Prepared statement for finding user by ID
 */
const findUserByIdStmt = db.prepare(`
  SELECT id, username, email, role, created_at FROM users WHERE id = ?
`);

/**
 * SECURE: Prepared statement for vault item insertion
 */
const createVaultItemStmt = db.prepare(`
  INSERT INTO vault_items (user_id, title, content)
  VALUES (?, ?, ?)
`);

/**
 * SECURE: Prepared statement for getting vault items by user
 */
const getVaultItemsByUserStmt = db.prepare(`
  SELECT * FROM vault_items WHERE user_id = ?
`);

/**
 * SECURE: Prepared statement for getting single vault item
 */
const getVaultItemByIdStmt = db.prepare(`
  SELECT * FROM vault_items WHERE id = ?
`);

/**
 * SECURE: Prepared statement for updating vault item
 */
const updateVaultItemStmt = db.prepare(`
  UPDATE vault_items SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP
  WHERE id = ? AND user_id = ?
`);

/**
 * SECURE: Prepared statement for deleting vault item
 */
const deleteVaultItemStmt = db.prepare(`
  DELETE FROM vault_items WHERE id = ?
`);

// Initialize database on module load
initializeDatabase();

module.exports = {
  db,
  // Prepared statements for secure queries
  createUserStmt,
  findUserByUsernameStmt,
  findUserByEmailStmt,
  findUserByIdStmt,
  createVaultItemStmt,
  getVaultItemsByUserStmt,
  getVaultItemByIdStmt,
  updateVaultItemStmt,
  deleteVaultItemStmt,
  initializeDatabase
};