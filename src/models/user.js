/**
 * User Model - SECURE Implementation
 *
 * This module provides user-related database operations using
 * ONLY parameterized queries to prevent SQL injection.
 *
 * SECURITY COMPARISON:
 *
 * VULNERABLE CODE (DO NOT USE):
 * const query = `SELECT * FROM users WHERE username = '${username}'`;
 * db.exec(query);  // SQL INJECTION VULNERABLE!
 *
 * SECURE CODE (WHAT WE USE):
 * const stmt = db.prepare('SELECT * FROM users WHERE username = ?');
 * stmt.get(username);  // SQL INJECTION IMPOSSIBLE
 */

const bcrypt = require('bcryptjs');
const {
  findUserByUsernameStmt,
  findUserByEmailStmt,
  findUserByIdStmt,
  createUserStmt,
  db
} = require('../config/database');
const { isValidEmail, checkPasswordStrength } = require('../utils/security');

// Password hashing configuration
const SALT_ROUNDS = 12;

/**
 * Creates a new user with secure password hashing
 * @param {object} userData - { username, email, password, role }
 * @returns {object} - { success: boolean, user?: object, message: string }
 */
async function createUser({ username, email, password, role = 'user' }) {
  try {
    // Validate inputs
    if (!username || !email || !password) {
      return { success: false, message: 'Username, email, and password are required' };
    }

    // Validate email format
    if (!isValidEmail(email)) {
      return { success: false, message: 'Invalid email format' };
    }

    // Validate password strength
    const passwordCheck = checkPasswordStrength(password);
    if (!passwordCheck.valid) {
      return { success: false, message: passwordCheck.message };
    }

    // Validate role
    const validRoles = ['admin', 'user', 'guest'];
    if (!validRoles.includes(role)) {
      return { success: false, message: 'Invalid role specified' };
    }

    // Check if username already exists - SECURE parameterized query
    const existingUser = findUserByUsernameStmt.get(username);
    if (existingUser) {
      return { success: false, message: 'Username already exists' };
    }

    // Check if email already exists - SECURE parameterized query
    const existingEmail = findUserByEmailStmt.get(email);
    if (existingEmail) {
      return { success: false, message: 'Email already registered' };
    }

    // Hash password securely with bcrypt
    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    // Insert user - SECURE parameterized query
    // Parameters are passed separately, preventing SQL injection
    const result = createUserStmt.run(username, email, passwordHash, role);

    return {
      success: true,
      message: 'User created successfully',
      user: {
        id: result.lastInsertRowid,
        username,
        email,
        role
      }
    };
  } catch (error) {
    console.error('Error creating user:', error);
    return { success: false, message: 'An error occurred while creating user' };
  }
}

/**
 * Authenticates a user with username/email and password
 * @param {string} identifier - Username or email
 * @param {string} password - Plain text password
 * @returns {object} - { success: boolean, user?: object, message: string }
 */
async function authenticateUser(identifier, password) {
  try {
    if (!identifier || !password) {
      return { success: false, message: 'Identifier and password are required' };
    }

    // Try to find user by username or email - SECURE parameterized queries
    let user = findUserByUsernameStmt.get(identifier);
    if (!user) {
      user = findUserByEmailStmt.get(identifier);
    }

    if (!user) {
      return { success: false, message: 'Invalid credentials' };
    }

    // Compare password with stored hash
    const isValidPassword = await bcrypt.compare(password, user.password_hash);
    if (!isValidPassword) {
      return { success: false, message: 'Invalid credentials' };
    }

    // Return user without password hash
    return {
      success: true,
      message: 'Authentication successful',
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role
      }
    };
  } catch (error) {
    console.error('Error authenticating user:', error);
    return { success: false, message: 'An error occurred during authentication' };
  }
}

/**
 * Gets a user by ID
 * @param {number} id - User ID
 * @returns {object|null} - User object or null
 */
function getUserById(id) {
  try {
    // SECURE parameterized query
    return findUserByIdStmt.get(id);
  } catch (error) {
    console.error('Error getting user:', error);
    return null;
  }
}

/**
 * Gets a user by username
 * @param {string} username - Username to search for
 * @returns {object|null} - User object or null
 */
function getUserByUsername(username) {
  try {
    // SECURE parameterized query
    return findUserByUsernameStmt.get(username);
  } catch (error) {
    console.error('Error getting user:', error);
    return null;
  }
}

/**
 * Demonstrates the DIFFERENCE between vulnerable and secure code
 * This function is for educational purposes only
 */
function demonstrateSqlInjectionPrevention() {
  console.log('\n=== SQL INJECTION PREVENTION DEMONSTRATION ===\n');

  // Example malicious input
  const maliciousUsername = "admin' OR '1'='1";

  console.log('VULNERABLE CODE (would be exploited):');
  console.log(`const query = "SELECT * FROM users WHERE username = '${maliciousUsername}'";`);
  console.log('Result: Would return ALL users because condition becomes: username = "admin\' OR \'1\'=\'1"\n');

  console.log('SECURE CODE (what we actually use):');
  console.log('const stmt = db.prepare("SELECT * FROM users WHERE username = ?");');
  console.log('stmt.get(username);  // Username is treated as DATA, not code');
  console.log('Result: Searches for literal username "admin\' OR \'1\'=\'1" - no injection possible\n');

  console.log('=============================================\n');
}

module.exports = {
  createUser,
  authenticateUser,
  getUserById,
  getUserByUsername,
  demonstrateSqlInjectionPrevention,
  SALT_ROUNDS
};