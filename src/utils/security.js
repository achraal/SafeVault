/**
 * Security Utilities Module
 *
 * This module provides security utilities for:
 * - XSS prevention through input sanitization
 * - HTML escaping
 * - Input validation helpers
 *
 * SECURITY: All user inputs should be sanitized before storage or display
 */

/**
 * Escapes HTML special characters to prevent XSS attacks
 * @param {string} str - The string to escape
 * @returns {string} - The escaped string
 */
function escapeHtml(str) {
  if (typeof str !== 'string') return str;

  const htmlEntities = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#x27;',
    '/': '&#x2F;',
    '`': '&#x60;',
    '=': '&#x3D;'
  };

  return str.replace(/[&<>"'`=/]/g, char => htmlEntities[char]);
}

/**
 * Strips HTML tags from input to prevent XSS
 * @param {string} str - The string to sanitize
 * @returns {string} - The sanitized string with HTML tags removed
 */
function stripHtmlTags(str) {
  if (typeof str !== 'string') return str;

  // Remove HTML tags
  return str.replace(/<[^>]*>/g, '');
}

/**
 * Sanitizes user input by escaping HTML and trimming whitespace
 * @param {string} input - The input to sanitize
 * @returns {string} - The sanitized input
 */
function sanitizeInput(input) {
  if (typeof input !== 'string') return input;

  // Trim whitespace
  let sanitized = input.trim();

  // Escape HTML entities to prevent XSS
  sanitized = escapeHtml(sanitized);

  return sanitized;
}

/**
 * Validates that a string contains only alphanumeric characters and underscores
 * Safe for usernames and identifiers
 * @param {string} str - The string to validate
 * @returns {boolean} - True if the string is alphanumeric
 */
function isAlphanumeric(str) {
  if (typeof str !== 'string') return false;
  return /^[a-zA-Z0-9_]+$/.test(str);
}

/**
 * Validates email format
 * @param {string} email - The email to validate
 * @returns {boolean} - True if the email is valid
 */
function isValidEmail(email) {
  if (typeof email !== 'string') return false;
  // RFC 5322 compliant email regex (simplified)
  return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(email);
}

/**
 * Checks password strength
 * Requirements:
 * - Minimum 8 characters
 * - At least one uppercase letter
 * - At least one lowercase letter
 * - At least one number
 * - At least one special character
 * @param {string} password - The password to check
 * @returns {object} - { valid: boolean, message: string }
 */
function checkPasswordStrength(password) {
  if (typeof password !== 'string') {
    return { valid: false, message: 'Password must be a string' };
  }

  const checks = {
    length: password.length >= 8,
    uppercase: /[A-Z]/.test(password),
    lowercase: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[!@#$%^&*(),.?":{}|<>]/.test(password)
  };

  if (!checks.length) {
    return { valid: false, message: 'Password must be at least 8 characters long' };
  }
  if (!checks.uppercase) {
    return { valid: false, message: 'Password must contain at least one uppercase letter' };
  }
  if (!checks.lowercase) {
    return { valid: false, message: 'Password must contain at least one lowercase letter' };
  }
  if (!checks.number) {
    return { valid: false, message: 'Password must contain at least one number' };
  }
  if (!checks.special) {
    return { valid: false, message: 'Password must contain at least one special character' };
  }

  return { valid: true, message: 'Password meets all requirements' };
}

/**
 * Removes potentially dangerous characters from SQL-like inputs
 * NOTE: This is a DEFENSE IN DEPTH measure. Always use parameterized queries!
 * @param {string} str - The string to clean
 * @returns {string} - The cleaned string
 */
function removeDangerousChars(str) {
  if (typeof str !== 'string') return str;

  // Remove null bytes and other dangerous characters
  // WARNING: This is NOT a substitute for parameterized queries!
  return str.replace(/[\x00\x1a\x27\x22\x5c]/g, '');
}

/**
 * Creates a safe object by sanitizing all string values
 * @param {object} obj - The object to sanitize
 * @returns {object} - A new object with sanitized values
 */
function sanitizeObject(obj) {
  const sanitized = {};

  for (const [key, value] of Object.entries(obj)) {
    if (typeof value === 'string') {
      sanitized[key] = sanitizeInput(value);
    } else if (typeof value === 'object' && value !== null) {
      sanitized[key] = sanitizeObject(value);
    } else {
      sanitized[key] = value;
    }
  }

  return sanitized;
}

module.exports = {
  escapeHtml,
  stripHtmlTags,
  sanitizeInput,
  isAlphanumeric,
  isValidEmail,
  checkPasswordStrength,
  removeDangerousChars,
  sanitizeObject
};