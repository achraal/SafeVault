/**
 * Input Validation Middleware
 *
 * This middleware validates and sanitizes all user inputs using express-validator.
 * It prevents:
 * - SQL injection (by validating input format)
 * - XSS attacks (by sanitizing HTML)
 * - Invalid data types
 * - Missing required fields
 *
 * SECURITY: All inputs MUST be validated before processing
 */

const { body, validationResult, param } = require('express-validator');
const { sanitizeInput } = require('../utils/security');

/**
 * Validation rules for user registration
 */
const validateRegistration = [
  // Username validation
  body('username')
    .trim()
    .notEmpty().withMessage('Username is required')
    .isLength({ min: 3, max: 30 }).withMessage('Username must be between 3 and 30 characters')
    .isAlphanumeric().withMessage('Username must contain only letters and numbers')
    .customSanitizer(value => sanitizeInput(value)),

  // Email validation
  body('email')
    .trim()
    .notEmpty().withMessage('Email is required')
    .isEmail().withMessage('Invalid email format')
    .normalizeEmail()
    .isLength({ max: 100 }).withMessage('Email must not exceed 100 characters'),

  // Password validation
  body('password')
    .notEmpty().withMessage('Password is required')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters')
    .matches(/[A-Z]/).withMessage('Password must contain at least one uppercase letter')
    .matches(/[a-z]/).withMessage('Password must contain at least one lowercase letter')
    .matches(/[0-9]/).withMessage('Password must contain at least one number')
    .matches(/[!@#$%^&*(),.?":{}|<>]/).withMessage('Password must contain at least one special character'),

  // Role validation (optional)
  body('role')
    .optional()
    .isIn(['admin', 'user', 'guest']).withMessage('Invalid role specified')
];

/**
 * Validation rules for user login
 */
const validateLogin = [
  body('identifier')
    .trim()
    .notEmpty().withMessage('Username or email is required')
    .isLength({ max: 100 }).withMessage('Identifier too long')
    .customSanitizer(value => sanitizeInput(value)),

  body('password')
    .notEmpty().withMessage('Password is required')
];

/**
 * Validation rules for vault item creation
 */
const validateVaultItem = [
  body('title')
    .trim()
    .notEmpty().withMessage('Title is required')
    .isLength({ min: 1, max: 100 }).withMessage('Title must be between 1 and 100 characters')
    .customSanitizer(value => sanitizeInput(value)),

  body('content')
    .trim()
    .notEmpty().withMessage('Content is required')
    .isLength({ max: 10000 }).withMessage('Content must not exceed 10000 characters')
    .customSanitizer(value => sanitizeInput(value))
];

/**
 * Validation rules for vault item ID parameter
 */
const validateVaultItemId = [
  param('id')
    .isInt({ min: 1 }).withMessage('Invalid item ID')
];

/**
 * Middleware to check validation results
 * Returns 400 with error details if validation fails
 */
function handleValidationErrors(req, res, next) {
  const errors = validationResult(req);

  if (!errors.isEmpty()) {
    return res.status(400).json({
      success: false,
      message: 'Validation failed',
      errors: errors.array().map(err => ({
        field: err.path,
        message: err.msg
      }))
    });
  }

  next();
}

/**
 * XSS Prevention Middleware
 * Sanitizes all string inputs in the request body
 */
function xssProtection(req, res, next) {
  // Sanitize body
  if (req.body && typeof req.body === 'object') {
    for (const key in req.body) {
      if (typeof req.body[key] === 'string') {
        req.body[key] = sanitizeInput(req.body[key]);
      }
    }
  }

  // Sanitize query parameters
  if (req.query && typeof req.query === 'object') {
    for (const key in req.query) {
      if (typeof req.query[key] === 'string') {
        req.query[key] = sanitizeInput(req.query[key]);
      }
    }
  }

  next();
}

/**
 * Content Type Validation Middleware
 * Ensures requests have proper content type
 */
function validateContentType(req, res, next) {
  // Skip for GET requests
  if (req.method === 'GET') {
    return next();
  }

  const contentType = req.headers['content-type'];
  if (!contentType || !contentType.includes('application/json')) {
    return res.status(415).json({
      success: false,
      message: 'Content-Type must be application/json'
    });
  }

  next();
}

/**
 * Request Size Limit Middleware
 * Prevents large payload attacks
 */
function requestSizeLimit(limit = '1mb') {
  return (req, res, next) => {
    const contentLength = parseInt(req.headers['content-length'] || '0', 10);
    const maxBytes = parseSize(limit);

    if (contentLength > maxBytes) {
      return res.status(413).json({
        success: false,
        message: 'Request payload too large'
      });
    }

    next();
  };
}

/**
 * Helper to parse size string to bytes
 */
function parseSize(sizeStr) {
  const units = {
    'b': 1,
    'kb': 1024,
    'mb': 1024 * 1024,
    'gb': 1024 * 1024 * 1024
  };

  const match = sizeStr.toLowerCase().match(/^(\d+)(b|kb|mb|gb)$/);
  if (!match) return 1024 * 1024; // Default 1MB

  return parseInt(match[1], 10) * units[match[2]];
}

module.exports = {
  validateRegistration,
  validateLogin,
  validateVaultItem,
  validateVaultItemId,
  handleValidationErrors,
  xssProtection,
  validateContentType,
  requestSizeLimit
};