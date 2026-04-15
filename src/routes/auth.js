/**
 * Authentication Routes
 *
 * Handles user registration and login with:
 * - Input validation
 * - Password hashing
 * - JWT token generation
 */

const express = require('express');
const router = express.Router();
const { createUser, authenticateUser } = require('../models/user');
const { generateToken } = require('../middleware/auth');
const {
  validateRegistration,
  validateLogin,
  handleValidationErrors
} = require('../middleware/validate');

/**
 * POST /api/auth/register
 * Register a new user
 */
router.post('/register', validateRegistration, handleValidationErrors, async (req, res) => {
  try {
    const { username, email, password, role } = req.body;

    const result = await createUser({
      username,
      email,
      password,
      role: role || 'user'
    });

    if (!result.success) {
      return res.status(400).json(result);
    }

    // Generate token for immediate login
    const token = generateToken(result.user);

    res.status(201).json({
      success: true,
      message: result.message,
      user: result.user,
      token
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({
      success: false,
      message: 'An error occurred during registration'
    });
  }
});

/**
 * POST /api/auth/login
 * Authenticate user and return token
 */
router.post('/login', validateLogin, handleValidationErrors, async (req, res) => {
  try {
    const { identifier, password } = req.body;

    const result = await authenticateUser(identifier, password);

    if (!result.success) {
      return res.status(401).json(result);
    }

    // Generate JWT token
    const token = generateToken(result.user);

    res.json({
      success: true,
      message: result.message,
      user: result.user,
      token
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({
      success: false,
      message: 'An error occurred during login'
    });
  }
});

/**
 * GET /api/auth/me
 * Get current user info (requires authentication)
 */
router.get('/me', require('../middleware/auth').authenticate, (req, res) => {
  res.json({
    success: true,
    user: req.user
  });
});

module.exports = router;