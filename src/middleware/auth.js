/**
 * Authentication Middleware
 *
 * This middleware handles JWT token verification for protected routes.
 * It ensures that only authenticated users can access protected resources.
 *
 * SECURITY: All protected routes must use this middleware
 */

const jwt = require('jsonwebtoken');
const { getUserById } = require('../models/user');

// JWT Secret - In production, this should be in environment variables
const JWT_SECRET = process.env.JWT_SECRET || 'safevault-secret-key-change-in-production';
const JWT_EXPIRES_IN = '24h';

/**
 * Generates a JWT token for authenticated users
 * @param {object} user - User object with id, username, email, role
 * @returns {string} - JWT token
 */
function generateToken(user) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role
    },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

/**
 * Verifies a JWT token and extracts user data
 * @param {string} token - JWT token to verify
 * @returns {object|null} - Decoded token payload or null if invalid
 */
function verifyToken(token) {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch (error) {
    return null;
  }
}

/**
 * Authentication Middleware
 * Verifies JWT token from Authorization header
 */
async function authenticate(req, res, next) {
  try {
    // Get token from Authorization header
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        success: false,
        message: 'Access denied. No token provided.'
      });
    }

    const token = authHeader.split(' ')[1];

    if (!token) {
      return res.status(401).json({
        success: false,
        message: 'Access denied. Invalid token format.'
      });
    }

    // Verify token
    const decoded = verifyToken(token);
    if (!decoded) {
      return res.status(401).json({
        success: false,
        message: 'Access denied. Invalid or expired token.'
      });
    }

    // Get fresh user data from database
    const user = getUserById(decoded.id);
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Access denied. User not found.'
      });
    }

    // Attach user to request object
    req.user = user;
    next();
  } catch (error) {
    console.error('Authentication error:', error);
    return res.status(500).json({
      success: false,
      message: 'Internal server error during authentication'
    });
  }
}

/**
 * Optional Authentication Middleware
 * Attempts to authenticate but doesn't block if no token
 */
async function optionalAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.split(' ')[1];
      const decoded = verifyToken(token);

      if (decoded) {
        const user = getUserById(decoded.id);
        if (user) {
          req.user = user;
        }
      }
    }

    next();
  } catch (error) {
    // Continue without authentication
    next();
  }
}

/**
 * Token Refresh Middleware
 * Issues a new token if current token is about to expire
 */
function refreshToken(req, res, next) {
  if (!req.user) {
    return next();
  }

  const authHeader = req.headers.authorization;
  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.decode(token);

    // If token expires in less than 1 hour, issue new token
    const expiresIn = decoded.exp * 1000 - Date.now();
    const oneHour = 60 * 60 * 1000;

    if (expiresIn < oneHour && expiresIn > 0) {
      res.setHeader('X-New-Token', generateToken(req.user));
    }

    next();
  } catch (error) {
    next();
  }
}

module.exports = {
  generateToken,
  verifyToken,
  authenticate,
  optionalAuth,
  refreshToken,
  JWT_SECRET,
  JWT_EXPIRES_IN
};