/**
 * SafeVault - Secure Web Application Server
 *
 * This server demonstrates secure coding practices:
 * - Input validation and sanitization
 * - SQL injection prevention via parameterized queries
 * - XSS prevention
 * - JWT-based authentication
 * - Role-based access control (RBAC)
 * - Security headers with Helmet
 *
 * Run: npm start
 * Test: npm test
 */

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const path = require('path');

// Import routes
const authRoutes = require('./routes/auth');
const vaultRoutes = require('./routes/vault');

// Import middleware
const { xssProtection, validateContentType, requestSizeLimit } = require('./middleware/validate');

// Create Express app
const app = express();

// Trust proxy (for reverse proxy deployments)
app.set('trust proxy', 1);

// ============================================================================
// SECURITY MIDDLEWARE
// ============================================================================

// Helmet provides security headers:
// - Content-Security-Policy
// - X-Content-Type-Options: nosniff
// - X-Frame-Options: DENY
// - X-XSS-Protection
// - Strict-Transport-Security (HSTS)
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      mediaSrc: ["'self'"],
      frameSrc: ["'none'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));

// CORS configuration
app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

// Request size limit
app.use(requestSizeLimit('1mb'));

// Content type validation
app.use(validateContentType);

// Parse JSON bodies
app.use(express.json({ limit: '1mb' }));

// XSS Protection middleware
app.use(xssProtection);

// ============================================================================
// ROUTES
// ============================================================================

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    version: '1.0.0'
  });
});

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/vault', vaultRoutes);

// API documentation endpoint
app.get('/api', (req, res) => {
  res.json({
    name: 'SafeVault API',
    version: '1.0.0',
    endpoints: {
      auth: {
        'POST /api/auth/register': 'Register a new user',
        'POST /api/auth/login': 'Login and get JWT token',
        'GET /api/auth/me': 'Get current user info (requires auth)'
      },
      vault: {
        'GET /api/vault/items': 'Get all vault items (requires auth)',
        'GET /api/vault/items/:id': 'Get single vault item (requires auth)',
        'POST /api/vault/items': 'Create vault item (requires auth)',
        'PUT /api/vault/items/:id': 'Update vault item (requires auth + ownership)',
        'DELETE /api/vault/items/:id': 'Delete vault item (requires auth + ownership)'
      }
    },
    roles: {
      admin: 'Full access to all resources',
      user: 'Read/write access to own resources',
      guest: 'Read-only access to public resources'
    }
  });
});

// ============================================================================
// ERROR HANDLING
// ============================================================================

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: 'Endpoint not found'
  });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);

  // Don't leak error details in production
  const message = process.env.NODE_ENV === 'production'
    ? 'Internal server error'
    : err.message;

  res.status(err.status || 500).json({
    success: false,
    message
  });
});

// ============================================================================
// START SERVER
// ============================================================================

const PORT = process.env.PORT || 3000;

// Ensure data directory exists
const fs = require('fs');
const dataDir = path.join(__dirname, '..', 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

// Start server
app.listen(PORT, () => {
  console.log(`
╔═══════════════════════════════════════════════════════════╗
║                    SafeVault Server                       ║
║                    Running on port ${PORT}                   ║
╠═══════════════════════════════════════════════════════════╣
║  Security Features:                                        ║
║  ✓ SQL Injection Prevention (Parameterized Queries)       ║
║  ✓ XSS Protection (Input Sanitization + Helmet)           ║
║  ✓ JWT Authentication                                     ║
║  ✓ Role-Based Access Control                              ║
║  ✓ Security Headers (CSP, HSTS, X-Frame-Options)          ║
╚═══════════════════════════════════════════════════════════╝
  `);
  console.log(`API Documentation: http://localhost:${PORT}/api`);
  console.log(`Health Check: http://localhost:${PORT}/health`);
});

module.exports = app; // For testing