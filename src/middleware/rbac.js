/**
 * Role-Based Access Control (RBAC) Middleware
 *
 * This middleware implements role-based authorization:
 * - Admin: Full access to all resources
 * - User: Read/write access to own resources
 * - Guest: Read-only access to public resources
 *
 * SECURITY: All sensitive operations must check user permissions
 */

/**
 * Role definitions with their permissions
 */
const ROLES = {
  admin: {
    name: 'admin',
    permissions: [
      'read:all',       // Can read all resources
      'write:all',      // Can write to all resources
      'delete:all',     // Can delete any resource
      'manage:users',   // Can manage users
      'manage:vault'    // Can manage all vault items
    ]
  },
  user: {
    name: 'user',
    permissions: [
      'read:own',       // Can read own resources
      'write:own',      // Can write to own resources
      'delete:own',     // Can delete own resources
      'read:vault',     // Can read vault items
      'write:vault'     // Can create vault items
    ]
  },
  guest: {
    name: 'guest',
    permissions: [
      'read:public'     // Can read public resources only
    ]
  }
};

/**
 * Checks if a user has a specific permission
 * @param {string} role - User role
 * @param {string} permission - Permission to check
 * @returns {boolean} - True if user has permission
 */
function hasPermission(role, permission) {
  const roleConfig = ROLES[role];
  if (!roleConfig) return false;

  return roleConfig.permissions.includes(permission);
}

/**
 * Checks if user has any of the specified permissions
 * @param {string} role - User role
 * @param {string[]} permissions - Permissions to check
 * @returns {boolean} - True if user has any permission
 */
function hasAnyPermission(role, permissions) {
  const roleConfig = ROLES[role];
  if (!roleConfig) return false;

  return permissions.some(p => roleConfig.permissions.includes(p));
}

/**
 * Middleware factory to require specific roles
 * @param {string[]} allowedRoles - Array of allowed roles
 * @returns {function} - Express middleware
 */
function requireRoles(allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required'
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        message: 'Access denied. Insufficient permissions.'
      });
    }

    next();
  };
}

/**
 * Middleware to require specific permission
 * @param {string} permission - Required permission
 * @returns {function} - Express middleware
 */
function requirePermission(permission) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required'
      });
    }

    if (!hasPermission(req.user.role, permission)) {
      return res.status(403).json({
        success: false,
        message: 'Access denied. Insufficient permissions.'
      });
    }

    next();
  };
}

/**
 * Middleware to check ownership for user-specific operations
 * Admin can access any resource, others only their own
 * @param {function} getResourceOwnerId - Function to extract owner ID from request
 * @returns {function} - Express middleware
 */
function requireOwnership(getResourceOwnerId) {
  return async (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required'
      });
    }

    // Admins can access any resource
    if (req.user.role === 'admin') {
      return next();
    }

    try {
      const ownerId = await getResourceOwnerId(req);

      if (!ownerId || ownerId !== req.user.id) {
        return res.status(403).json({
          success: false,
          message: 'Access denied. You can only access your own resources.'
        });
      }

      next();
    } catch (error) {
      return res.status(500).json({
        success: false,
        message: 'Error checking resource ownership'
      });
    }
  };
}

/**
 * Admin-only middleware shortcut
 */
const adminOnly = requireRoles(['admin']);

/**
 * User+ middleware (user or admin)
 */
const userOrAbove = requireRoles(['user', 'admin']);

/**
 * Guest+ middleware (any authenticated user)
 */
const authenticatedOnly = requireRoles(['guest', 'user', 'admin']);

/**
 * RBAC Configuration getter
 */
function getRoleConfig(role) {
  return ROLES[role] || null;
}

/**
 * Get all role names
 */
function getAllRoles() {
  return Object.keys(ROLES);
}

module.exports = {
  ROLES,
  hasPermission,
  hasAnyPermission,
  requireRoles,
  requirePermission,
  requireOwnership,
  adminOnly,
  userOrAbove,
  authenticatedOnly,
  getRoleConfig,
  getAllRoles
};