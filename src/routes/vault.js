/**
 * Vault Routes
 *
 * Handles secure storage operations with RBAC:
 * - GET /vault/items - List user's items
 * - POST /vault/items - Create new item
 * - PUT /vault/items/:id - Update item (owner or admin)
 * - DELETE /vault/items/:id - Delete item (owner or admin)
 */

const express = require('express');
const router = express.Router();
const { authenticate } = require('../middleware/auth');
const { userOrAbove, adminOnly, requireOwnership } = require('../middleware/rbac');
const {
  validateVaultItem,
  validateVaultItemId,
  handleValidationErrors
} = require('../middleware/validate');
const vault = require('../models/vault');
const { getVaultItemById } = require('../config/database');

/**
 * GET /api/vault/items
 * Get all vault items for the authenticated user
 * Requires: User role or above
 */
router.get('/items', authenticate, userOrAbove, (req, res) => {
  try {
    // Admin can see all items
    if (req.user.role === 'admin') {
      const { db } = require('../config/database');
      const allItems = db.prepare('SELECT * FROM vault_items').all();
      return res.json({
        success: true,
        items: allItems
      });
    }

    // Regular users see only their items
    const items = vault.getVaultItems(req.user.id);
    res.json({
      success: true,
      items
    });
  } catch (error) {
    console.error('Error fetching vault items:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to fetch vault items'
    });
  }
});

/**
 * GET /api/vault/items/:id
 * Get a single vault item
 * Requires: Ownership or admin
 */
router.get('/items/:id', authenticate, validateVaultItemId, handleValidationErrors, (req, res) => {
  try {
    const itemId = parseInt(req.params.id, 10);
    const item = vault.getVaultItemById(itemId);

    if (!item) {
      return res.status(404).json({
        success: false,
        message: 'Item not found'
      });
    }

    // Check ownership (admin can access any)
    if (req.user.role !== 'admin' && item.user_id !== req.user.id) {
      return res.status(403).json({
        success: false,
        message: 'Access denied. You can only view your own items.'
      });
    }

    res.json({
      success: true,
      item
    });
  } catch (error) {
    console.error('Error fetching vault item:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to fetch vault item'
    });
  }
});

/**
 * POST /api/vault/items
 * Create a new vault item
 * Requires: User role or above
 */
router.post('/items', authenticate, userOrAbove, validateVaultItem, handleValidationErrors, (req, res) => {
  try {
    const { title, content } = req.body;

    const result = vault.createVaultItem(req.user.id, title, content);

    if (!result.success) {
      return res.status(400).json(result);
    }

    res.status(201).json(result);
  } catch (error) {
    console.error('Error creating vault item:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to create vault item'
    });
  }
});

/**
 * PUT /api/vault/items/:id
 * Update a vault item
 * Requires: Ownership or admin
 */
router.put('/items/:id',
  authenticate,
  validateVaultItemId,
  handleValidationErrors,
  validateVaultItem,
  handleValidationErrors,
  async (req, res) => {
    try {
      const itemId = parseInt(req.params.id, 10);
      const { title, content } = req.body;

      // Check if item exists and user has permission
      const item = vault.getVaultItemById(itemId);

      if (!item) {
        return res.status(404).json({
          success: false,
          message: 'Item not found'
        });
      }

      // Check ownership (admin can edit any)
      if (req.user.role !== 'admin' && item.user_id !== req.user.id) {
        return res.status(403).json({
          success: false,
          message: 'Access denied. You can only edit your own items.'
        });
      }

      const result = vault.updateVaultItem(itemId, req.user.id, title, content);

      if (!result.success) {
        return res.status(400).json(result);
      }

      res.json(result);
    } catch (error) {
      console.error('Error updating vault item:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to update vault item'
      });
    }
  }
);

/**
 * DELETE /api/vault/items/:id
 * Delete a vault item
 * Requires: Ownership or admin
 */
router.delete('/items/:id', authenticate, validateVaultItemId, handleValidationErrors, (req, res) => {
  try {
    const itemId = parseInt(req.params.id, 10);

    // Check if item exists
    const item = vault.getVaultItemById(itemId);

    if (!item) {
      return res.status(404).json({
        success: false,
        message: 'Item not found'
      });
    }

    // Check ownership (admin can delete any)
    if (req.user.role !== 'admin' && item.user_id !== req.user.id) {
      return res.status(403).json({
        success: false,
        message: 'Access denied. You can only delete your own items.'
      });
    }

    const result = vault.deleteVaultItem(itemId, req.user.id, req.user.role === 'admin');

    if (!result.success) {
      return res.status(400).json(result);
    }

    res.json(result);
  } catch (error) {
    console.error('Error deleting vault item:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to delete vault item'
    });
  }
});

/**
 * POST /api/vault/test-sql-injection
 * Educational endpoint demonstrating SQL injection prevention
 * This endpoint intentionally shows the difference between vulnerable and secure code
 */
router.post('/test-sql-injection', (req, res) => {
  const { username } = req.body;

  // This endpoint is for demonstration only
  res.json({
    success: true,
    message: 'SQL Injection Prevention Demonstration',
    vulnerable_code: `db.exec("SELECT * FROM users WHERE username = '" + username + "'")`,
    secure_code: `db.prepare('SELECT * FROM users WHERE username = ?').get(username)`,
    explanation: 'The secure code uses parameterized queries, treating user input as data rather than executable code.'
  });
});

module.exports = router;