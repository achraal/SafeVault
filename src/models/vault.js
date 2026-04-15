/**
 * Vault Model - Secure Implementation
 *
 * This module handles vault item operations with proper
 * security checks and parameterized queries.
 */

const {
  createVaultItemStmt,
  getVaultItemsByUserStmt,
  getVaultItemByIdStmt,
  updateVaultItemStmt,
  deleteVaultItemStmt
} = require('../config/database');
const { sanitizeInput } = require('../utils/security');

/**
 * Creates a new vault item
 * @param {number} userId - User ID
 * @param {string} title - Item title
 * @param {string} content - Item content
 * @returns {object} - Result object
 */
function createVaultItem(userId, title, content) {
  try {
    // Sanitize inputs
    const sanitizedTitle = sanitizeInput(title);
    const sanitizedContent = sanitizeInput(content);

    // SECURE: Parameterized query
    const result = createVaultItemStmt.run(userId, sanitizedTitle, sanitizedContent);

    return {
      success: true,
      message: 'Vault item created successfully',
      itemId: result.lastInsertRowid
    };
  } catch (error) {
    console.error('Error creating vault item:', error);
    return { success: false, message: 'Failed to create vault item' };
  }
}

/**
 * Gets all vault items for a user
 * @param {number} userId - User ID
 * @returns {array} - Array of vault items
 */
function getVaultItems(userId) {
  try {
    // SECURE: Parameterized query
    return getVaultItemsByUserStmt.all(userId);
  } catch (error) {
    console.error('Error getting vault items:', error);
    return [];
  }
}

/**
 * Gets a single vault item by ID
 * @param {number} itemId - Item ID
 * @returns {object|null} - Vault item or null
 */
function getVaultItemById(itemId) {
  try {
    // SECURE: Parameterized query
    return getVaultItemByIdStmt.get(itemId);
  } catch (error) {
    console.error('Error getting vault item:', error);
    return null;
  }
}

/**
 * Updates a vault item
 * @param {number} itemId - Item ID
 * @param {number} userId - User ID (for ownership verification)
 * @param {string} title - New title
 * @param {string} content - New content
 * @returns {object} - Result object
 */
function updateVaultItem(itemId, userId, title, content) {
  try {
    // Sanitize inputs
    const sanitizedTitle = sanitizeInput(title);
    const sanitizedContent = sanitizeInput(content);

    // SECURE: Parameterized query with user ID check
    const result = updateVaultItemStmt.run(sanitizedTitle, sanitizedContent, itemId, userId);

    if (result.changes === 0) {
      return { success: false, message: 'Item not found or you do not have permission' };
    }

    return { success: true, message: 'Vault item updated successfully' };
  } catch (error) {
    console.error('Error updating vault item:', error);
    return { success: false, message: 'Failed to update vault item' };
  }
}

/**
 * Deletes a vault item
 * @param {number} itemId - Item ID
 * @param {number} userId - User ID (for ownership verification)
 * @param {boolean} isAdmin - Whether user is admin
 * @returns {object} - Result object
 */
function deleteVaultItem(itemId, userId, isAdmin = false) {
  try {
    if (isAdmin) {
      // Admin can delete any item - SECURE: Parameterized query
      const result = deleteVaultItemStmt.run(itemId);
      if (result.changes === 0) {
        return { success: false, message: 'Item not found' };
      }
      return { success: true, message: 'Vault item deleted successfully' };
    }

    // Non-admin must verify ownership
    const item = getVaultItemById(itemId);
    if (!item || item.user_id !== userId) {
      return { success: false, message: 'Item not found or you do not have permission' };
    }

    // SECURE: Parameterized query
    const result = deleteVaultItemStmt.run(itemId);
    return { success: true, message: 'Vault item deleted successfully' };
  } catch (error) {
    console.error('Error deleting vault item:', error);
    return { success: false, message: 'Failed to delete vault item' };
  }
}

module.exports = {
  createVaultItem,
  getVaultItems,
  getVaultItemById,
  updateVaultItem,
  deleteVaultItem
};