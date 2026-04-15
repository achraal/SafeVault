/**
 * RBAC (Role-Based Access Control) Tests
 *
 * Tests for authorization and permission checks
 */

const request = require('supertest');
const app = require('../src/server');
const { initializeDatabase } = require('../src/config/database');
const { generateToken } = require('../src/middleware/auth');

describe('Role-Based Access Control', () => {
  let adminToken;
  let userToken;
  let guestToken;
  let adminId;
  let userId;
  let guestId;

  beforeAll(async () => {
    initializeDatabase();

    // Create admin user
    const adminRes = await request(app)
      .post('/api/auth/register')
      .send({
        username: 'adminuser',
        email: 'admin@test.com',
        password: 'Admin@123456',
        role: 'admin'
      });
    adminId = adminRes.body.user.id;

    const adminLogin = await request(app)
      .post('/api/auth/login')
      .send({
        identifier: 'adminuser',
        password: 'Admin@123456'
      });
    adminToken = adminLogin.body.token;

    // Create regular user
    const userRes = await request(app)
      .post('/api/auth/register')
      .send({
        username: 'regularuser',
        email: 'user@test.com',
        password: 'User@123456'
      });
    userId = userRes.body.user.id;

    const userLogin = await request(app)
      .post('/api/auth/login')
      .send({
        identifier: 'regularuser',
        password: 'User@123456'
      });
    userToken = userLogin.body.token;

    // Create guest user
    const guestRes = await request(app)
      .post('/api/auth/register')
      .send({
        username: 'guestuser',
        email: 'guest@test.com',
        password: 'Guest@123456',
        role: 'guest'
      });
    guestId = guestRes.body.user.id;

    const guestLogin = await request(app)
      .post('/api/auth/login')
      .send({
        identifier: 'guestuser',
        password: 'Guest@123456'
      });
    guestToken = guestLogin.body.token;
  });

  describe('Vault Item Access', () => {
    let userItemId;
    let adminItemId;

    beforeEach(async () => {
      // Create items for each user
      const userItem = await request(app)
        .post('/api/vault/items')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          title: 'User Item',
          content: 'User secret data'
        });
      userItemId = userItem.body.itemId;

      const adminItem = await request(app)
        .post('/api/vault/items')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          title: 'Admin Item',
          content: 'Admin secret data'
        });
      adminItemId = adminItem.body.itemId;
    });

    describe('User Role Permissions', () => {
      it('should allow users to view their own items', async () => {
        const res = await request(app)
          .get('/api/vault/items')
          .set('Authorization', `Bearer ${userToken}`);

        expect(res.status).toBe(200);
        expect(res.body.items).toBeDefined();
      });

      it('should allow users to create items', async () => {
        const res = await request(app)
          .post('/api/vault/items')
          .set('Authorization', `Bearer ${userToken}`)
          .send({
            title: 'New Item',
            content: 'New content'
          });

        expect(res.status).toBe(201);
        expect(res.body.success).toBe(true);
      });

      it('should allow users to update their own items', async () => {
        const res = await request(app)
          .put(`/api/vault/items/${userItemId}`)
          .set('Authorization', `Bearer ${userToken}`)
          .send({
            title: 'Updated Item',
            content: 'Updated content'
          });

        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
      });

      it('should prevent users from updating others items', async () => {
        const res = await request(app)
          .put(`/api/vault/items/${adminItemId}`)
          .set('Authorization', `Bearer ${userToken}`)
          .send({
            title: 'Hacked Item',
            content: 'Hacked content'
          });

        expect(res.status).toBe(403);
        expect(res.body.success).toBe(false);
      });

      it('should allow users to delete their own items', async () => {
        const res = await request(app)
          .delete(`/api/vault/items/${userItemId}`)
          .set('Authorization', `Bearer ${userToken}`);

        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
      });

      it('should prevent users from deleting others items', async () => {
        const res = await request(app)
          .delete(`/api/vault/items/${adminItemId}`)
          .set('Authorization', `Bearer ${userToken}`);

        expect(res.status).toBe(403);
        expect(res.body.success).toBe(false);
      });
    });

    describe('Admin Role Permissions', () => {
      it('should allow admin to view all items', async () => {
        const res = await request(app)
          .get('/api/vault/items')
          .set('Authorization', `Bearer ${adminToken}`);

        expect(res.status).toBe(200);
        expect(res.body.items).toBeDefined();
      });

      it('should allow admin to update any item', async () => {
        const res = await request(app)
          .put(`/api/vault/items/${userItemId}`)
          .set('Authorization', `Bearer ${adminToken}`)
          .send({
            title: 'Admin Updated',
            content: 'Admin changed this'
          });

        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
      });

      it('should allow admin to delete any item', async () => {
        const res = await request(app)
          .delete(`/api/vault/items/${userItemId}`)
          .set('Authorization', `Bearer ${adminToken}`);

        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
      });
    });

    describe('Guest Role Permissions', () => {
      it('should prevent guests from creating items', async () => {
        const res = await request(app)
          .post('/api/vault/items')
          .set('Authorization', `Bearer ${guestToken}`)
          .send({
            title: 'Guest Item',
            content: 'Guest content'
          });

        expect(res.status).toBe(403);
        expect(res.body.success).toBe(false);
      });

      it('should prevent guests from viewing items', async () => {
        const res = await request(app)
          .get('/api/vault/items')
          .set('Authorization', `Bearer ${guestToken}`);

        expect(res.status).toBe(403);
      });
    });
  });

  describe('Unauthenticated Access', () => {
    it('should prevent unauthenticated access to vault', async () => {
      const res = await request(app)
        .get('/api/vault/items');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toContain('No token');
    });

    it('should prevent unauthenticated item creation', async () => {
      const res = await request(app)
        .post('/api/vault/items')
        .send({
          title: 'Unauthorized Item',
          content: 'Should not work'
        });

      expect(res.status).toBe(401);
    });

    it('should allow access to public endpoints', async () => {
      const res = await request(app).get('/health');
      expect(res.status).toBe(200);

      const apiRes = await request(app).get('/api');
      expect(apiRes.status).toBe(200);
    });
  });

  describe('Role Assignment', () => {
    it('should assign user role by default', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'defaultrole',
          email: 'default@test.com',
          password: 'Test@123456'
        });

      expect(res.status).toBe(201);
      expect(res.body.user.role).toBe('user');
    });

    it('should allow specifying role during registration', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'customrole',
          email: 'custom@test.com',
          password: 'Test@123456',
          role: 'guest'
        });

      expect(res.status).toBe(201);
      expect(res.body.user.role).toBe('guest');
    });

    it('should reject invalid roles', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'invalidrole',
          email: 'invalid@test.com',
          password: 'Test@123456',
          role: 'superadmin'
        });

      expect(res.status).toBe(400);
    });
  });

  describe('RBAC Middleware', () => {
    const { hasPermission, requireRoles, ROLES } = require('../src/middleware/rbac');

    it('should correctly identify admin permissions', () => {
      expect(hasPermission('admin', 'read:all')).toBe(true);
      expect(hasPermission('admin', 'delete:all')).toBe(true);
      expect(hasPermission('admin', 'manage:users')).toBe(true);
    });

    it('should correctly identify user permissions', () => {
      expect(hasPermission('user', 'read:own')).toBe(true);
      expect(hasPermission('user', 'write:own')).toBe(true);
      expect(hasPermission('user', 'delete:all')).toBe(false);
    });

    it('should correctly identify guest permissions', () => {
      expect(hasPermission('guest', 'read:public')).toBe(true);
      expect(hasPermission('guest', 'write:own')).toBe(false);
    });

    it('should return false for invalid roles', () => {
      expect(hasPermission('invalid', 'read:own')).toBe(false);
    });

    it('should have correct role definitions', () => {
      expect(ROLES.admin).toBeDefined();
      expect(ROLES.user).toBeDefined();
      expect(ROLES.guest).toBeDefined();
      expect(ROLES.admin.permissions.length).toBeGreaterThan(ROLES.user.permissions.length);
    });
  });
});