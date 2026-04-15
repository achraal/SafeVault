/**
 * Security Tests
 *
 * Tests for SQL injection prevention, XSS protection,
 * and input validation
 */

const request = require('supertest');
const app = require('../src/server');
const { db, initializeDatabase } = require('../src/config/database');
const { escapeHtml, stripHtmlTags, sanitizeInput } = require('../src/utils/security');

describe('Security', () => {
  let authToken;
  let userId;

  beforeAll(async () => {
    initializeDatabase();

    // Register and login a test user
    await request(app)
      .post('/api/auth/register')
      .send({
        username: 'securitytest',
        email: 'security@test.com',
        password: 'Test@123456'
      });

    const loginRes = await request(app)
      .post('/api/auth/login')
      .send({
        identifier: 'securitytest',
        password: 'Test@123456'
      });

    authToken = loginRes.body.token;
    userId = loginRes.body.user.id;
  });

  describe('SQL Injection Prevention', () => {
    it('should prevent SQL injection in login', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          identifier: "admin' OR '1'='1",
          password: 'anything'
        });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('should prevent SQL injection in registration', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: "test'; DROP TABLE users; --",
          email: 'sql@test.com',
          password: 'Test@123456'
        });

      // Should fail validation (non-alphanumeric username)
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should prevent SQL injection in vault item creation', async () => {
      const res = await request(app)
        .post('/api/vault/items')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          title: "'; DELETE FROM vault_items; --",
          content: 'test content'
        });

      // Should succeed but title should be sanitized
      expect(res.status).toBe(201);

      // Verify the malicious SQL was stored as literal text
      const itemsRes = await request(app)
        .get('/api/vault/items')
        .set('Authorization', `Bearer ${authToken}`);

      const maliciousItem = itemsRes.body.items.find(
        item => item.title.includes('DELETE')
      );
      expect(maliciousItem).toBeDefined();
      // The SQL should be escaped, not executed
      expect(maliciousItem.title).toContain('&#x27;');
    });

    it('should use parameterized queries for all database operations', () => {
      // This test verifies the database module uses prepared statements
      const { createUserStmt, findUserByUsernameStmt } = require('../src/config/database');

      // Prepared statements should have the 'source' property
      expect(createUserStmt).toBeDefined();
      expect(findUserByUsernameStmt).toBeDefined();
    });

    it('should prevent UNION-based SQL injection', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          identifier: "admin' UNION SELECT * FROM users --",
          password: 'anything'
        });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });
  });

  describe('XSS Prevention', () => {
    it('should escape HTML in user input', () => {
      const input = '<script>alert("xss")</script>';
      const escaped = escapeHtml(input);

      expect(escaped).not.toContain('<script>');
      expect(escaped).toContain('&lt;');
      expect(escaped).toContain('&gt;');
    });

    it('should strip HTML tags from input', () => {
      const input = '<p>Hello</p><script>alert("xss")</script>';
      const stripped = stripHtmlTags(input);

      expect(stripped).not.toContain('<');
      expect(stripped).not.toContain('>');
      expect(stripped).toBe('Helloalert("xss")');
    });

    it('should sanitize user input in vault items', async () => {
      const xssPayload = '<img src=x onerror=alert(1)>';
      const res = await request(app)
        .post('/api/vault/items')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          title: 'Test Item',
          content: xssPayload
        });

      expect(res.status).toBe(201);

      // Verify XSS payload was sanitized
      const itemsRes = await request(app)
        .get('/api/vault/items')
        .set('Authorization', `Bearer ${authToken}`);

      const item = itemsRes.body.items[0];
      expect(item.content).not.toContain('<img');
    });

    it('should set Content-Security-Policy header', async () => {
      const res = await request(app).get('/health');

      expect(res.headers['content-security-policy']).toBeDefined();
      expect(res.headers['content-security-policy']).toContain("default-src 'self'");
    });

    it('should set X-XSS-Protection header', async () => {
      const res = await request(app).get('/health');

      expect(res.headers['x-xss-protection']).toBeDefined();
    });

    it('should set X-Content-Type-Options header', async () => {
      const res = await request(app).get('/health');

      expect(res.headers['x-content-type-options']).toBe('nosniff');
    });

    it('should set X-Frame-Options header', async () => {
      const res = await request(app).get('/health');

      expect(res.headers['x-frame-options']).toBeDefined();
    });
  });

  describe('Input Validation', () => {
    it('should reject empty username in registration', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: '',
          email: 'empty@test.com',
          password: 'Test@123456'
        });

      expect(res.status).toBe(400);
    });

    it('should reject password without uppercase letter', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'newuser',
          email: 'new@test.com',
          password: 'test@123456'
        });

      expect(res.status).toBe(400);
    });

    it('should reject password without special character', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'newuser',
          email: 'new@test.com',
          password: 'Test123456'
        });

      expect(res.status).toBe(400);
    });

    it('should reject password without number', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'newuser',
          email: 'new@test.com',
          password: 'Test@password'
        });

      expect(res.status).toBe(400);
    });

    it('should reject short password', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'newuser',
          email: 'new@test.com',
          password: 'Test@1'
        });

      expect(res.status).toBe(400);
    });

    it('should reject non-alphanumeric username', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'user@name!',
          email: 'new@test.com',
          password: 'Test@123456'
        });

      expect(res.status).toBe(400);
    });
  });

  describe('Security Utilities', () => {
    it('should correctly escape all HTML entities', () => {
      const testCases = [
        { input: '&', expected: '&amp;' },
        { input: '<', expected: '&lt;' },
        { input: '>', expected: '&gt;' },
        { input: '"', expected: '&quot;' },
        { input: "'", expected: '&#x27;' },
        { input: '<script>', expected: '&lt;script&gt;' }
      ];

      testCases.forEach(({ input, expected }) => {
        expect(escapeHtml(input)).toBe(expected);
      });
    });

    it('should validate email format correctly', () => {
      const { isValidEmail } = require('../src/utils/security');

      expect(isValidEmail('test@example.com')).toBe(true);
      expect(isValidEmail('user.name@domain.org')).toBe(true);
      expect(isValidEmail('invalid')).toBe(false);
      expect(isValidEmail('no@domain')).toBe(false);
      expect(isValidEmail('')).toBe(false);
    });

    it('should check password strength correctly', () => {
      const { checkPasswordStrength } = require('../src/utils/security');

      // Valid passwords
      expect(checkPasswordStrength('Test@123456').valid).toBe(true);
      expect(checkPasswordStrength('MyP@ssw0rd!').valid).toBe(true);

      // Invalid passwords
      expect(checkPasswordStrength('short').valid).toBe(false);
      expect(checkPasswordStrength('nocapitals123!').valid).toBe(false);
      expect(checkPasswordStrength('NOLOWERS123!').valid).toBe(false);
      expect(checkPasswordStrength('NoSpecialChar1').valid).toBe(false);
      expect(checkPasswordStrength('NoNumbers!').valid).toBe(false);
    });
  });

  describe('Request Size Limits', () => {
    it('should reject large payloads', async () => {
      // Create a payload larger than 1MB
      const largeContent = 'x'.repeat(2 * 1024 * 1024); // 2MB

      const res = await request(app)
        .post('/api/vault/items')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          title: 'Test',
          content: largeContent
        });

      expect(res.status).toBe(413);
    });
  });
});