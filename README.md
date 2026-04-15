# SafeVault - Secure Web Application

A comprehensive Node.js/Express application demonstrating secure coding practices including input validation, SQL injection prevention, authentication, and role-based access control (RBAC).

## Features

- **SQL Injection Prevention**: All database queries use parameterized queries
- **XSS Protection**: Input sanitization and Content Security Policy headers
- **JWT Authentication**: Secure token-based authentication with bcrypt password hashing
- **Role-Based Access Control**: Admin, User, and Guest roles with permission-based access
- **Input Validation**: Comprehensive validation using express-validator
- **Security Headers**: Helmet middleware for security headers

## Project Structure

```
safevault/
├── src/
│   ├── server.js           # Main Express server
│   ├── config/
│   │   └── database.js     # Database configuration with prepared statements
│   ├── middleware/
│   │   ├── auth.js         # JWT authentication middleware
│   │   ├── rbac.js         # Role-based access control
│   │   └── validate.js     # Input validation middleware
│   ├── models/
│   │   ├── user.js         # User model with secure operations
│   │   └── vault.js        # Vault item model
│   ├── routes/
│   │   ├── auth.js         # Authentication routes
│   │   └── vault.js        # Protected vault routes
│   └── utils/
│       └── security.js     # Security utilities
├── tests/
│   ├── auth.test.js        # Authentication tests
│   ├── security.test.js    # Security tests (SQL injection, XSS)
│   └── rbac.test.js        # Authorization tests
├── package.json
├── README.md
└── SECURITY_SUMMARY.md     # Detailed security analysis
```

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/safevault.git
cd safevault

# Install dependencies
npm install

# Run the server
npm start

# Run tests
npm test
```

## API Endpoints

### Authentication

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | /api/auth/register | Register new user | No |
| POST | /api/auth/login | Login and get JWT token | No |
| GET | /api/auth/me | Get current user info | Yes |

### Vault

| Method | Endpoint | Description | Role Required |
|--------|----------|-------------|----------------|
| GET | /api/vault/items | Get all vault items | User+ |
| GET | /api/vault/items/:id | Get single item | Owner/Admin |
| POST | /api/vault/items | Create vault item | User+ |
| PUT | /api/vault/items/:id | Update vault item | Owner/Admin |
| DELETE | /api/vault/items/:id | Delete vault item | Owner/Admin |

## User Roles

| Role | Permissions |
|------|--------------|
| Admin | Full access to all resources, can manage users |
| User | Read/write access to own resources |
| Guest | Read-only access to public resources |

## Security Features

### SQL Injection Prevention

All database operations use parameterized queries:

```javascript
// Secure - Parameterized Query
const stmt = db.prepare('SELECT * FROM users WHERE username = ?');
stmt.get(username);

// NEVER: String concatenation
// db.exec(`SELECT * FROM users WHERE username = '${username}'`)
```

### XSS Prevention

All user inputs are sanitized:

```javascript
function sanitizeInput(input) {
  return escapeHtml(input.trim());
}
```

Content Security Policy headers are set via Helmet:

```javascript
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"]
    }
  }
}));
```

### Password Security

- Passwords are hashed with bcrypt (12 salt rounds)
- Password strength requirements enforced
- Minimum 8 characters with uppercase, lowercase, number, and special character

### JWT Authentication

- Tokens expire after 24 hours
- Tokens are verified on each protected request
- Invalid tokens are rejected with 401 status

## Testing

Run the test suite:

```bash
npm test
```

Tests cover:

- **Authentication**: Registration, login, token verification
- **Security**: SQL injection, XSS, input validation
- **RBAC**: Role-based access control, ownership verification

## Environment Variables

Create a `.env` file:

```
JWT_SECRET=your-secret-key-here
PORT=3000
NODE_ENV=development
CORS_ORIGIN=*
```

## Dependencies

### Production

- `express` - Web framework
- `bcryptjs` - Password hashing
- `jsonwebtoken` - JWT authentication
- `express-validator` - Input validation
- `better-sqlite3` - SQLite database
- `helmet` - Security headers
- `cors` - CORS protection

### Development

- `jest` - Test framework
- `supertest` - HTTP testing

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

## License

MIT License