# Suspect Core (`@suspectjs/core`)

[![npm version](https://img.shields.io/npm/v/@suspectjs/core.svg)](https://www.npmjs.com/package/@suspectjs/core)
[![npm downloads](https://img.shields.io/npm/dm/@suspectjs/core.svg)](https://www.npmjs.com/package/@suspectjs/core)

**Suspect Core** is the framework-independent core authentication engine for **Suspect** — an open-source authentication system for Node.js developers, focused on simplicity, modularity, and clear separation between authentication logic and your application's storage layer.

## Features

- **Password hashing and verification** using Argon2id (`argon2`)
- **User input validation** for email format, email normalization (trim + lowercase), and minimum password length
- **Registration payload preparation** returning normalized email and hashed password without exposing plain passwords
- **Login verification** with credential checks and JWT access token issuance
- **Stateless JWT access tokens** signed and verified with `HS256` (`jose`)
- **Structured authentication errors** via `AuthError` with machine-readable error codes and HTTP status codes
- **Pure ES Modules (`ESM`)** with zero framework lock-in and no database coupling

## Current Project Status & Limitations

`@suspectjs/core` is currently at **v0.1.0** and provides foundational authentication primitives. Before adopting it, note the following scope and limitations:

- **No database integration:** Suspect Core does **not** connect to a database, manage database adapters, or save/fetch users automatically. Your application is responsible for persisting registration output and retrieving user records for login.
- **Email and password only:** `validateUser` and `registerUser` currently accept and return only `email` and `password` (`{ email, passwordHash }` from `registerUser`). Application-specific fields such as `name`, `username`, `phone`, or profile metadata must be validated and stored separately by your application.
- **Access tokens only:** Only short-lived `HS256` JWT access tokens are included in this release. Refresh tokens, session revocation/blacklists, email verification, password reset flows, OAuth, and MFA are not implemented yet.
- **ES Modules only:** The package sets `"type": "module"` and exports ESM only (`./src/index.js`).

## Installation

```bash
npm install @suspectjs/core
```

> **Note:** `@suspectjs/core` uses native `argon2` bindings and ES Modules in Node.js. Ensure your project supports ES Modules (for example, `"type": "module"` in `package.json` or `.mjs` files).

## Quick Start

The example below shows the complete end-to-end flow: registering a user, saving them in your own store, logging in, and verifying the returned access token.

```js
import {
  registerUser,
  loginUser,
  verifyAccessToken,
} from "@suspectjs/core";

const secret = process.env.JWT_SECRET;

// Example in-memory store (replace with your own database)
const users = new Map();

// 1. Validate input and hash the password
const registrationData = await registerUser({
  email: "  Alice@Example.com ",
  password: "correct-horse-battery-staple",
});

// 2. Save the user in your database and assign a unique ID
const savedUser = {
  id: "user-123",
  email: registrationData.email, // "alice@example.com"
  passwordHash: registrationData.passwordHash,
  name: "Alice", // App-specific fields are managed by your application
};
users.set(savedUser.email, savedUser);

// 3. Fetch the user from your database and log them in
const existingUser = users.get("alice@example.com");
const loginResult = await loginUser({
  user: existingUser,
  password: "correct-horse-battery-staple",
  secret,
});

console.log(loginResult);
// {
//   userId: "user-123",
//   accessToken: "eyJhbGciOiJIUzI1NiJ9...",
//   tokenType: "Bearer",
//   expiresIn: "15m"
// }

// 4. Verify the access token on protected requests
const payload = await verifyAccessToken(loginResult.accessToken, secret);
console.log(payload);
// {
//   userId: "user-123",
//   issuedAt: 1700000000,
//   expiresAt: 1700000900
// }
```

## Usage Examples

### Registration

`registerUser` validates `email` and `password`, normalizes the email (`trim().toLowerCase()`), and hashes the password with Argon2id. It does **not** store the user or handle profile fields—you merge and save those in your own database.

```js
import { registerUser } from "@suspectjs/core";

async function handleSignup(reqBody, db) {
  // Suspect Core validates and hashes email + password only
  const { email, passwordHash } = await registerUser({
    email: reqBody.email,
    password: reqBody.password,
  });

  // Your application manages profile fields and database persistence
  const createdUser = await db.users.create({
    data: {
      email,
      passwordHash,
      name: reqBody.name,
      username: reqBody.username,
    },
  });

  return {
    id: createdUser.id,
    email: createdUser.email,
    name: createdUser.name,
  };
}
```

### Login

Before calling `loginUser`, your application must look up the user record from its database and pass an object containing at least `id` and `passwordHash`.

```js
import { loginUser } from "@suspectjs/core";

async function handleLogin(reqBody, db) {
  const normalizedEmail = reqBody.email?.trim().toLowerCase();

  // Fetch the user from your own database
  const user = await db.users.findUnique({
    where: { email: normalizedEmail },
  });

  // If `user` is null/missing id/passwordHash, loginUser throws AuthError (401)
  const session = await loginUser({
    user,
    password: reqBody.password,
    secret: process.env.JWT_SECRET,
    expiresIn: "15m",
  });

  return session;
}
```

### Password Hashing and Verification

Use `hashPassword` and `verifyPassword` directly if you need custom registration, password-change, or credential-check flows.

```js
import { hashPassword, verifyPassword } from "@suspectjs/core";

const passwordHash = await hashPassword("my-secret-password");

const isMatch = await verifyPassword("my-secret-password", passwordHash); // true
const isWrong = await verifyPassword("wrong-password", passwordHash); // false
```

### Access Token Creation and Verification

Create and verify `HS256` JWTs backed by `jose`. The signing secret must be a string of at least 32 characters.

```js
import { createAccessToken, verifyAccessToken } from "@suspectjs/core";

const secret = process.env.JWT_SECRET;

// Create a token (default expiresIn is "15m")
const token = await createAccessToken("user-123", secret, "1h");

// Verify a token
const claims = await verifyAccessToken(token, secret);
// { userId: "user-123", issuedAt: ..., expiresAt: ... }
```

### Handling `AuthError`

Validation, login, and token verification errors throw an `AuthError` instance with `message`, `code`, and `statusCode` properties so you can map them directly to HTTP responses.

```js
import { registerUser, AuthError } from "@suspectjs/core";

try {
  await registerUser({
    email: "not-an-email",
    password: "123",
  });
} catch (error) {
  if (error instanceof AuthError) {
    console.error({
      name: error.name, // "AuthError"
      code: error.code, // e.g. "INVALID_EMAIL"
      statusCode: error.statusCode, // e.g. 400
      message: error.message, // "Invalid email address"
    });
  } else {
    // Handle unexpected or configuration errors (e.g., invalid JWT_SECRET)
    throw error;
  }
}
```

## API Reference

All public symbols are exported from `@suspectjs/core`.

### Summary

| Export | Kind | Description |
| --- | --- | --- |
| `validateUser` | Function | Validates and normalizes `email` and validates `password` |
| `registerUser` | Async Function | Validates registration credentials and hashes the password |
| `loginUser` | Async Function | Verifies user credentials and issues a JWT access token |
| `hashPassword` | Async Function | Hashes a plain-text password using Argon2id |
| `verifyPassword` | Async Function | Verifies a plain-text password against an Argon2 hash |
| `createAccessToken` | Async Function | Signs an `HS256` JWT access token |
| `verifyAccessToken` | Async Function | Verifies an `HS256` JWT access token and extracts claims |
| `AuthError` | Class (`Error`) | Structured authentication error with `code` and `statusCode` |

---

### `validateUser({ email, password } = {})`

Synchronously validates and normalizes user registration credentials.

- **Parameters:**
  - `email` (`string`): Must be a non-empty string matching `/^[^\s@]+@[^\s@]+\.[^\s@]+$/` after trimming. Normalized with `.trim().toLowerCase()`.
  - `password` (`string`): Must be a non-empty string of at least 8 characters.
- **Returns:** `{ email: string, password: string }`
- **Throws:** `AuthError` with status `400`:
  - `EMAIL_REQUIRED` — `email` is missing, not a string, or blank
  - `INVALID_EMAIL` — `email` does not match the email format check
  - `PASSWORD_REQUIRED` — `password` is missing, not a string, or empty
  - `PASSWORD_TOO_SHORT` — `password` is shorter than 8 characters

---

### `registerUser({ email, password } = {})`

Validates user credentials using `validateUser` and hashes the password using `hashPassword`.

- **Parameters:**
  - `email` (`string`)
  - `password` (`string`)
- **Returns:** `Promise<{ email: string, passwordHash: string }>`
- **Throws:** `AuthError` (from `validateUser`) or `Error` (from `hashPassword`).

---

### `loginUser({ user, password, secret, expiresIn = "15m" } = {})`

Verifies a user's password against their stored `passwordHash` and issues a signed JWT access token.

- **Parameters:**
  - `user` (`{ id: string | number, passwordHash: string }`): User record fetched from your database.
  - `password` (`string`): Plain-text password submitted by the user.
  - `secret` (`string`): Signing secret passed to `createAccessToken` (must be at least 32 characters).
  - `expiresIn` (`string | number`, optional): Token expiration accepted by `jose` (defaults to `"15m"`).
- **Returns:** `Promise<{ userId: string | number, accessToken: string, tokenType: "Bearer", expiresIn: string | number }>`
- **Throws:**
  - `AuthError` (`INVALID_CREDENTIALS`, status `401`) if `user`, `user.id`, or `user.passwordHash` is missing, `password` is not a non-empty string, or password verification fails.
  - `Error` if `createAccessToken` rejects due to a missing or invalid `secret`.

---

### `hashPassword(password)`

Hashes a password using `argon2.hash` with `argon2.argon2id`.

- **Parameters:**
  - `password` (`string`): Non-empty string.
- **Returns:** `Promise<string>` — The Argon2id encoded hash string.
- **Throws:** `Error("Password must be a non-empty string")` if `password` is not a non-empty string.

---

### `verifyPassword(password, hash)`

Verifies a plain-text password against an Argon2 hash using `argon2.verify`.

- **Parameters:**
  - `password` (`string`)
  - `hash` (`string`)
- **Returns:** `Promise<boolean>` — Returns `true` if the password matches; returns `false` if inputs are not strings, the password does not match, or verification fails.

---

### `createAccessToken(userId, secret, expiresIn = "15m")`

Creates a signed `HS256` JWT with `sub` set to `String(userId)`, `iat`, and `exp`.

- **Parameters:**
  - `userId` (`string | number`): Truthy user identifier stored as the JWT `sub` claim (`String(userId)`).
  - `secret` (`string`): Signing secret of at least 32 characters.
  - `expiresIn` (`string | number`, optional): Expiration duration passed to `jose`'s `.setExpirationTime()` (defaults to `"15m"`).
- **Returns:** `Promise<string>` — Compact JWT string.
- **Throws:** `Error` if `userId` is falsy, `secret` is missing, or `secret` is not a string of at least 32 characters.

---

### `verifyAccessToken(token, secret)`

Verifies a JWT using `HS256` and returns extracted claims.

- **Parameters:**
  - `token` (`string`): Compact JWT string.
  - `secret` (`string`): Signing secret used to create the token (at least 32 characters).
- **Returns:** `Promise<{ userId: string | undefined, issuedAt: number | undefined, expiresAt: number | undefined }>` (mapped from `payload.sub`, `payload.iat`, and `payload.exp`).
- **Throws:** `AuthError("Invalid or expired access token", "INVALID_TOKEN", 401)` on invalid, expired, or mis-signed tokens (or if `secret` fails validation).

---

### `AuthError`

Custom error class extending `Error`.

```js
new AuthError(message, code, statusCode = 401)
```

- `error.name`: `"AuthError"`
- `error.message`: Human-readable error description
- `error.code`: Machine-readable error code string (e.g., `"INVALID_CREDENTIALS"`)
- `error.statusCode`: HTTP status code number (defaults to `401`)

## Security Notes

- **Protect your JWT secret:** Store `JWT_SECRET` in environment variables (e.g., `process.env.JWT_SECRET`) or a secrets manager, using a strong, high-entropy secret of at least 32 characters in production.
- **Never expose secrets or tokens:** Do not commit secrets to source control, and avoid logging JWT secrets, signing keys, or raw access tokens in application logs.
- **Never store plaintext passwords:** Always hash passwords with `registerUser` or `hashPassword` (Argon2id) before persisting user records, and never store or return plaintext passwords.
- **Always use HTTPS:** Transmit passwords and Bearer access tokens only over TLS/HTTPS in production.
- **Avoid leaking account existence:** `loginUser` intentionally throws the same `INVALID_CREDENTIALS` error (`401`) whether the user is not found (`user` is `null`) or the password is incorrect. Keep this behavior in your route handlers.
- **Rate limiting and account protection:** Suspect Core does not include rate limiting, brute-force lockouts, or CSRF protection. Implement rate limiting on login and registration endpoints in your application or API gateway.
- **No built-in token revocation:** `HS256` access tokens are stateless and remain valid until `exp` unless you implement revocation or short expiration windows in your application.

## Contributing

Contributions are welcome! To work on `@suspectjs/core` locally:

1. Clone the repository:
   ```bash
   git clone https://github.com/Panay5423/Suspect.git
   cd Suspect
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the test suite:
   ```bash
   npm run test:run
   ```
   (Or run `npm test` for Vitest watch mode.)

Please open an issue at [GitHub Issues](https://github.com/Panay5423/Suspect/issues) to discuss significant changes before submitting a pull request.

## License

This project is currently configured under the **ISC** license in `package.json`.
