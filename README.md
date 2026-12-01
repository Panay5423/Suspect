# Suspect Core (`@suspectjs/core`)

[![npm version](https://img.shields.io/npm/v/@suspectjs/core.svg)](https://www.npmjs.com/package/@suspectjs/core)
[![npm downloads](https://img.shields.io/npm/dm/@suspectjs/core.svg)](https://www.npmjs.com/package/@suspectjs/core)

**Suspect Core** is the framework-independent core authentication engine for **Suspect** — an open-source authentication system for Node.js developers, focused on simplicity, modularity, and clear separation between cryptographic authentication primitives and your application's database and HTTP layers.

## Features

- **Password hashing and verification** using Argon2id (`argon2`)
- **User input validation** with email normalization (`trim().toLowerCase()`) and minimum password checks
- **Registration payload preparation** returning normalized email and Argon2id `passwordHash`
- **Login verification** with credential checks and `HS256` JWT access token issuance (`jose`)
- **Opaque refresh tokens** with SHA-256 storage hashing, token rotation, and token-family reuse detection
- **Framework-independent session management** supporting multiple sessions per user, activity tracking, expiration, and revocation
- **Logout and revocation helpers** for revoking individual sessions, all user sessions, and checking persisted revocation state
- **Single-use password reset flow** with opaque hashed tokens, anti-enumeration support, and Argon2id password re-hashing
- **Single-use email verification flow** with opaque hashed tokens and optional email binding
- **Structured errors** via `AuthError` with stable error codes and HTTP status codes
- **Pure ES Modules (`ESM`)** using Node.js `node:crypto` with zero framework or database lock-in

## Current Project Status & Limitations

`@suspectjs/core` is currently at **v0.1.0**. It provides **reusable authentication and security primitives only**:

- **No database integration:** Suspect Core does **not** connect to, read from, or write to any database. Your application must persist users, sessions, refresh token records, password reset records, and email verification records in its own database.
- **No email delivery:** Suspect Core generates and verifies reset/verification tokens, but does **not** send emails or integrate with SMTP/email providers.
- **No HTTP/framework adapters:** Routes, middleware, cookies, CSRF protection, and rate limiting belong in your application or API gateway.
- **Email and password registration only:** `validateUser` and `registerUser` accept only `email` and `password`. Application-specific fields (`name`, `username`, `phone`, profile data) are managed by your application.
- **Stateless access JWT limitation:** Issued `HS256` access JWTs remain valid until `exp` unless your application also checks a revocation list or shortens token lifetimes.
- **ES Modules only:** The package sets `"type": "module"` and exports ESM from `./src/index.js`.

## Installation

```bash
npm install @suspectjs/core
```

> **Note:** `@suspectjs/core` uses native `argon2` bindings, Node.js `node:crypto`, and ES Modules. Ensure your project is configured for ESM (`"type": "module"` in `package.json` or `.mjs` files).

## Quick Start

```js
import {
  registerUser,
  loginUser,
  verifyAccessToken,
  createSession,
  createRefreshToken,
} from "@suspectjs/core";

const secret = process.env.JWT_SECRET;

// Simulated application database (replace with your real database)
const users = new Map();
const sessions = new Map();
const refreshTokens = new Map();

// 1. Register: validate credentials and hash password with Argon2id
const { email, passwordHash } = await registerUser({
  email: "  Alice@Example.com ",
  password: "correct-horse-battery-staple",
});

const savedUser = {
  id: "user-123",
  email,
  passwordHash,
  name: "Alice", // App-specific fields are managed by your application
};
users.set(savedUser.email, savedUser);

// 2. Login: fetch user from your database, verify password, issue JWT + session + refresh token
const existingUser = users.get("alice@example.com");
const loginResult = await loginUser({
  user: existingUser,
  password: "correct-horse-battery-staple",
  secret,
});

const session = createSession({ userId: existingUser.id, expiresIn: "7d" });
sessions.set(session.id, session);

const { token: refreshToken, record: refreshRecord } = createRefreshToken({
  userId: existingUser.id,
  sessionId: session.id,
  expiresIn: "7d",
});
// Store ONLY `refreshRecord` (which contains `tokenHash`), NEVER raw `refreshToken`
refreshTokens.set(refreshRecord.tokenHash, refreshRecord);

// 3. Verify access token on protected requests
const claims = await verifyAccessToken(loginResult.accessToken, secret);
console.log(claims.userId); // "user-123"
```

## Token Storage & Database Responsibilities

Suspect Core separates **raw tokens** (sent to the client or emailed once) from **hashed records** (persisted in your database):

| Artifact | Algorithm | What Core Returns | What Your Database Stores |
| --- | --- | --- | --- |
| User password | Argon2id (`argon2`) | `{ email, passwordHash }` | `passwordHash` only (never plaintext) |
| Refresh token | `crypto.randomBytes(32)` + SHA-256 | `{ token, record }` | `record` (`tokenHash`, `familyId`, `sessionId`, `expiresAt`, `revokedAt`, `replacedByTokenId`) |
| Password reset token | `crypto.randomBytes(32)` + SHA-256 | `{ token, record }` | `record` (`tokenHash`, `userId`, `expiresAt`, `usedAt`, `revokedAt`) |
| Email verification token | `crypto.randomBytes(32)` + SHA-256 | `{ token, record }` | `record` (`tokenHash`, `userId`, `email`, `expiresAt`, `usedAt`, `revokedAt`) |
| Session record | `crypto.randomUUID()` | Session object (`id`, `userId`, `expiresAt`, `revokedAt`, metadata) | Full session record |

- **Why SHA-256 for opaque tokens?** Refresh, reset, and verification tokens generated by Core have 256 bits of random entropy. Hashing with SHA-256 lets your database index and look up records directly by `tokenHash` in constant-time verification without storing raw secrets.
- **No automatic persistence:** Calling `rotateRefreshToken`, `logout`, `revokeAllUserSessions`, `resetPassword`, or `verifyEmail` returns updated record objects — your application must write those updates to your database (ideally inside a transaction).

## Usage Flows

### Registration & Login

```js
import { registerUser, loginUser } from "@suspectjs/core";

// Registration
async function handleSignup(reqBody, db) {
  const { email, passwordHash } = await registerUser({
    email: reqBody.email,
    password: reqBody.password,
  });

  return db.users.create({
    data: {
      email,
      passwordHash,
      name: reqBody.name,
    },
  });
}

// Login
async function handleLogin(reqBody, db) {
  const email = reqBody.email?.trim().toLowerCase();
  const user = await db.users.findUnique({ where: { email } });

  return loginUser({
    user,
    password: reqBody.password,
    secret: process.env.JWT_SECRET,
    expiresIn: "15m",
  });
}
```

### Password Hashing and Verification

```js
import { hashPassword, verifyPassword } from "@suspectjs/core";

const passwordHash = await hashPassword("my-secret-password");
const isValid = await verifyPassword("my-secret-password", passwordHash); // true
```

### Access Token Creation and Verification

```js
import { createAccessToken, verifyAccessToken } from "@suspectjs/core";

const secret = process.env.JWT_SECRET;
const token = await createAccessToken("user-123", secret, "15m");
const claims = await verifyAccessToken(token, secret);
// { userId: "user-123", issuedAt: ..., expiresAt: ... }
```

### Refresh Token Rotation & Reuse Detection

When rotating a refresh token, your application must persist `revokedTokenRecord` and `newTokenRecord` atomically in a database transaction. If `rotateRefreshToken` throws `AuthError` with code `REFRESH_TOKEN_REUSED`, revoke the entire token family (and associated session) in your database.

```js
import {
  hashRefreshToken,
  rotateRefreshToken,
  revokeRefreshTokenFamily,
  AuthError,
} from "@suspectjs/core";

async function handleRefresh(rawRefreshToken, db) {
  const tokenHash = hashRefreshToken(rawRefreshToken);
  const storedToken = await db.refreshTokens.findByHash(tokenHash);
  const familyTokens = storedToken
    ? await db.refreshTokens.findByFamilyId(storedToken.familyId)
    : [];

  try {
    const { token, newTokenRecord, revokedTokenRecord } = rotateRefreshToken({
      token: rawRefreshToken,
      storedToken,
      familyTokens,
      expiresIn: "7d",
    });

    // Save both records atomically in your database
    await db.transaction(async (tx) => {
      await tx.refreshTokens.update(revokedTokenRecord.id, revokedTokenRecord);
      await tx.refreshTokens.insert(newTokenRecord);
    });

    return { refreshToken: token };
  } catch (error) {
    if (error instanceof AuthError && error.code === "REFRESH_TOKEN_REUSED") {
      // Compromise detected: revoke the entire token family in your database
      const revokedFamily = revokeRefreshTokenFamily(familyTokens);
      await db.refreshTokens.updateMany(revokedFamily);
    }
    throw error;
  }
}
```

### Session Lifecycle

Sessions support multiple concurrent devices per user, activity tracking (`touchSession`), listing active sessions (`listActiveSessions`), and single or bulk revocation.

```js
import {
  createSession,
  validateSession,
  listActiveSessions,
  touchSession,
} from "@suspectjs/core";

// Create a session on login (store it in your database)
const session = createSession({
  userId: "user-123",
  expiresIn: "7d",
  ipAddress: req.ip,
  userAgent: req.headers["user-agent"],
  metadata: { device: "Chrome on Linux" },
});
await db.sessions.insert(session);

// Validate session on request
const storedSession = await db.sessions.findById(sessionId);
validateSession(storedSession); // throws AuthError if invalid, revoked, or expired

// Sliding activity update
const updatedSession = touchSession(storedSession, { expiresIn: "7d" });
await db.sessions.update(updatedSession.id, updatedSession);

// List active sessions for a user
const allUserSessions = await db.sessions.findByUserId("user-123");
const activeSessions = listActiveSessions(allUserSessions);
```

### Logout and Token Revocation

```js
import {
  logout,
  revokeAllUserSessions,
  isTokenRevoked,
  isSessionRevoked,
} from "@suspectjs/core";

// Log out current session + refresh token
const { revokedSession, revokedRefreshToken } = logout({
  session: currentSessionRecord,
  refreshToken: currentRefreshTokenRecord,
});
await db.sessions.update(revokedSession.id, revokedSession);
await db.refreshTokens.update(revokedRefreshToken.id, revokedRefreshToken);

// Log out all other sessions for a user
const userSessions = await db.sessions.findByUserId("user-123");
const { revokedSessions } = revokeAllUserSessions(userSessions, {
  userId: "user-123",
  exceptSessionId: currentSessionRecord.id,
});
await db.sessions.updateMany(revokedSessions);

// Check persisted revocation status
isSessionRevoked(revokedSession); // true
isTokenRevoked(revokedRefreshToken); // true
```

> **Important Limitation on Logout & Access JWTs:** Revoking a session or refresh token prevents issuing new access tokens, **but stateless JWT access tokens remain cryptographically valid until their `exp` timestamp** unless your application checks incoming access tokens against a persisted revocation list (e.g., `isTokenRevoked(tokenOrJti, { revokedSet })`) or validates the active `sessionId` on protected routes.

### Password Reset Flow

```js
import {
  preparePasswordReset,
  hashPasswordResetToken,
  resetPassword,
} from "@suspectjs/core";

// Step 1: Request password reset (anti-enumeration)
async function requestReset(email, db, mailer) {
  const user = await db.users.findByEmail(email?.trim().toLowerCase());
  const { shouldSend, token, record, message } = preparePasswordReset({
    user,
    expiresIn: "15m",
  });

  if (shouldSend) {
    await db.passwordResetTokens.insert(record);
    await mailer.sendResetEmail(user.email, token);
  }

  // Always return the same generic message whether or not the user exists
  return { message };
}

// Step 2: Complete password reset (single-use)
async function completeReset(rawToken, newPassword, db) {
  const tokenHash = hashPasswordResetToken(rawToken);
  const storedToken = await db.passwordResetTokens.findByHash(tokenHash);

  const { userId, passwordHash, consumedTokenRecord } = await resetPassword({
    token: rawToken,
    storedToken,
    newPassword,
  });

  await db.transaction(async (tx) => {
    await tx.users.updatePassword(userId, passwordHash);
    await tx.passwordResetTokens.update(
      consumedTokenRecord.id,
      consumedTokenRecord
    );
    // Recommended: also revoke all active sessions/refresh tokens for `userId`
  });
}
```

### Email Verification Flow

```js
import {
  createEmailVerificationToken,
  hashEmailVerificationToken,
  verifyEmail,
} from "@suspectjs/core";

// Step 1: Create and store verification token, then send via your email service
const { token, record } = createEmailVerificationToken({
  userId: savedUser.id,
  email: savedUser.email,
  expiresIn: "24h",
});
await db.emailVerificationTokens.insert(record);
// await mailer.sendVerificationEmail(savedUser.email, token);

// Step 2: Verify submitted token and mark it consumed
const tokenHash = hashEmailVerificationToken(submittedToken);
const storedToken = await db.emailVerificationTokens.findByHash(tokenHash);

const { userId, consumedTokenRecord } = verifyEmail({
  token: submittedToken,
  storedToken,
});

await db.transaction(async (tx) => {
  await tx.users.markEmailVerified(userId);
  await tx.emailVerificationTokens.update(
    consumedTokenRecord.id,
    consumedTokenRecord
  );
});
```

### Handling `AuthError`

```js
import { registerUser, AuthError } from "@suspectjs/core";

try {
  await registerUser({ email: "invalid", password: "123" });
} catch (error) {
  if (error instanceof AuthError) {
    // error.name === "AuthError", error.code, error.statusCode, error.message
    console.error(error.code, error.statusCode);
  } else {
    throw error;
  }
}
```

## API Reference

All functions and classes below are exported from `@suspectjs/core` (`src/index.js`).

### Password & Validation
- `hashPassword(password)` *(async)* — Hashes `password` with Argon2id. Throws `Error` if not a non-empty string.
- `verifyPassword(password, hash)` *(async)* — Verifies `password` against an Argon2 hash; returns `Promise<boolean>`.
- `validateUser({ email, password } = {})` — Trims/lowercases `email`, validates format and minimum 8-character `password`; returns `{ email, password }` or throws `AuthError` (`400`).
- `registerUser({ email, password } = {})` *(async)* — Validates credentials and returns `Promise<{ email, passwordHash }>`.

### Login & Access Tokens
- `loginUser({ user, password, secret, expiresIn = "15m" } = {})` *(async)* — Verifies `password` against `user.passwordHash` (`user.id` required) and returns `Promise<{ userId, accessToken, tokenType: "Bearer", expiresIn }>`. Throws `AuthError` (`INVALID_CREDENTIALS`, `401`) on invalid credentials or `Error` if `secret` is invalid.
- `createAccessToken(userId, secret, expiresIn = "15m")` *(async)* — Signs an `HS256` JWT (`sub`, `iat`, `exp`). Requires `secret` string of >= 32 characters.
- `verifyAccessToken(token, secret)` *(async)* — Verifies an `HS256` JWT and returns `Promise<{ userId, issuedAt, expiresAt }>`, or throws `AuthError` (`INVALID_TOKEN`, `401`).

### Refresh Tokens
- `createRefreshToken({ userId, sessionId = null, familyId, expiresIn = "7d", now = new Date() } = {})` — Returns `{ token, record }` where `record` stores `tokenHash` (SHA-256), `familyId`, `sessionId`, `createdAt`, `expiresAt`.
- `hashRefreshToken(token)` — Returns SHA-256 hex digest for database lookup.
- `verifyRefreshToken({ token, storedToken, familyTokens, now = new Date() } = {})` — Constant-time verifies `token` against `storedToken.tokenHash`, checks reuse (`REFRESH_TOKEN_REUSED`), revocation (`REFRESH_TOKEN_REVOKED`), and expiration (`REFRESH_TOKEN_EXPIRED`).
- `rotateRefreshToken({ token, storedToken, familyTokens, expiresIn = "7d", now = new Date() } = {})` — Verifies token (detecting reuse) and returns `{ token, newTokenRecord, revokedTokenRecord }`.
- `revokeRefreshToken(storedToken, { reason = "revoked", now = new Date() } = {})` — Returns updated record with `revokedAt` and `revokedReason`.
- `revokeRefreshTokenFamily(familyTokens, { reason = "reuse_detected", now = new Date() } = {})` — Marks all records in a token family as revoked.

### Session Management
- `createSession({ userId, expiresIn = "7d", metadata = {}, ipAddress = null, userAgent = null, now = new Date() } = {})` — Returns a new session record with unique `id`.
- `validateSession(session, { now = new Date() } = {})` — Validates structure, revocation (`SESSION_REVOKED`), and expiration (`SESSION_EXPIRED`).
- `isSessionActive(session, { now = new Date() } = {})` — Boolean helper returning `true` if `session` is valid and active.
- `listActiveSessions(sessions, { userId, now = new Date() } = {})` — Filters an array of persisted sessions to active ones (optionally filtered by `userId`).
- `touchSession(session, { expiresIn, now = new Date() } = {})` — Validates `session`, updates `lastActiveAt`, and optionally extends `expiresAt`.

### Logout & Revocation
- `logout({ session, refreshToken, reason = "logout", now = new Date() } = {})` — Marks `session` and/or `refreshToken` as revoked and returns `{ revokedSession, revokedRefreshToken, revokedAt }`.
- `revokeSession(session, { reason = "logout", now = new Date() } = {})` — Marks a session record as revoked.
- `revokeAllUserSessions(sessions, { userId, exceptSessionId, reason = "logout_all", now = new Date() } = {})` — Revokes all sessions for `userId` (optionally keeping `exceptSessionId`), returning `{ sessions, revokedSessions, revokedCount }`.
- `isSessionRevoked(session)` — Returns `true` if `session.revokedAt` is set.
- `isTokenRevoked(tokenOrRecord, { revokedSet } = {})` — Checks persisted `revokedAt` / `replacedByTokenId` or an application-supplied `revokedSet` of IDs, `jti`s, or hashes.

### Password Reset
- `createPasswordResetToken({ userId, expiresIn = "15m", now = new Date() } = {})` — Returns `{ token, record }`.
- `preparePasswordReset({ user, expiresIn = "15m", now = new Date() } = {})` — Anti-enumeration helper returning `{ shouldSend, token, record, message }`.
- `hashPasswordResetToken(token)` — Returns SHA-256 hex digest for lookup.
- `verifyPasswordResetToken({ token, storedToken, now = new Date() } = {})` — Constant-time verifies token, single-use state (`RESET_TOKEN_USED`), revocation (`RESET_TOKEN_REVOKED`), and expiry (`RESET_TOKEN_EXPIRED`).
- `consumePasswordResetToken(storedToken, { now = new Date() } = {})` — Marks record as consumed (`usedAt`).
- `resetPassword({ token, storedToken, newPassword, now = new Date() } = {})` *(async)* — Verifies token, validates & Argon2id-hashes `newPassword`, consumes token, and returns `Promise<{ userId, passwordHash, consumedTokenRecord }>`.

### Email Verification
- `createEmailVerificationToken({ userId, email, expiresIn = "24h", now = new Date() } = {})` — Returns `{ token, record }`. `email` is optional and normalized when provided.
- `hashEmailVerificationToken(token)` — Returns SHA-256 hex digest for lookup.
- `verifyEmailVerificationToken({ token, storedToken, email, now = new Date() } = {})` — Constant-time verifies token, optional `email` binding, single-use state (`VERIFICATION_TOKEN_USED`), revocation (`VERIFICATION_TOKEN_REVOKED`), and expiry (`VERIFICATION_TOKEN_EXPIRED`).
- `consumeEmailVerificationToken(storedToken, { now = new Date() } = {})` — Marks record as consumed (`usedAt`).
- `verifyEmail({ token, storedToken, email, now = new Date() } = {})` — Verifies token, marks it consumed, and returns `{ verified: true, userId, email, verifiedAt, consumedTokenRecord }`.

### Errors
- `new AuthError(message, code, statusCode = 401)` — Subclass of `Error` with `name = "AuthError"`, `code`, and `statusCode`.

## Security Recommendations

- **Keep JWT secrets in environment variables:** Store `JWT_SECRET` in `process.env.JWT_SECRET` or a secrets manager, using a strong random secret of at least 32 characters.
- **Never store plaintext passwords or raw tokens:** Persist only Argon2id `passwordHash` values and SHA-256 `tokenHash` records.
- **Never expose secrets or tokens in logs or source control:** Do not commit `.env` files, JWT secrets, raw refresh/reset/verification tokens, or session tokens, and scrub them from application logs.
- **Use HTTPS in production:** Always serve authentication endpoints and transmit tokens/credentials over TLS/HTTPS.
- **Secure cookie settings:** When storing refresh tokens or session IDs in HTTP cookies, configure `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`), and a restrictive `Path` / `Max-Age`, along with CSRF protection for cookie-authenticated endpoints.
- **Keep access tokens short-lived:** Pair short-lived JWT access tokens (e.g., `5m`–`15m`) with rotating refresh tokens stored safely in your database.
- **Add rate limiting:** Protect login, registration, refresh, password reset, and verification endpoints with rate limiting and abuse controls in your HTTP layer.

## Contributing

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

Please open an issue at [GitHub Issues](https://github.com/Panay5423/Suspect/issues) to discuss significant changes before submitting a pull request.

## License

This project is currently configured under the **ISC** license in `package.json`.
