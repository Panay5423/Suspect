// Password
export {
    hashPassword,
    verifyPassword,
} from "./password/hash.js";

// User validation
export {
    validateUser,
} from "./auth/validate-user.js";

// Registration
export {
    registerUser,
} from "./auth/register.js";

// Login
export {
    loginUser,
} from "./auth/login.js";

// Logout & revocation
export {
    logout,
    revokeSession,
    revokeAllUserSessions,
    isSessionRevoked,
    isTokenRevoked,
} from "./auth/logout.js";

// Password reset
export {
    createPasswordResetToken,
    preparePasswordReset,
    hashPasswordResetToken,
    verifyPasswordResetToken,
    consumePasswordResetToken,
    resetPassword,
} from "./auth/password-reset.js";

// Email verification
export {
    createEmailVerificationToken,
    hashEmailVerificationToken,
    verifyEmailVerificationToken,
    consumeEmailVerificationToken,
    verifyEmail,
} from "./auth/email-verification.js";

// Sessions
export {
    createSession,
    validateSession,
    isSessionActive,
    listActiveSessions,
    touchSession,
} from "./sessions/session.js";

// Access tokens
export {
    createAccessToken,
    verifyAccessToken,
} from "./tokens/access-token.js";

// Refresh tokens
export {
    createRefreshToken,
    hashRefreshToken,
    verifyRefreshToken,
    rotateRefreshToken,
    revokeRefreshToken,
    revokeRefreshTokenFamily,
} from "./tokens/refresh-token.js";

// Errors
export {
    AuthError,
} from "./errors/auth-error.js";
