import { hashPassword } from "../password/hash.js";
import { generateOpaqueToken, hashToken } from "../utils/crypto.js";
import {
    consumeOneTimeToken,
    createOneTimeToken,
    hashOneTimeToken,
    verifyOneTimeToken,
} from "../utils/one-time-token.js";
import { validatePassword } from "../utils/validation.js";

const GENERIC_PASSWORD_RESET_MESSAGE =
    "If an account with that email exists, a password reset link has been sent.";

const RESET_CODES = {
    invalid: "INVALID_RESET_TOKEN",
    used: "RESET_TOKEN_USED",
    revoked: "RESET_TOKEN_REVOKED",
    expired: "RESET_TOKEN_EXPIRED",
};

const RESET_MESSAGES = {
    invalid: "Invalid or expired password reset token",
    used: "Password reset token has already been used",
    revoked: "Password reset token has been revoked",
    expired: "Password reset token has expired",
};

/**
 * Generates a single-use opaque password reset token and its hashed storage record.
 * Never persist `token` in the database; persist only `record`.
 *
 * @param {object} [options={}]
 * @param {string|number} options.userId User identifier.
 * @param {string|number} [options.expiresIn="15m"] Expiration duration string or ms.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ token: string, record: object }}
 */
export function createPasswordResetToken({
    userId,
    expiresIn = "15m",
    now = new Date(),
} = {}) {
    return createOneTimeToken({ userId, expiresIn, now });
}

/**
 * Prepares a password reset response without leaking whether an account exists.
 * If `user` is missing or lacks an `id`, performs uniform dummy token work and
 * returns `shouldSend: false` with the same generic message.
 *
 * @param {object} [options={}]
 * @param {object|null|undefined} options.user User record looked up by the application (or null).
 * @param {string|number} [options.expiresIn="15m"] Expiration duration string or ms.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ shouldSend: boolean, token: string|null, record: object|null, message: string }}
 */
export function preparePasswordReset({
    user,
    expiresIn = "15m",
    now = new Date(),
} = {}) {
    if (!user || typeof user !== "object" || !user.id) {
        // Uniform work so missing users are not distinguishable via API errors or trivial timing.
        hashToken(generateOpaqueToken(32));

        return {
            shouldSend: false,
            token: null,
            record: null,
            message: GENERIC_PASSWORD_RESET_MESSAGE,
        };
    }

    const { token, record } = createPasswordResetToken({
        userId: user.id,
        expiresIn,
        now,
    });

    return {
        shouldSend: true,
        token,
        record,
        message: GENERIC_PASSWORD_RESET_MESSAGE,
    };
}

/**
 * Hashes a raw password reset token for database lookup using SHA-256.
 *
 * @param {string} token Raw password reset token.
 * @returns {string} SHA-256 hex digest.
 */
export function hashPasswordResetToken(token) {
    return hashOneTimeToken(token, RESET_CODES.invalid, RESET_MESSAGES.invalid);
}

/**
 * Validates a raw password reset token against its persisted record.
 *
 * @param {object} [options={}]
 * @param {string} options.token Raw reset token submitted by the user.
 * @param {object} options.storedToken Persisted reset token record.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ valid: true, tokenId: string|null, userId: string|number, expiresAt: Date }}
 */
export function verifyPasswordResetToken({
    token,
    storedToken,
    now = new Date(),
} = {}) {
    return verifyOneTimeToken({
        token,
        storedToken,
        now,
        codes: RESET_CODES,
        messages: RESET_MESSAGES,
    });
}

/**
 * Marks a password reset token record as consumed so it cannot be reused.
 *
 * @param {object} storedToken Persisted reset token record.
 * @param {object} [options={}]
 * @param {Date|number|string} [options.now=new Date()] Consumption timestamp.
 * @returns {object} Updated reset token record with `usedAt` set.
 */
export function consumePasswordResetToken(
    storedToken,
    { now = new Date() } = {}
) {
    return consumeOneTimeToken(storedToken, {
        now,
        codes: RESET_CODES,
        messages: RESET_MESSAGES,
    });
}

/**
 * Validates a reset token, validates and hashes the new password with Argon2id,
 * and marks the reset token as consumed.
 *
 * @param {object} [options={}]
 * @param {string} options.token Raw reset token submitted by the user.
 * @param {object} options.storedToken Persisted reset token record.
 * @param {string} options.newPassword New plain-text password.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {Promise<{ userId: string|number, passwordHash: string, consumedTokenRecord: object }>}
 */
export async function resetPassword({
    token,
    storedToken,
    newPassword,
    now = new Date(),
} = {}) {
    verifyPasswordResetToken({ token, storedToken, now });
    const validatedPassword = validatePassword(newPassword);
    const passwordHash = await hashPassword(validatedPassword);
    const consumedTokenRecord = consumePasswordResetToken(storedToken, { now });

    return {
        userId: storedToken.userId,
        passwordHash,
        consumedTokenRecord,
    };
}
