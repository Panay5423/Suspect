import { AuthError } from "../errors/auth-error.js";
import {
    consumeOneTimeToken,
    createOneTimeToken,
    hashOneTimeToken,
    verifyOneTimeToken,
} from "../utils/one-time-token.js";
import { toDate } from "../utils/time.js";
import { validateEmail } from "../utils/validation.js";

const VERIFICATION_CODES = {
    invalid: "INVALID_VERIFICATION_TOKEN",
    used: "VERIFICATION_TOKEN_USED",
    revoked: "VERIFICATION_TOKEN_REVOKED",
    expired: "VERIFICATION_TOKEN_EXPIRED",
};

const VERIFICATION_MESSAGES = {
    invalid: "Invalid email verification token",
    used: "Email verification token has already been used",
    revoked: "Email verification token has been revoked",
    expired: "Email verification token has expired",
};

/**
 * Generates a single-use opaque email verification token and its hashed storage record.
 * Never persist `token` in the database; persist only `record`.
 *
 * @param {object} [options={}]
 * @param {string|number} options.userId User identifier.
 * @param {string} [options.email] Optional email address to bind to the verification token.
 * @param {string|number} [options.expiresIn="24h"] Expiration duration string or ms.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ token: string, record: object }}
 */

export function createEmailVerificationToken({
    userId,
    email,
    expiresIn = "24h",
    now = new Date(),
} = {}) {
    const normalizedEmail =
        email !== undefined && email !== null ? validateEmail(email) : null;

    return createOneTimeToken({
        userId,
        expiresIn,
        now,
        extraFields: {
            email: normalizedEmail,
        },
    });
}

/**
 * Hashes a raw email verification token for database lookup using SHA-256.
 *
 * @param {string} token Raw email verification token.
 * @returns {string} SHA-256 hex digest.
 */
export function hashEmailVerificationToken(token) {
    return hashOneTimeToken(
        token,
        VERIFICATION_CODES.invalid,
        VERIFICATION_MESSAGES.invalid
    );
}

/**
 * Validates a raw email verification token against its persisted record.
 *
 * @param {object} [options={}]
 * @param {string} options.token Raw verification token submitted by the user.
 * @param {object} options.storedToken Persisted verification token record.
 * @param {string} [options.email] Optional email address to verify against `storedToken.email`.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ valid: true, tokenId: string|null, userId: string|number, email: string|null, expiresAt: Date }}
 */

export function verifyEmailVerificationToken({
    token,
    storedToken,
    email,
    now = new Date(),
} = {}) {
    const verification = verifyOneTimeToken({
        token,
        storedToken,
        now,
        codes: VERIFICATION_CODES,
        messages: VERIFICATION_MESSAGES,
    });

    if (
        email !== undefined &&
        email !== null &&
        typeof storedToken.email === "string"
    ) {
        const normalizedEmail = validateEmail(email);
        if (normalizedEmail !== storedToken.email) {
            throw new AuthError(
                VERIFICATION_MESSAGES.invalid,
                VERIFICATION_CODES.invalid,
                400
            );
        }
    }

    return {
        ...verification,
        email: storedToken.email ?? null,
    };
}

/**
 * Marks an email verification token record as consumed so it cannot be reused.
 *
 * @param {object} storedToken Persisted verification token record.
 * @param {object} [options={}]
 * @param {Date|number|string} [options.now=new Date()] Consumption timestamp.
 * @returns {object} Updated verification token record with `usedAt` set.
 */
export function consumeEmailVerificationToken(
    storedToken,
    { now = new Date() } = {}
) {
    return consumeOneTimeToken(storedToken, {
        now,
        codes: VERIFICATION_CODES,
        messages: VERIFICATION_MESSAGES,
    });
}

/**
 * Validates an email verification token and marks it as consumed.
 *
 * @param {object} [options={}]
 * @param {string} options.token Raw verification token submitted by the user.
 * @param {object} options.storedToken Persisted verification token record.
 * @param {string} [options.email] Optional email address to check against `storedToken.email`.
 * @param {Date|number|string} [options.now=new Date()] Verification timestamp.
 * @returns {{ verified: true, userId: string|number, email: string|null, verifiedAt: Date, consumedTokenRecord: object }}
 */
export function verifyEmail({
    token,
    storedToken,
    email,
    now = new Date(),
} = {}) {
    const verifiedAt = toDate(now, "now");
    const result = verifyEmailVerificationToken({
        token,
        storedToken,
        email,
        now: verifiedAt,
    });
    const consumedTokenRecord = consumeEmailVerificationToken(storedToken, {
        now: verifiedAt,
    });

    return {
        verified: true,
        userId: result.userId,
        email: result.email,
        verifiedAt,
        consumedTokenRecord,
    };
}
