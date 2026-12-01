import { AuthError } from "../errors/auth-error.js";
import {
    generateId,
    generateOpaqueToken,
    hashToken,
    verifyTokenHash,
} from "./crypto.js";
import { isExpired, resolveExpiration, toDate } from "./time.js";
import { assertValidUserId } from "./validation.js";

/**
 * Creates a single-use opaque token and its hashed persistence record.
 */
export function createOneTimeToken({
    userId,
    expiresIn,
    now = new Date(),
    extraFields = {},
}) {
    assertValidUserId(userId);
    const createdAt = toDate(now, "now");
    const expiresAt = resolveExpiration({ expiresIn, now: createdAt });
    const token = generateOpaqueToken(32);

    return {
        token,
        record: {
            id: generateId(),
            userId,
            ...extraFields,
            tokenHash: hashToken(token),
            createdAt,
            expiresAt,
            usedAt: null,
            revokedAt: null,
        },
    };
}

/**
 * Hashes a single-use opaque token for database lookup.
 */
export function hashOneTimeToken(token, invalidCode, invalidMessage) {
    if (typeof token !== "string" || token.length === 0) {
        throw new AuthError(invalidMessage, invalidCode, 400);
    }

    return hashToken(token);
}

/**
 * Validates a single-use token against its persisted record.
 */
export function verifyOneTimeToken({
    token,
    storedToken,
    now = new Date(),
    codes,
    messages,
}) {
    if (
        typeof token !== "string" ||
        token.length === 0 ||
        !storedToken ||
        typeof storedToken !== "object" ||
        typeof storedToken.tokenHash !== "string" ||
        !storedToken.expiresAt
    ) {
        throw new AuthError(messages.invalid, codes.invalid, 400);
    }

    if (!verifyTokenHash(token, storedToken.tokenHash)) {
        throw new AuthError(messages.invalid, codes.invalid, 400);
    }

    if (storedToken.usedAt) {
        throw new AuthError(messages.used, codes.used, 400);
    }

    if (storedToken.revokedAt) {
        throw new AuthError(messages.revoked, codes.revoked, 400);
    }

    if (isExpired(storedToken.expiresAt, now)) {
        throw new AuthError(messages.expired, codes.expired, 400);
    }

    return {
        valid: true,
        tokenId: storedToken.id ?? null,
        userId: storedToken.userId,
        expiresAt: toDate(storedToken.expiresAt, "expiresAt"),
    };
}

/**
 * Marks a single-use token record as consumed, preventing reuse.
 */
export function consumeOneTimeToken(
    storedToken,
    { now = new Date(), codes, messages }
) {
    if (!storedToken || typeof storedToken !== "object") {
        throw new AuthError(messages.invalid, codes.invalid, 400);
    }

    if (storedToken.usedAt) {
        throw new AuthError(messages.used, codes.used, 400);
    }

    if (storedToken.revokedAt) {
        throw new AuthError(messages.revoked, codes.revoked, 400);
    }

    if (!storedToken.expiresAt || isExpired(storedToken.expiresAt, now)) {
        throw new AuthError(messages.expired, codes.expired, 400);
    }

    return {
        ...storedToken,
        usedAt: toDate(now, "now"),
    };
}
