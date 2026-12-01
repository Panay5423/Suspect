import { AuthError } from "../errors/auth-error.js";
import {
    generateId,
    generateOpaqueToken,
    hashToken,
    verifyTokenHash,
} from "../utils/crypto.js";
import { isExpired, resolveExpiration, toDate } from "../utils/time.js";
import { assertValidUserId } from "../utils/validation.js";

/**
 * Generates an opaque refresh token and a hashed record safe for database storage.
 * Never persist the returned `token` — only persist `record`.
 *
 * @param {object} [options={}]
 * @param {string|number} options.userId User identifier.
 * @param {string|number|null} [options.sessionId=null] Associated session identifier.
 * @param {string} [options.familyId] Token family identifier (auto-generated if omitted).
 * @param {string|number} [options.expiresIn="7d"] Expiration duration string or ms.
 * @param {Date|number|string} [options.now=new Date()] Reference creation timestamp.
 * @returns {{ token: string, record: object }}
 */
export function createRefreshToken({
    userId,
    sessionId = null,
    familyId,
    expiresIn = "7d",
    now = new Date(),
} = {}) {
    assertValidUserId(userId);

    if (sessionId !== null && sessionId !== undefined) {
        const validString =
            typeof sessionId === "string" && sessionId.trim().length > 0;
        const validNumber =
            typeof sessionId === "number" && Number.isFinite(sessionId);
        if (!validString && !validNumber) {
            throw new AuthError(
                "Invalid session ID",
                "INVALID_SESSION",
                400
            );
        }
    }

    if (
        familyId !== undefined &&
        familyId !== null &&
        (typeof familyId !== "string" || familyId.trim().length === 0)
    ) {
        throw new AuthError("Invalid token family ID", "INVALID_INPUT", 400);
    }

    const createdAt = toDate(now, "now");
    const expiresAt = resolveExpiration({ expiresIn, now: createdAt });
    const token = generateOpaqueToken(32);

    return {
        token,
        record: {
            id: generateId(),
            userId,
            sessionId: sessionId ?? null,
            familyId: familyId || generateId(),
            tokenHash: hashToken(token),
            createdAt,
            expiresAt,
            revokedAt: null,
            revokedReason: null,
            replacedByTokenId: null,
        },
    };
}

/**
 * Hashes a raw refresh token for database lookup using SHA-256.
 *
 * @param {string} token Raw opaque refresh token.
 * @returns {string} SHA-256 hex digest.
 */
export function hashRefreshToken(token) {
    if (typeof token !== "string" || token.length === 0) {
        throw new AuthError(
            "Refresh token is required",
            "REFRESH_TOKEN_REQUIRED",
            400
        );
    }

    return hashToken(token);
}

/**
 * Verifies a raw refresh token against its persisted record (and optional family history).
 * Detects token rotation reuse when persisted family/replacement metadata is supplied.
 *
 * @param {object} [options={}]
 * @param {string} options.token Raw refresh token presented by client.
 * @param {object} options.storedToken Persisted token record fetched by the application.
 * @param {Array<object>} [options.familyTokens] Optional persisted records in the same token family.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ valid: true, tokenId: string|null, userId: string|number, sessionId: string|number|null, familyId: string|null, expiresAt: Date }}
 */
export function verifyRefreshToken({
    token,
    storedToken,
    familyTokens,
    now = new Date(),
} = {}) {
    if (
        typeof token !== "string" ||
        token.length === 0 ||
        !storedToken ||
        typeof storedToken !== "object" ||
        typeof storedToken.tokenHash !== "string" ||
        !storedToken.expiresAt
    ) {
        throw new AuthError(
            "Invalid refresh token",
            "INVALID_REFRESH_TOKEN",
            401
        );
    }

    if (!verifyTokenHash(token, storedToken.tokenHash)) {
        throw new AuthError(
            "Invalid refresh token",
            "INVALID_REFRESH_TOKEN",
            401
        );
    }

    const familyCompromised =
        Array.isArray(familyTokens) &&
        familyTokens.some(
            (record) =>
                record &&
                record.familyId === storedToken.familyId &&
                record.revokedReason === "reuse_detected"
        );

    if (
        storedToken.replacedByTokenId ||
        storedToken.revokedReason === "reuse_detected" ||
        familyCompromised
    ) {
        throw new AuthError(
            "Refresh token reuse detected",
            "REFRESH_TOKEN_REUSED",
            401
        );
    }

    if (storedToken.revokedAt) {
        throw new AuthError(
            "Refresh token has been revoked",
            "REFRESH_TOKEN_REVOKED",
            401
        );
    }

    if (isExpired(storedToken.expiresAt, now)) {
        throw new AuthError(
            "Refresh token has expired",
            "REFRESH_TOKEN_EXPIRED",
            401
        );
    }

    return {
        valid: true,
        tokenId: storedToken.id ?? null,
        userId: storedToken.userId,
        sessionId: storedToken.sessionId ?? null,
        familyId: storedToken.familyId ?? null,
        expiresAt: toDate(storedToken.expiresAt, "expiresAt"),
    };
}

/**
 * Rotates a valid refresh token by preparing both the revoked previous record and
 * the replacement token/record so the application can persist them atomically.
 *
 * @param {object} [options={}]
 * @param {string} options.token Raw refresh token presented by client.
 * @param {object} options.storedToken Persisted token record.
 * @param {Array<object>} [options.familyTokens] Optional persisted records in the same family.
 * @param {string|number} [options.expiresIn="7d"] Expiration for the replacement token.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ token: string, newTokenRecord: object, revokedTokenRecord: object }}
 */
export function rotateRefreshToken({
    token,
    storedToken,
    familyTokens,
    expiresIn = "7d",
    now = new Date(),
} = {}) {
    verifyRefreshToken({ token, storedToken, familyTokens, now });

    const rotatedAt = toDate(now, "now");
    const replacement = createRefreshToken({
        userId: storedToken.userId,
        sessionId: storedToken.sessionId ?? null,
        familyId: storedToken.familyId ?? generateId(),
        expiresIn,
        now: rotatedAt,
    });

    return {
        token: replacement.token,
        newTokenRecord: replacement.record,
        revokedTokenRecord: {
            ...storedToken,
            revokedAt: rotatedAt,
            revokedReason: "rotated",
            replacedByTokenId: replacement.record.id,
        },
    };
}

/**
 * Marks a refresh token record as revoked without modifying the input object.
 *
 * @param {object} storedToken Persisted refresh token record.
 * @param {object} [options={}]
 * @param {string} [options.reason="revoked"] Revocation reason.
 * @param {Date|number|string} [options.now=new Date()] Revocation timestamp.
 * @returns {object} Updated refresh token record.
 */
export function revokeRefreshToken(
    storedToken,
    { reason = "revoked", now = new Date() } = {}
) {
    if (
        !storedToken ||
        typeof storedToken !== "object" ||
        typeof storedToken.tokenHash !== "string"
    ) {
        throw new AuthError(
            "Invalid refresh token record",
            "INVALID_REFRESH_TOKEN",
            400
        );
    }

    if (storedToken.revokedAt) {
        return { ...storedToken };
    }

    return {
        ...storedToken,
        revokedAt: toDate(now, "now"),
        revokedReason: reason,
    };
}

/**
 * Marks every token record in a family as revoked (for example, after reuse detection).
 *
 * @param {Array<object>} familyTokens Persisted token records sharing a familyId.
 * @param {object} [options={}]
 * @param {string} [options.reason="reuse_detected"] Revocation reason.
 * @param {Date|number|string} [options.now=new Date()] Revocation timestamp.
 * @returns {Array<object>} Updated token records ready for atomic persistence.
 */
export function revokeRefreshTokenFamily(
    familyTokens,
    { reason = "reuse_detected", now = new Date() } = {}
) {
    if (!Array.isArray(familyTokens)) {
        throw new AuthError(
            "Family tokens must be an array",
            "INVALID_INPUT",
            400
        );
    }

    const revokedAt = toDate(now, "now");
    return familyTokens.map((tokenRecord) =>
        revokeRefreshToken(tokenRecord, { reason, now: revokedAt })
    );
}
