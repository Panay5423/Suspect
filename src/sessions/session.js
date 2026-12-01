import { AuthError } from "../errors/auth-error.js";
import { generateId } from "../utils/crypto.js";
import { isExpired, resolveExpiration, toDate } from "../utils/time.js";
import { assertValidUserId } from "../utils/validation.js";

/**
 * Creates a new framework-independent session record ready for database persistence.
 *
 * @param {object} [options={}]
 * @param {string|number} options.userId User identifier.
 * @param {string|number} [options.expiresIn="7d"] Session duration string or ms.
 * @param {object} [options.metadata={}] Optional application-specific session metadata.
 * @param {string|null} [options.ipAddress=null] Optional client IP address.
 * @param {string|null} [options.userAgent=null] Optional client user agent.
 * @param {Date|number|string} [options.now=new Date()] Creation timestamp.
 * @returns {object} Session record.
 */
export function createSession({
    userId,
    expiresIn = "7d",
    metadata = {},
    ipAddress = null,
    userAgent = null,
    now = new Date(),
} = {}) {
    assertValidUserId(userId);

    if (
        metadata !== null &&
        metadata !== undefined &&
        (typeof metadata !== "object" || Array.isArray(metadata))
    ) {
        throw new AuthError(
            "Session metadata must be a plain object",
            "INVALID_INPUT",
            400
        );
    }

    const createdAt = toDate(now, "now");
    const expiresAt = resolveExpiration({ expiresIn, now: createdAt });

    return {
        id: generateId(),
        userId,
        createdAt,
        expiresAt,
        lastActiveAt: createdAt,
        revokedAt: null,
        revokedReason: null,
        ipAddress: ipAddress ?? null,
        userAgent: userAgent ?? null,
        metadata: metadata ? { ...metadata } : {},
    };
}

/**
 * Validates that a persisted session record is well-formed, not revoked, and not expired.
 *
 * @param {object} session Persisted session record.
 * @param {object} [options={}]
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {{ valid: true, sessionId: string, userId: string|number, expiresAt: Date }}
 */
export function validateSession(session, { now = new Date() } = {}) {
    if (
        !session ||
        typeof session !== "object" ||
        typeof session.id !== "string" ||
        session.id.trim().length === 0 ||
        !session.expiresAt
    ) {
        throw new AuthError("Invalid session", "INVALID_SESSION", 401);
    }

    try {
        assertValidUserId(session.userId);
    } catch {
        throw new AuthError("Invalid session", "INVALID_SESSION", 401);
    }

    if (session.revokedAt) {
        throw new AuthError(
            "Session has been revoked",
            "SESSION_REVOKED",
            401
        );
    }

    if (isExpired(session.expiresAt, now)) {
        throw new AuthError(
            "Session has expired",
            "SESSION_EXPIRED",
            401
        );
    }

    return {
        valid: true,
        sessionId: session.id,
        userId: session.userId,
        expiresAt: toDate(session.expiresAt, "expiresAt"),
    };
}

/**
 * Non-throwing helper that returns whether a session record is currently active.
 *
 * @param {object} session Persisted session record.
 * @param {object} [options={}]
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {boolean}
 */
export function isSessionActive(session, { now = new Date() } = {}) {
    try {
        validateSession(session, { now });
        return true;
    } catch {
        return false;
    }
}

/**
 * Filters a list of persisted sessions to return only active (non-revoked, non-expired) sessions.
 *
 * @param {Array<object>} sessions Persisted session records from the application's database.
 * @param {object} [options={}]
 * @param {string|number} [options.userId] Optional user ID filter.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {Array<object>} Active session records.
 */
export function listActiveSessions(
    sessions,
    { userId, now = new Date() } = {}
) {
    if (!Array.isArray(sessions)) {
        throw new AuthError(
            "Sessions must be an array",
            "INVALID_INPUT",
            400
        );
    }

    const referenceDate = toDate(now, "now");

    return sessions.filter((session) => {
        if (userId !== undefined && session?.userId !== userId) {
            return false;
        }
        return isSessionActive(session, { now: referenceDate });
    });
}

/**
 * Updates a valid session's `lastActiveAt` timestamp and optionally extends `expiresAt`.
 *
 * @param {object} session Persisted session record.
 * @param {object} [options={}]
 * @param {string|number} [options.expiresIn] Optional sliding expiration duration.
 * @param {Date|number|string} [options.now=new Date()] Current activity timestamp.
 * @returns {object} Updated session record.
 */
export function touchSession(session, { expiresIn, now = new Date() } = {}) {
    const activeAt = toDate(now, "now");
    validateSession(session, { now: activeAt });

    const nextExpiresAt =
        expiresIn !== undefined
            ? resolveExpiration({ expiresIn, now: activeAt })
            : toDate(session.expiresAt, "expiresAt");

    return {
        ...session,
        lastActiveAt: activeAt,
        expiresAt: nextExpiresAt,
    };
}
