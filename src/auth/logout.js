import { AuthError } from "../errors/auth-error.js";
import { revokeRefreshToken } from "../tokens/refresh-token.js";
import { hashToken } from "../utils/crypto.js";
import { toDate } from "../utils/time.js";
import { assertValidUserId } from "../utils/validation.js";

/**
 * Marks a session record as revoked without mutating the input object.
 *
 * @param {object} session Persisted session record.
 * @param {object} [options={}]
 * @param {string} [options.reason="logout"] Revocation reason.
 * @param {Date|number|string} [options.now=new Date()] Revocation timestamp.
 * @returns {object} Updated session record.
 */
export function revokeSession(
    session,
    { reason = "logout", now = new Date() } = {}
) {
    if (
        !session ||
        typeof session !== "object" ||
        typeof session.id !== "string" ||
        session.id.trim().length === 0
    ) {
        throw new AuthError("Invalid session", "INVALID_SESSION", 400);
    }

    if (session.revokedAt) {
        return { ...session };
    }

    return {
        ...session,
        revokedAt: toDate(now, "now"),
        revokedReason: reason,
    };
}

/**
 * Marks all sessions belonging to a user as revoked (optionally preserving one session).
 *
 * @param {Array<object>} sessions Persisted session records from the application's database.
 * @param {object} [options={}]
 * @param {string|number} options.userId User identifier whose sessions should be revoked.
 * @param {string} [options.exceptSessionId] Optional session ID to keep active.
 * @param {string} [options.reason="logout_all"] Revocation reason.
 * @param {Date|number|string} [options.now=new Date()] Revocation timestamp.
 * @returns {{ sessions: Array<object>, revokedSessions: Array<object>, revokedCount: number }}
 */
export function revokeAllUserSessions(
    sessions,
    { userId, exceptSessionId, reason = "logout_all", now = new Date() } = {}
) {
    if (!Array.isArray(sessions)) {
        throw new AuthError(
            "Sessions must be an array",
            "INVALID_INPUT",
            400
        );
    }

    assertValidUserId(userId);
    const revokedAt = toDate(now, "now");
    const revokedSessions = [];
    let revokedCount = 0;

    const updatedSessions = sessions.map((session) => {
        if (!session || session.userId !== userId) {
            return session;
        }

        if (exceptSessionId !== undefined && session.id === exceptSessionId) {
            return { ...session };
        }

        const wasAlreadyRevoked = Boolean(session.revokedAt);
        const updated = revokeSession(session, { reason, now: revokedAt });
        revokedSessions.push(updated);

        if (!wasAlreadyRevoked) {
            revokedCount += 1;
        }

        return updated;
    });

    return {
        sessions: updatedSessions,
        revokedSessions,
        revokedCount,
    };
}

/**
 * Prepares revocation updates for the current session and/or refresh token during logout.
 * Note: Stateless JWT access tokens remain valid until they expire unless the application
 * checks an explicit revocation list.
 *
 * @param {object} [options={}]
 * @param {object} [options.session] Current persisted session record.
 * @param {object} [options.refreshToken] Current persisted refresh token record.
 * @param {string} [options.reason="logout"] Revocation reason.
 * @param {Date|number|string} [options.now=new Date()] Logout timestamp.
 * @returns {{ revokedSession: object|null, revokedRefreshToken: object|null, revokedAt: Date }}
 */
export function logout({
    session,
    refreshToken,
    reason = "logout",
    now = new Date(),
} = {}) {
    if (!session && !refreshToken) {
        throw new AuthError(
            "A session or refresh token record is required to logout",
            "INVALID_INPUT",
            400
        );
    }

    const revokedAt = toDate(now, "now");

    return {
        revokedSession: session
            ? revokeSession(session, { reason, now: revokedAt })
            : null,
        revokedRefreshToken: refreshToken
            ? revokeRefreshToken(refreshToken, { reason, now: revokedAt })
            : null,
        revokedAt,
    };
}

/**
 * Returns true if a persisted session record has been marked as revoked.
 *
 * @param {object} session Persisted session record.
 * @returns {boolean}
 */
export function isSessionRevoked(session) {
    if (!session || typeof session !== "object") {
        throw new AuthError("Invalid session", "INVALID_SESSION", 400);
    }

    return Boolean(session.revokedAt);
}

/**
 * Checks whether a persisted token record or token identifier/value is revoked
 * using persisted revocation fields or an application-supplied revocation set.
 *
 * @param {object|string} tokenOrRecord Persisted token record, token ID/jti, or raw token string.
 * @param {object} [options={}]
 * @param {Set<string>|Array<string>} [options.revokedSet] Optional application-managed set/array of revoked IDs, jtis, or token hashes.
 * @returns {boolean}
 */
export function isTokenRevoked(tokenOrRecord, { revokedSet } = {}) {
    if (tokenOrRecord === null || tokenOrRecord === undefined) {
        throw new AuthError(
            "Token or token record is required",
            "INVALID_INPUT",
            400
        );
    }

    const lookup =
        revokedSet instanceof Set
            ? revokedSet
            : Array.isArray(revokedSet)
              ? new Set(revokedSet)
              : null;

    if (typeof tokenOrRecord === "string") {
        if (tokenOrRecord.length === 0) {
            throw new AuthError(
                "Token or token ID must be a non-empty string",
                "INVALID_INPUT",
                400
            );
        }

        if (!lookup) {
            throw new AuthError(
                "revokedSet is required when checking a token string or ID",
                "INVALID_INPUT",
                400
            );
        }

        return (
            lookup.has(tokenOrRecord) ||
            lookup.has(hashToken(tokenOrRecord))
        );
    }

    if (typeof tokenOrRecord !== "object" || Array.isArray(tokenOrRecord)) {
        throw new AuthError(
            "Invalid token record",
            "INVALID_INPUT",
            400
        );
    }

    if (tokenOrRecord.revokedAt || tokenOrRecord.replacedByTokenId) {
        return true;
    }

    if (lookup) {
        const candidates = [
            tokenOrRecord.id,
            tokenOrRecord.jti,
            tokenOrRecord.tokenHash,
        ].filter((value) => typeof value === "string" && value.length > 0);

        return candidates.some((candidate) => lookup.has(candidate));
    }

    return false;
}
