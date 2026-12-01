import { describe, it, expect } from "vitest";
import {
    createSession,
    createRefreshToken,
    logout,
    revokeSession,
    revokeAllUserSessions,
    isSessionRevoked,
    isTokenRevoked,
    AuthError,
} from "../src/index.js";

describe("Suspect Logout and Revocation Module", () => {
    it("should revoke current session and refresh token on logout", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const t1 = new Date("2026-01-01T00:15:00.000Z");

        const session = createSession({ userId: "user-1", now: t0 });
        const { record: refreshToken } = createRefreshToken({
            userId: "user-1",
            sessionId: session.id,
            now: t0,
        });

        const result = logout({
            session,
            refreshToken,
            now: t1,
        });

        expect(result.revokedAt).toEqual(t1);
        expect(isSessionRevoked(result.revokedSession)).toBe(true);
        expect(isTokenRevoked(result.revokedRefreshToken)).toBe(true);
        expect(result.revokedSession.revokedReason).toBe("logout");
        expect(result.revokedRefreshToken.revokedReason).toBe("logout");
    });

    it("should revoke all sessions for a user while optionally keeping the current session", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const t1 = new Date("2026-01-01T00:20:00.000Z");

        const s1 = createSession({ userId: "user-1", now: t0 });
        const s2 = createSession({ userId: "user-1", now: t0 });
        const s3 = createSession({ userId: "user-2", now: t0 });

        const { sessions, revokedSessions, revokedCount } =
            revokeAllUserSessions([s1, s2, s3], {
                userId: "user-1",
                exceptSessionId: s1.id,
                now: t1,
            });

        expect(revokedCount).toBe(1);
        expect(revokedSessions).toHaveLength(1);
        expect(revokedSessions[0].id).toBe(s2.id);
        expect(isSessionRevoked(sessions[0])).toBe(false);
        expect(isSessionRevoked(sessions[1])).toBe(true);
        expect(isSessionRevoked(sessions[2])).toBe(false);
    });

    it("should check token revocation against persisted records and revocation sets", () => {
        const { token, record } = createRefreshToken({ userId: "user-1" });

        expect(isTokenRevoked(record)).toBe(false);
        expect(
            isTokenRevoked(record, { revokedSet: new Set([record.id]) })
        ).toBe(true);
        expect(
            isTokenRevoked(token, { revokedSet: [record.tokenHash] })
        ).toBe(true);
        expect(
            isTokenRevoked("jti-123", { revokedSet: new Set(["jti-123"]) })
        ).toBe(true);
        expect(
            isTokenRevoked("jti-999", { revokedSet: new Set(["jti-123"]) })
        ).toBe(false);
    });

    it("should validate inputs for logout and revocation helpers", () => {
        expect(() => logout()).toThrow(AuthError);
        expect(() => revokeSession(null)).toThrow(AuthError);
        expect(() => revokeAllUserSessions("not-an-array", { userId: "u1" })).toThrow(
            AuthError
        );
        expect(() => isSessionRevoked(null)).toThrow(AuthError);
        expect(() => isTokenRevoked(null)).toThrow(AuthError);
        expect(() => isTokenRevoked("jti-123")).toThrow(AuthError);
    });
});
