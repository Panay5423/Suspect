import { describe, it, expect } from "vitest";
import {
    createSession,
    validateSession,
    isSessionActive,
    listActiveSessions,
    touchSession,
    revokeSession,
    AuthError,
} from "../src/index.js";

describe("Suspect Session Management Module", () => {
    it("should create unique sessions per user with metadata", () => {
        const now = new Date("2026-01-01T00:00:00.000Z");
        const sessionA = createSession({
            userId: "user-1",
            expiresIn: "7d",
            ipAddress: "203.0.113.10",
            userAgent: "Mozilla/5.0",
            metadata: { device: "laptop" },
            now,
        });
        const sessionB = createSession({
            userId: "user-1",
            expiresIn: "7d",
            metadata: { device: "phone" },
            now,
        });

        expect(sessionA.id).toBeDefined();
        expect(sessionB.id).toBeDefined();
        expect(sessionA.id).not.toBe(sessionB.id);
        expect(sessionA.userId).toBe("user-1");
        expect(sessionA.revokedAt).toBeNull();
        expect(sessionA.ipAddress).toBe("203.0.113.10");
        expect(sessionA.userAgent).toBe("Mozilla/5.0");
        expect(sessionA.metadata).toEqual({ device: "laptop" });
        expect(sessionA.expiresAt.toISOString()).toBe(
            "2026-01-08T00:00:00.000Z"
        );
    });

    it("should reject invalid session creation inputs", () => {
        expect(() => createSession()).toThrow(AuthError);
        expect(() => createSession({ userId: "   " })).toThrow(AuthError);
        expect(() =>
            createSession({ userId: "user-1", metadata: ["invalid"] })
        ).toThrow(AuthError);
        expect(() =>
            createSession({ userId: "user-1", expiresIn: "bad" })
        ).toThrow(AuthError);
    });

    it("should validate active sessions and reject expired, revoked, or malformed sessions", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const session = createSession({
            userId: "user-1",
            expiresIn: "1h",
            now: t0,
        });

        const valid = validateSession(session, {
            now: new Date("2026-01-01T00:30:00.000Z"),
        });
        expect(valid).toEqual({
            valid: true,
            sessionId: session.id,
            userId: "user-1",
            expiresAt: session.expiresAt,
        });
        expect(
            isSessionActive(session, {
                now: new Date("2026-01-01T00:30:00.000Z"),
            })
        ).toBe(true);

        // Expired
        expect(() =>
            validateSession(session, {
                now: new Date("2026-01-01T01:00:00.000Z"),
            })
        ).toThrowError(
            expect.objectContaining({
                code: "SESSION_EXPIRED",
                statusCode: 401,
            })
        );
        expect(
            isSessionActive(session, {
                now: new Date("2026-01-01T01:00:00.000Z"),
            })
        ).toBe(false);

        // Revoked
        const revoked = revokeSession(session, { now: t0 });
        expect(() => validateSession(revoked, { now: t0 })).toThrowError(
            expect.objectContaining({
                code: "SESSION_REVOKED",
                statusCode: 401,
            })
        );

        // Malformed
        expect(() => validateSession(null)).toThrowError(
            expect.objectContaining({
                code: "INVALID_SESSION",
                statusCode: 401,
            })
        );
    });

    it("should list active sessions and support sliding session updates", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const t1 = new Date("2026-01-01T00:45:00.000Z");

        const active = createSession({
            userId: "user-1",
            expiresIn: "2h",
            now: t0,
        });
        const expired = createSession({
            userId: "user-1",
            expiresIn: "30m",
            now: t0,
        });
        const revoked = revokeSession(
            createSession({ userId: "user-1", expiresIn: "2h", now: t0 }),
            { now: t0 }
        );
        const otherUser = createSession({
            userId: "user-2",
            expiresIn: "2h",
            now: t0,
        });

        const userActive = listActiveSessions(
            [active, expired, revoked, otherUser],
            { userId: "user-1", now: t1 }
        );
        expect(userActive).toHaveLength(1);
        expect(userActive[0].id).toBe(active.id);

        const touched = touchSession(active, { expiresIn: "2h", now: t1 });
        expect(touched.lastActiveAt).toEqual(t1);
        expect(touched.expiresAt.toISOString()).toBe(
            "2026-01-01T02:45:00.000Z"
        );
    });
});
