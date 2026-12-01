import { describe, it, expect } from "vitest";
import {
    createRefreshToken,
    hashRefreshToken,
    verifyRefreshToken,
    rotateRefreshToken,
    revokeRefreshToken,
    revokeRefreshTokenFamily,
    AuthError,
} from "../src/index.js";

describe("Suspect Refresh Token Module", () => {
    it("should generate an opaque refresh token and hashed storage record", () => {
        const now = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createRefreshToken({
            userId: "user-123",
            sessionId: "session-456",
            expiresIn: "7d",
            now,
        });

        expect(typeof token).toBe("string");
        expect(token.length).toBeGreaterThanOrEqual(40);
        expect(record.id).toBeDefined();
        expect(record.userId).toBe("user-123");
        expect(record.sessionId).toBe("session-456");
        expect(record.familyId).toBeDefined();
        expect(record.tokenHash).toBe(hashRefreshToken(token));
        expect(record.tokenHash).not.toBe(token);
        expect(record).not.toHaveProperty("token");
        expect(record.revokedAt).toBeNull();
        expect(record.replacedByTokenId).toBeNull();
        expect(record.expiresAt.toISOString()).toBe(
            "2026-01-08T00:00:00.000Z"
        );
    });

    it("should reject invalid inputs when creating or hashing refresh tokens", () => {
        expect(() => createRefreshToken()).toThrow(AuthError);
        expect(() => createRefreshToken({ userId: "" })).toThrow(AuthError);
        expect(() =>
            createRefreshToken({ userId: "user-1", expiresIn: "0d" })
        ).toThrow(AuthError);
        expect(() =>
            createRefreshToken({ userId: "user-1", expiresIn: -1000 })
        ).toThrow(AuthError);
        expect(() =>
            createRefreshToken({ userId: "user-1", sessionId: "" })
        ).toThrow(AuthError);
        expect(() => hashRefreshToken("")).toThrow(AuthError);
        expect(() => hashRefreshToken(null)).toThrow(AuthError);
    });

    it("should verify a valid refresh token and reject mismatches or expired tokens", () => {
        const createdAt = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createRefreshToken({
            userId: "user-123",
            expiresIn: "1h",
            now: createdAt,
        });

        const validResult = verifyRefreshToken({
            token,
            storedToken: record,
            now: new Date("2026-01-01T00:30:00.000Z"),
        });
        expect(validResult.valid).toBe(true);
        expect(validResult.userId).toBe("user-123");

        expect(() =>
            verifyRefreshToken({
                token: "wrong-token",
                storedToken: record,
                now: new Date("2026-01-01T00:30:00.000Z"),
            })
        ).toThrowError(
            expect.objectContaining({
                code: "INVALID_REFRESH_TOKEN",
                statusCode: 401,
            })
        );

        expect(() =>
            verifyRefreshToken({
                token,
                storedToken: record,
                now: new Date("2026-01-01T01:00:00.000Z"),
            })
        ).toThrowError(
            expect.objectContaining({
                code: "REFRESH_TOKEN_EXPIRED",
                statusCode: 401,
            })
        );
    });

    it("should rotate a refresh token and detect reuse of the revoked previous token", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const t1 = new Date("2026-01-01T00:10:00.000Z");
        const t2 = new Date("2026-01-01T00:20:00.000Z");

        const initial = createRefreshToken({
            userId: "user-123",
            sessionId: "sess-1",
            expiresIn: "7d",
            now: t0,
        });

        const rotated = rotateRefreshToken({
            token: initial.token,
            storedToken: initial.record,
            expiresIn: "7d",
            now: t1,
        });

        expect(rotated.token).not.toBe(initial.token);
        expect(rotated.newTokenRecord.familyId).toBe(initial.record.familyId);
        expect(rotated.newTokenRecord.sessionId).toBe("sess-1");
        expect(rotated.revokedTokenRecord.revokedAt).toEqual(t1);
        expect(rotated.revokedTokenRecord.replacedByTokenId).toBe(
            rotated.newTokenRecord.id
        );

        // Reuse of the already-rotated token must raise REFRESH_TOKEN_REUSED
        expect(() =>
            rotateRefreshToken({
                token: initial.token,
                storedToken: rotated.revokedTokenRecord,
                now: t2,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "REFRESH_TOKEN_REUSED",
                statusCode: 401,
            })
        );

        // Revoking the family marks all tokens in the family as compromised
        const revokedFamily = revokeRefreshTokenFamily(
            [rotated.revokedTokenRecord, rotated.newTokenRecord],
            { now: t2 }
        );

        expect(revokedFamily).toHaveLength(2);
        expect(
            revokedFamily.every((item) => Boolean(item.revokedAt))
        ).toBe(true);

        // Presenting the newest token after family compromise is also rejected
        expect(() =>
            verifyRefreshToken({
                token: rotated.token,
                storedToken: revokedFamily[1],
                familyTokens: revokedFamily,
                now: t2,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "REFRESH_TOKEN_REUSED",
                statusCode: 401,
            })
        );
    });

    it("should reject a directly revoked refresh token", () => {
        const now = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createRefreshToken({
            userId: "user-123",
            now,
        });

        const revoked = revokeRefreshToken(record, { reason: "logout", now });
        expect(revoked.revokedAt).toEqual(now);
        expect(revoked.revokedReason).toBe("logout");

        expect(() =>
            verifyRefreshToken({
                token,
                storedToken: revoked,
                now,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "REFRESH_TOKEN_REVOKED",
                statusCode: 401,
            })
        );
    });
});
