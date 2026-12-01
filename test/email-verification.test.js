import { describe, it, expect } from "vitest";
import {
    createEmailVerificationToken,
    hashEmailVerificationToken,
    verifyEmailVerificationToken,
    consumeEmailVerificationToken,
    verifyEmail,
    AuthError,
} from "../src/index.js";

describe("Suspect Email Verification Module", () => {
    it("should generate a hashed single-use email verification token", () => {
        const now = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createEmailVerificationToken({
            userId: "user-123",
            email: "  Alice@Example.com ",
            expiresIn: "24h",
            now,
        });

        expect(typeof token).toBe("string");
        expect(record.userId).toBe("user-123");
        expect(record.email).toBe("alice@example.com");
        expect(record.tokenHash).toBe(hashEmailVerificationToken(token));
        expect(record.tokenHash).not.toBe(token);
        expect(record.usedAt).toBeNull();
        expect(record.expiresAt.toISOString()).toBe(
            "2026-01-02T00:00:00.000Z"
        );
    });

    it("should work without an email field to avoid assuming a user schema", () => {
        const now = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createEmailVerificationToken({
            userId: "user-123",
            now,
        });

        expect(record.email).toBeNull();
        const result = verifyEmail({
            token,
            storedToken: record,
            now,
        });

        expect(result.verified).toBe(true);
        expect(result.userId).toBe("user-123");
        expect(result.email).toBeNull();
        expect(result.consumedTokenRecord.usedAt).toEqual(now);
    });

    it("should verify email and prevent single-use token reuse", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const t1 = new Date("2026-01-01T02:00:00.000Z");

        const { token, record } = createEmailVerificationToken({
            userId: "user-123",
            email: "alice@example.com",
            expiresIn: "24h",
            now: t0,
        });

        const result = verifyEmail({
            token,
            storedToken: record,
            email: "ALICE@example.com",
            now: t1,
        });

        expect(result.verified).toBe(true);
        expect(result.email).toBe("alice@example.com");
        expect(result.consumedTokenRecord.usedAt).toEqual(t1);

        expect(() =>
            verifyEmail({
                token,
                storedToken: result.consumedTokenRecord,
                now: t1,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "VERIFICATION_TOKEN_USED",
                statusCode: 400,
            })
        );
    });

    it("should reject expired, mismatched, or invalid verification tokens", () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createEmailVerificationToken({
            userId: "user-123",
            email: "alice@example.com",
            expiresIn: "1h",
            now: t0,
        });

        expect(() =>
            verifyEmailVerificationToken({
                token: "wrong-token",
                storedToken: record,
                now: t0,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "INVALID_VERIFICATION_TOKEN",
                statusCode: 400,
            })
        );

        expect(() =>
            verifyEmailVerificationToken({
                token,
                storedToken: record,
                email: "bob@example.com",
                now: t0,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "INVALID_VERIFICATION_TOKEN",
                statusCode: 400,
            })
        );

        expect(() =>
            verifyEmailVerificationToken({
                token,
                storedToken: record,
                now: new Date("2026-01-01T01:00:00.000Z"),
            })
        ).toThrowError(
            expect.objectContaining({
                code: "VERIFICATION_TOKEN_EXPIRED",
                statusCode: 400,
            })
        );

        const consumed = consumeEmailVerificationToken(record, { now: t0 });
        expect(() =>
            consumeEmailVerificationToken(consumed, { now: t0 })
        ).toThrow(AuthError);
        expect(() => hashEmailVerificationToken("")).toThrow(AuthError);
    });
});
