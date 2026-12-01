import { describe, it, expect } from "vitest";
import {
    createPasswordResetToken,
    preparePasswordReset,
    hashPasswordResetToken,
    verifyPasswordResetToken,
    consumePasswordResetToken,
    resetPassword,
    verifyPassword,
    AuthError,
} from "../src/index.js";

describe("Suspect Password Reset Module", () => {
    it("should generate a hashed single-use password reset token", () => {
        const now = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createPasswordResetToken({
            userId: "user-123",
            expiresIn: "15m",
            now,
        });

        expect(typeof token).toBe("string");
        expect(record.userId).toBe("user-123");
        expect(record.tokenHash).toBe(hashPasswordResetToken(token));
        expect(record.tokenHash).not.toBe(token);
        expect(record.usedAt).toBeNull();
        expect(record.expiresAt.toISOString()).toBe(
            "2026-01-01T00:15:00.000Z"
        );
    });

    it("should avoid revealing whether an account exists in preparePasswordReset", () => {
        const missing = preparePasswordReset({ user: null });
        const found = preparePasswordReset({ user: { id: "user-123" } });

        expect(missing.shouldSend).toBe(false);
        expect(missing.token).toBeNull();
        expect(missing.record).toBeNull();

        expect(found.shouldSend).toBe(true);
        expect(typeof found.token).toBe("string");
        expect(found.record.userId).toBe("user-123");

        // Identical user-facing message regardless of account existence
        expect(missing.message).toBe(found.message);
    });

    it("should complete password reset, hash new password with Argon2id, and prevent token reuse", async () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const t1 = new Date("2026-01-01T00:05:00.000Z");

        const { token, record } = createPasswordResetToken({
            userId: "user-123",
            expiresIn: "15m",
            now: t0,
        });

        const result = await resetPassword({
            token,
            storedToken: record,
            newPassword: "new-strong-password-123",
            now: t1,
        });

        expect(result.userId).toBe("user-123");
        expect(result.passwordHash).not.toBe("new-strong-password-123");
        expect(
            await verifyPassword("new-strong-password-123", result.passwordHash)
        ).toBe(true);
        expect(result.consumedTokenRecord.usedAt).toEqual(t1);

        // Single-use enforcement: reusing the consumed token must fail
        await expect(
            resetPassword({
                token,
                storedToken: result.consumedTokenRecord,
                newPassword: "another-password-456",
                now: t1,
            })
        ).rejects.toMatchObject({
            code: "RESET_TOKEN_USED",
            statusCode: 400,
        });
    });

    it("should reject expired, invalid, or weak-password reset attempts", async () => {
        const t0 = new Date("2026-01-01T00:00:00.000Z");
        const { token, record } = createPasswordResetToken({
            userId: "user-123",
            expiresIn: "10m",
            now: t0,
        });

        expect(() =>
            verifyPasswordResetToken({
                token: "tampered-token",
                storedToken: record,
                now: t0,
            })
        ).toThrowError(
            expect.objectContaining({
                code: "INVALID_RESET_TOKEN",
                statusCode: 400,
            })
        );

        expect(() =>
            verifyPasswordResetToken({
                token,
                storedToken: record,
                now: new Date("2026-01-01T00:10:00.000Z"),
            })
        ).toThrowError(
            expect.objectContaining({
                code: "RESET_TOKEN_EXPIRED",
                statusCode: 400,
            })
        );

        await expect(
            resetPassword({
                token,
                storedToken: record,
                newPassword: "short",
                now: t0,
            })
        ).rejects.toMatchObject({
            code: "PASSWORD_TOO_SHORT",
            statusCode: 400,
        });

        const consumed = consumePasswordResetToken(record, { now: t0 });
        expect(() => consumePasswordResetToken(consumed, { now: t0 })).toThrow(
            AuthError
        );
    });
});
