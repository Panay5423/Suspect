import { describe, it, expect } from "vitest";
import * as suspect from "../src/index.js";

describe("Suspect Public Exports", () => {
    it("should export all documented public APIs", () => {
        const expectedExports = [
            "hashPassword",
            "verifyPassword",
            "validateUser",
            "registerUser",
            "loginUser",
            "logout",
            "revokeSession",
            "revokeAllUserSessions",
            "isSessionRevoked",
            "isTokenRevoked",
            "createPasswordResetToken",
            "preparePasswordReset",
            "hashPasswordResetToken",
            "verifyPasswordResetToken",
            "consumePasswordResetToken",
            "resetPassword",
            "createEmailVerificationToken",
            "hashEmailVerificationToken",
            "verifyEmailVerificationToken",
            "consumeEmailVerificationToken",
            "verifyEmail",
            "createSession",
            "validateSession",
            "isSessionActive",
            "listActiveSessions",
            "touchSession",
            "createAccessToken",
            "verifyAccessToken",
            "createRefreshToken",
            "hashRefreshToken",
            "verifyRefreshToken",
            "rotateRefreshToken",
            "revokeRefreshToken",
            "revokeRefreshTokenFamily",
            "AuthError",
        ];

        for (const name of expectedExports) {
            expect(suspect[name]).toBeDefined();
        }
    });
});
