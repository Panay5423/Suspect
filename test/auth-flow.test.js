import { describe, it, expect } from "vitest";
import {
    registerUser,
    createEmailVerificationToken,
    verifyEmail,
    loginUser,
    verifyAccessToken,
    createSession,
    validateSession,
    createRefreshToken,
    rotateRefreshToken,
    logout,
    isSessionRevoked,
    createPasswordResetToken,
    resetPassword,
    AuthError,
} from "../src/index.js";

const secret = "my-super-secret-key-for-suspect-core-testing";

describe("Suspect Complete Auth Flow", () => {
    it("should register, login, and verify access token", async () => {
        // 1. Register user
        const registeredUser = await registerUser({
            email: "test@example.com",
            password: "password123",
        });

        expect(registeredUser.email).toBe("test@example.com");
        expect(registeredUser.passwordHash).toBeDefined();

        // Simulate database assigning an ID to the user
        const savedUser = {
            id: "user-123",
            ...registeredUser,
        };

        // 2. Login user
        const loginResult = await loginUser({
            user: savedUser,
            password: "password123",
            secret,
        });

        expect(loginResult.accessToken).toBeDefined();

        // 3. Verify access token
        const tokenPayload = await verifyAccessToken(
            loginResult.accessToken,
            secret
        );

        expect(tokenPayload.userId).toBe("user-123");
    });

    it("should support email verification, session + refresh rotation, logout, and password reset", async () => {
        const registeredUser = await registerUser({
            email: "alice@example.com",
            password: "initial-password-123",
        });

        let savedUser = {
            id: "user-456",
            emailVerified: false,
            ...registeredUser,
        };

        // Verify email
        const verification = createEmailVerificationToken({
            userId: savedUser.id,
            email: savedUser.email,
        });
        const emailResult = verifyEmail({
            token: verification.token,
            storedToken: verification.record,
            email: savedUser.email,
        });
        expect(emailResult.verified).toBe(true);
        savedUser = { ...savedUser, emailVerified: true };

        // Login + create session & refresh token
        const loginResult = await loginUser({
            user: savedUser,
            password: "initial-password-123",
            secret,
        });
        expect(loginResult.accessToken).toBeDefined();

        const session = createSession({ userId: savedUser.id });
        expect(validateSession(session).valid).toBe(true);

        const refresh = createRefreshToken({
            userId: savedUser.id,
            sessionId: session.id,
        });
        const rotated = rotateRefreshToken({
            token: refresh.token,
            storedToken: refresh.record,
        });

        // Logout revokes active session & refresh token
        const loggedOut = logout({
            session,
            refreshToken: rotated.newTokenRecord,
        });
        expect(isSessionRevoked(loggedOut.revokedSession)).toBe(true);

        // Password reset updates passwordHash and invalidates old password
        const reset = createPasswordResetToken({ userId: savedUser.id });
        const resetResult = await resetPassword({
            token: reset.token,
            storedToken: reset.record,
            newPassword: "new-password-456",
        });
        savedUser = { ...savedUser, passwordHash: resetResult.passwordHash };

        await expect(
            loginUser({
                user: savedUser,
                password: "initial-password-123",
                secret,
            })
        ).rejects.toBeInstanceOf(AuthError);

        const relogin = await loginUser({
            user: savedUser,
            password: "new-password-456",
            secret,
        });
        expect(relogin.userId).toBe("user-456");
    });
});