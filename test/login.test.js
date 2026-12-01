import { describe, it, expect } from "vitest";
import { loginUser } from "../src/auth/login.js";
import { hashPassword } from "../src/password/hash.js";

const secret = "my-super-secret-key-for-suspect-core-testing";

describe("Suspect Login", () => {
    it("should login with correct password and return access token", async () => {
        const passwordHash = await hashPassword("password123");

        const result = await loginUser({
            user: {
                id: "user-123",
                email: "test@example.com",
                passwordHash,
            },
            password: "password123",
            secret,
        });

        expect(result.userId).toBe("user-123");
        expect(result.accessToken).toBeDefined();
        expect(result.tokenType).toBe("Bearer");
        expect(result.expiresIn).toBe("15m");
    });

    it("should reject an incorrect password", async () => {
        const passwordHash = await hashPassword("password123");

        await expect(
            loginUser({
                user: {
                    id: "user-123",
                    passwordHash,
                },
                password: "wrong-password",
                secret,
            })
        ).rejects.toMatchObject({
            code: "INVALID_CREDENTIALS",
            statusCode: 401,
        });
    });

    it("should reject an invalid user", async () => {
        await expect(
            loginUser({
                user: null,
                password: "password123",
                secret,
            })
        ).rejects.toMatchObject({
            code: "INVALID_CREDENTIALS",
            statusCode: 401,
        });
    });

    it("should reject missing password", async () => {
        const passwordHash = await hashPassword("password123");

        await expect(
            loginUser({
                user: {
                    id: "user-123",
                    passwordHash,
                },
                secret,
            })
        ).rejects.toMatchObject({
            code: "INVALID_CREDENTIALS",
            statusCode: 401,
        });
    });
});