import { describe, it, expect } from "vitest";
import {
    registerUser,
    loginUser,
    verifyAccessToken,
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
});