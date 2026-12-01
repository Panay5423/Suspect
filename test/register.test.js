import { describe, it, expect } from "vitest";
import { registerUser } from "../src/auth/register.js";

describe("Suspect Registration", () => {
    it("should register a user with a hashed password", async () => {
        const user = await registerUser({
            email: "TEST@example.com",
            password: "password123",
        });

        expect(user.email).toBe("test@example.com");
        expect(user.passwordHash).toBeDefined();
        expect(user.passwordHash).not.toBe("password123");
    });

    it("should not return the plain password", async () => {
        const user = await registerUser({
            email: "test@example.com",
            password: "password123",
        });

        expect(user).not.toHaveProperty("password");
        expect(user.passwordHash).not.toBe("password123");
    });

    it("should reject an invalid email", async () => {
        await expect(
            registerUser({
                email: "invalid-email",
                password: "password123",
            })
        ).rejects.toThrow();
    });

    it("should reject a short password", async () => {
        await expect(
            registerUser({
                email: "test@example.com",
                password: "123",
            })
        ).rejects.toThrow();
    });

    it("should reject missing email or password", async () => {
        await expect(
            registerUser({
                password: "password123",
            })
        ).rejects.toThrow();

        await expect(
            registerUser({
                email: "test@example.com",
            })
        ).rejects.toThrow();
    });
});