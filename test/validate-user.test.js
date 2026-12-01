import { describe, it, expect } from "vitest";
import { validateUser } from "../src/auth/validate-user.js";

describe("Suspect User Validation", () => {
    it("should validate a correct user", () => {
        const user = validateUser({
            email: "  TEST@example.com ",
            password: "password123",
        });

        expect(user.email).toBe("test@example.com");
        expect(user.password).toBe("password123");
    });

    it("should reject an invalid email", () => {
        expect(() =>
            validateUser({
                email: "invalid-email",
                password: "password123",
            })
        ).toThrow();
    });

    it("should reject a missing email", () => {
        expect(() =>
            validateUser({
                password: "password123",
            })
        ).toThrow();
    });

    it("should reject a missing password", () => {
        expect(() =>
            validateUser({
                email: "test@example.com",
            })
        ).toThrow();
    });

    it("should reject a short password", () => {
        expect(() =>
            validateUser({
                email: "test@example.com",
                password: "123",
            })
        ).toThrow();
    });
});