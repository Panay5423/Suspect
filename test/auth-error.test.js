import { describe, it, expect } from "vitest";
import { AuthError } from "../src/errors/auth-error.js";

describe("Suspect AuthError", () => {
    it("should create an authentication error", () => {
        const error = new AuthError(
            "Invalid credentials",
            "INVALID_CREDENTIALS",
            401
        );

        expect(error).toBeInstanceOf(Error);
        expect(error.name).toBe("AuthError");
        expect(error.message).toBe("Invalid credentials");
        expect(error.code).toBe("INVALID_CREDENTIALS");
        expect(error.statusCode).toBe(401);
    });

    it("should use default status code", () => {
        const error = new AuthError(
            "Something went wrong",
            "AUTH_ERROR"
        );

        expect(error.statusCode).toBe(401);
    });
});