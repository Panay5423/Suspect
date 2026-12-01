import { AuthError } from "../errors/auth-error.js";

export function validateUser({ email, password } = {}) {
    if (typeof email !== "string" || email.trim() === "") {
        throw new AuthError(
            "Email is required",
            "EMAIL_REQUIRED",
            400
        );
    }

    const normalizedEmail = email.trim().toLowerCase();

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailRegex.test(normalizedEmail)) {
        throw new AuthError(
            "Invalid email address",
            "INVALID_EMAIL",
            400
        );
    }

    if (typeof password !== "string" || password.length === 0) {
        throw new AuthError(
            "Password is required",
            "PASSWORD_REQUIRED",
            400
        );
    }

    if (password.length < 8) {
        throw new AuthError(
            "Password must be at least 8 characters long",
            "PASSWORD_TOO_SHORT",
            400
        );
    }

    return {
        email: normalizedEmail,
        password,
    };
}