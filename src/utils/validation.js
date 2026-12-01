import { AuthError } from "../errors/auth-error.js";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Validates that a user identifier is a non-empty string or finite number.
 *
 * @param {string|number} userId User identifier.
 * @returns {string|number} Validated user identifier.
 */
export function assertValidUserId(userId) {
    const isValidString = typeof userId === "string" && userId.trim().length > 0;
    const isValidNumber = typeof userId === "number" && Number.isFinite(userId);

    if (!isValidString && !isValidNumber) {
        throw new AuthError(
            "User ID is required",
            "USER_ID_REQUIRED",
            400
        );
    }

    return userId;
}

/**
 * Validates and normalizes an email address.
 *
 * @param {string} email Raw email input.
 * @returns {string} Normalized lowercase email address.
 */
export function validateEmail(email) {
    if (typeof email !== "string" || email.trim() === "") {
        throw new AuthError(
            "Email is required",
            "EMAIL_REQUIRED",
            400
        );
    }

    const normalizedEmail = email.trim().toLowerCase();

    if (!EMAIL_REGEX.test(normalizedEmail)) {
        throw new AuthError(
            "Invalid email address",
            "INVALID_EMAIL",
            400
        );
    }

    return normalizedEmail;
}

/**
 * Validates a plain-text password against minimum strength rules.
 *
 * @param {string} password Raw password input.
 * @returns {string} Validated password string.
 */
export function validatePassword(password) {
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

    return password;
}
