import { AuthError } from "../errors/auth-error.js";

const DURATION_UNITS_MS = {
    ms: 1,
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
};

const DURATION_REGEX = /^(\d+)(ms|s|m|h|d)$/;

/**
 * Converts a Date, timestamp, or ISO string into a valid Date instance.
 *
 * @param {Date|number|string} [value=new Date()] Date input.
 * @param {string} [fieldName="date"] Field label for error context.
 * @returns {Date} Valid Date instance.
 */
export function toDate(value = new Date(), fieldName = "date") {
    const date = value instanceof Date ? new Date(value.getTime()) : new Date(value);

    if (Number.isNaN(date.getTime())) {
        throw new AuthError(
            `Invalid ${fieldName}`,
            "INVALID_INPUT",
            400
        );
    }

    return date;
}

/**
 * Parses a positive duration string (e.g. "15m", "7d") or millisecond number.
 *
 * @param {string|number} expiresIn Duration string or positive milliseconds.
 * @returns {number} Duration in milliseconds.
 */
export function parseDurationMs(expiresIn) {
    if (typeof expiresIn === "number") {
        if (!Number.isFinite(expiresIn) || expiresIn <= 0) {
            throw new AuthError(
                "Expiration duration must be a positive number of milliseconds",
                "INVALID_EXPIRATION",
                400
            );
        }

        return expiresIn;
    }

    if (typeof expiresIn === "string") {
        const match = DURATION_REGEX.exec(expiresIn.trim());
        if (!match) {
            throw new AuthError(
                "Invalid expiration duration format",
                "INVALID_EXPIRATION",
                400
            );
        }

        const amount = Number(match[1]);
        const unit = match[2];
        const ms = amount * DURATION_UNITS_MS[unit];

        if (!Number.isFinite(ms) || ms <= 0) {
            throw new AuthError(
                "Expiration duration must be greater than zero",
                "INVALID_EXPIRATION",
                400
            );
        }

        return ms;
    }

    throw new AuthError(
        "Expiration duration must be a string or positive number",
        "INVALID_EXPIRATION",
        400
    );
}

/**
 * Computes an expiration Date from a duration and reference timestamp.
 *
 * @param {object} options
 * @param {string|number} options.expiresIn Duration string or milliseconds.
 * @param {Date|number|string} [options.now=new Date()] Reference timestamp.
 * @returns {Date} Expiration Date.
 */
export function resolveExpiration({ expiresIn, now = new Date() }) {
    const baseDate = toDate(now, "now");
    const ttlMs = parseDurationMs(expiresIn);

    return new Date(baseDate.getTime() + ttlMs);
}

/**
 * Returns true if the given expiration timestamp has elapsed at or before `now`.
 *
 * @param {Date|number|string} expiresAt Expiration timestamp.
 * @param {Date|number|string} [now=new Date()] Reference timestamp.
 * @returns {boolean} Whether the timestamp is expired.
 */
export function isExpired(expiresAt, now = new Date()) {
    const expiryDate = toDate(expiresAt, "expiresAt");
    const currentDate = toDate(now, "now");

    return expiryDate.getTime() <= currentDate.getTime();
}
