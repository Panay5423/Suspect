import crypto from "node:crypto";
import { AuthError } from "../errors/auth-error.js";

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;
const DUMMY_DIGEST = Buffer.alloc(32);

/**
 * Generates a cryptographically secure URL-safe opaque token.
 *
 * @param {number} [byteLength=32] Number of random bytes (minimum 16).
 * @returns {string} Base64url-encoded token string.
 */
export function generateOpaqueToken(byteLength = 32) {
    if (
        !Number.isInteger(byteLength) ||
        byteLength < 16 ||
        byteLength > 256
    ) {
        throw new AuthError(
            "Token byteLength must be an integer between 16 and 256",
            "INVALID_INPUT",
            400
        );
    }

    return crypto.randomBytes(byteLength).toString("base64url");
}

/**
 * Generates a cryptographically random UUID v4 identifier.
 *
 * @returns {string} UUID string.
 */
export function generateId() {
    return crypto.randomUUID();
}

/**
 * Hashes a high-entropy opaque token using SHA-256.
 *
 * @param {string} token Raw opaque token.
 * @returns {string} 64-character lowercase hex digest.
 */
export function hashToken(token) {
    if (typeof token !== "string" || token.length === 0) {
        throw new AuthError(
            "Token must be a non-empty string",
            "INVALID_INPUT",
            400
        );
    }

    return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

/**
 * Compares a raw token against a stored SHA-256 hex digest in constant time.
 *
 * @param {string} token Raw opaque token.
 * @param {string} expectedHash Stored SHA-256 hex digest.
 * @returns {boolean} True if the token matches the stored digest.
 */
export function verifyTokenHash(token, expectedHash) {
    if (
        typeof token !== "string" ||
        token.length === 0 ||
        typeof expectedHash !== "string" ||
        !SHA256_HEX_REGEX.test(expectedHash)
    ) {
        crypto.timingSafeEqual(DUMMY_DIGEST, DUMMY_DIGEST);
        return false;
    }

    const actualDigest = crypto
        .createHash("sha256")
        .update(token, "utf8")
        .digest();
    const expectedDigest = Buffer.from(expectedHash, "hex");

    if (actualDigest.length !== expectedDigest.length) {
        crypto.timingSafeEqual(DUMMY_DIGEST, DUMMY_DIGEST);
        return false;
    }

    return crypto.timingSafeEqual(actualDigest, expectedDigest);
}
