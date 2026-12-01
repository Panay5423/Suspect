import { verifyPassword } from "../password/hash.js";
import { createAccessToken } from "../tokens/access-token.js";
import { AuthError } from "../errors/auth-error.js";

export async function loginUser({
    user,
    password,
    secret,
    expiresIn = "15m",
} = {}) {
    if (!user || !user.id || !user.passwordHash) {
        throw new AuthError(
            "Invalid email or password",
            "INVALID_CREDENTIALS",
            401
        );
    }

    if (typeof password !== "string" || password.length === 0) {
        throw new AuthError(
            "Invalid email or password",
            "INVALID_CREDENTIALS",
            401
        );
    }

    const isPasswordValid = await verifyPassword(
        password,
        user.passwordHash
    );

    if (!isPasswordValid) {
        throw new AuthError(
            "Invalid email or password",
            "INVALID_CREDENTIALS",
            401
        );
    }

    const accessToken = await createAccessToken(
        user.id,
        secret,
        expiresIn
    );

    return {
        userId: user.id,
        accessToken,
        tokenType: "Bearer",
        expiresIn,
    };
}