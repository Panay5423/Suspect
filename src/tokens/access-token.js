import { SignJWT, jwtVerify } from "jose";
import { AuthError } from "../errors/auth-error.js";


//Helper function to get the secret key
function getSecret(secret) {

    if (typeof secret !== "string" || secret.length < 32) {
        throw new Error(
            "JWT secret must be at least 32 characters long"
        );
    }

    return new TextEncoder().encode(secret);
}

//Function to create the access token

export async function createAccessToken(
    userId,
    secret,
    expiresIn = "15m"
) {
    if (!userId) {
        throw new Error("User ID is required");
    }
    if (!secret) {
        throw new Error("secret key  is required");
    }
    const key = getSecret(secret);
    return new SignJWT({})
        .setProtectedHeader({ alg: "HS256" })
        .setSubject(String(userId))
        .setIssuedAt()
        .setExpirationTime(expiresIn)
        .sign(key);
}

//Function to verify the access token

export async function verifyAccessToken(token, secret) {
    try {
        const key = getSecret(secret);

        const { payload } = await jwtVerify(token, key, {
            algorithms: ["HS256"],
        });

        return {
            userId: payload.sub,
            issuedAt: payload.iat,
            expiresAt: payload.exp,
        };
    } catch {
        throw new AuthError(
            "Invalid or expired access token",
            "INVALID_TOKEN",
            401
        );
    }
}