import { describe, it, expect } from "vitest";

import {
    createAccessToken,
    verifyAccessToken,
} from "../src/tokens/access-token.js";

const secret =
    "my-super-secret-key-for-suspect-core-testing";

describe("Suspect Access Token Module", () => {
    it("should create an access token", async () => {
        const token = await createAccessToken(
            "user-123",
            secret
        );

        expect(typeof token).toBe("string");
        expect(token.split(".")).toHaveLength(3);
    });

    it("should verify a valid token", async () => {
        const token = await createAccessToken(
            "user-123",
            secret
        );

        const result = await verifyAccessToken(
            token,
            secret
        );

        expect(result.userId).toBe("user-123");
        expect(result.issuedAt).toBeDefined();
        expect(result.expiresAt).toBeDefined();
    });

    it("should reject an invalid token", async () => {
        await expect(
            verifyAccessToken("invalid-token", secret)
        ).rejects.toMatchObject({
            code: "INVALID_TOKEN",
        });
    });

    it("should reject a token with the wrong secret", async () => {
        const token = await createAccessToken(
            "user-123",
            secret
        );

        await expect(
            verifyAccessToken(
                token,
                "another-secret-key-for-suspect-testing"
            )
        ).rejects.toMatchObject({
            code: "INVALID_TOKEN",
        });
    });
});