import { hashPassword, verifyPassword } from "../src/password/hash";
import { describe, it, expect } from "vitest";


describe("Suspect Password Module", () => {
    it("should hash a password", async () => {
        const hash = await hashPassword("my-secret-password");

        expect(hash).not.toBe("my-secret-password");
    });

    it("should verify a correct password", async () => {
        const hash = await hashPassword("my-secret-password");

        expect(
            await verifyPassword("my-secret-password", hash)
        ).toBe(true);
    });

    it("should reject an incorrect password", async () => {
        const hash = await hashPassword("my-secret-password");

        expect(
            await verifyPassword("wrong-password", hash)
        ).toBe(false);
    });
});