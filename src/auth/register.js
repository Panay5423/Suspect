import { validateUser } from "./validate-user.js";
import { hashPassword } from "../password/hash.js";

export async function registerUser({ email, password } = {}) {
    // Validate required registration fields
    const validatedUser = validateUser({
        email,
        password,
    });

    // Hash the password securely
    const passwordHash = await hashPassword(
        validatedUser.password
    );

    // Return data ready for the database adapter
    return {
        email: validatedUser.email,
        passwordHash,
    };
}