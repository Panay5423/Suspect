import { validateEmail, validatePassword } from "../utils/validation.js";

export function validateUser({ email, password } = {}) {
    const normalizedEmail = validateEmail(email);
    const validatedPassword = validatePassword(password);

    return {
        email: normalizedEmail,
        password: validatedPassword,
    };
}