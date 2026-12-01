import argon2 from "argon2";


//make password hashed 
export async function hashPassword(password) {

    if (typeof password !== "string" || password.length === 0) {
        throw new Error("Password must be a non-empty string");
    }

    return argon2.hash(password, {
        type: argon2.argon2id,
    });
}

//varify hasedh password    

export async function verifyPassword(password, hash) {
    if (typeof password !== "string" || typeof hash !== "string") {
        return false;
    }

    try {
        return await argon2.verify(hash, password);
    } catch {
        return false;
    }
}