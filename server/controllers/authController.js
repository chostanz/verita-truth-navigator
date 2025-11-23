import jwt from "jsonwebtoken";
import { supabase } from "../supabaseClient.js";
export const register = async (req, res) => {
    const { email, password, username } = req.body;

    // 1. CREATE USER DI SUPABASE AUTH
    const { data: authUser, error: signUpError } =
        await supabase.auth.signUp({
            email,
            password
        });

    if (signUpError) {
        return res.status(400).json({ message: signUpError.message });
    }

    const userId = authUser.user.id;

    // 2. MASUKKAN KE TABLE PROFILES
    const { error: profileError } = await supabase
        .from("profiles")
        .insert([
            {
                id: userId,
                username: username,
                role: "user"
            }
        ]);

    if (profileError) {
        return res.status(400).json({ message: profileError.message });
    }

    return res.json({ message: "Register success", userId });
};


export const login = async (req, res) => {
    const { email, password } = req.body;

    // 1. LOGIN SUPABASE AUTH
    const { data: loginUser, error: loginError } =
        await supabase.auth.signInWithPassword({
            email,
            password
        });

    if (loginError) {
        return res.status(400).json({ message: loginError.message });
    }

    const authUser = loginUser.user;

    // 2. GET ROLE DARI TABLE PROFILES
    const { data: profile } = await supabase
        .from("profiles")
        .select("*")
        .eq("id", authUser.id)
        .single();

    // 3. BUAT JWT
    const token = jwt.sign(
        {
            id: authUser.id,
            role: profile.role
        },
        process.env.JWT_SECRET,
        { expiresIn: "1h" }
    );

    return res.json({
        message: "Login success",
        token,
        role: profile.role,
        username: profile.username
    });
};


export const verifyAdmin = (req, res) => {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            message: "Access denied, admin only"
        });
    }

    res.json({ message: "Admin verified" });
};
