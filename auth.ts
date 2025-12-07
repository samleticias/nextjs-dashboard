export const runtime = "nodejs";

import NextAuth from "next-auth";
import Credentials from "next-auth/providers/credentials";
import { authConfig } from "./auth.config";
import { z } from "zod";
import bcrypt from "bcrypt";
import type { User } from "@/app/lib/definitions";

async function getPool() {
  const pkg = await import("pg");
  return new pkg.Pool({
    connectionString: process.env.POSTGRES_URL,
  });
}

async function getUser(email: string): Promise<User | undefined> {
  try {
    const pool = await getPool();

    const result = await pool.query<User>(
      "SELECT * FROM users WHERE email = $1 LIMIT 1",
      [email]
    );

    return result.rows[0];
  } catch (error) {
    console.error("Failed to fetch user:", error);
    throw new Error("Failed to fetch user.");
  }
}

export const { auth, signIn, signOut } = NextAuth({
  ...authConfig,
  providers: [
    Credentials({
      async authorize(credentials) {
        // validação das credenciais
        const parsed = z
          .object({
            email: z.string().email(),
            password: z.string().min(6),
          })
          .safeParse(credentials);

        if (!parsed.success) return null;

        const { email, password } = parsed.data;

        // busca usuário no banco
        const user = await getUser(email);
        if (!user) return null;

        // compara senha
        const ok = await bcrypt.compare(password, user.password);
        if (ok) return user;

        return null;
      },
    }),
  ],
});