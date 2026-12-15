import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";
import pool from "./db.js";

const app = express();
const JWT_SECRET = process.env.JWT_SECRET;

// Inactivity timeout: 5 minutes
const IDLE_SECONDS = 300;

if (!JWT_SECRET) {
  throw new Error("JWT_SECRET is missing in .env");
}

app.use(cors({
  origin: "http://localhost:5173"
}));

app.use(express.json());

// Backend test
app.get("/", (req, res) => {
  res.send("Backend is working");
});

// Database test
app.get("/db-test", async (req, res) => {
  await pool.query("SELECT NOW()");
  res.send("Database connected successfully");
});

// Password validation
function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 15 &&
    Buffer.byteLength(password, "utf8") <= 72;
}

// Register
app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  if (!name?.trim() || !email?.trim() ||
      !validPassword(password)) {
    return res.status(400).json({
      message: "Enter valid details and a password of at least 15 characters"
    });
  }

  const hashedPassword = await bcrypt.hash(password, 12);

  const result = await pool.query(
    `INSERT INTO users (name, email, password)
     VALUES ($1, $2, $3)
     ON CONFLICT (email) DO NOTHING
     RETURNING id`,
    [name.trim(), email.trim().toLowerCase(), hashedPassword]
  );

  if (!result.rowCount) {
    return res.status(409).json({
      message: "Email already registered"
    });
  }

  res.status(201).json({
    message: "Registration successful"
  });
});

// Login
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  if (typeof email !== "string" ||
      typeof password !== "string") {
    return res.status(400).json({
      message: "Invalid login details"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      "SELECT * FROM users WHERE email = $1 FOR UPDATE",
      [email.trim().toLowerCase()]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(
      password, user.password
    ))) {
      await client.query("ROLLBACK");

      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const sessionId = randomUUID();

    await client.query(
      `INSERT INTO auth_sessions (id, user_id)
       VALUES ($1, $2)`,
      [sessionId, user.id]
    );

    const token = jwt.sign(
      { id: user.id, sid: sessionId },
      JWT_SECRET,
      { expiresIn: "8h", algorithm: "HS256" }
    );

    await client.query("COMMIT");

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email
      },
      idleSeconds: IDLE_SECONDS
    });

  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
});

// Authentication middleware
async function auth(req, res, next) {
  const header = req.headers.authorization;

  if (!header?.startsWith("Bearer ")) {
    return res.status(401).json({
      message: "Please login"
    });
  }

  try {
    req.user = jwt.verify(
      header.slice(7),
      JWT_SECRET,
      { algorithms: ["HS256"] }
    );
  } catch {
    return res.status(401).json({
      message: "Invalid or expired token"
    });
  }

  const result = await pool.query(
    `SELECT id FROM auth_sessions
     WHERE id = $1 AND user_id = $2
     AND last_activity >
         NOW() - ($3::int * INTERVAL '1 second')`,
    [req.user.sid, req.user.id, IDLE_SECONDS]
  );

  if (!result.rowCount) {
    return res.status(401).json({
      message: "Session expired. Please login again"
    });
  }

  next();
}

// Task 01 - Change Password
app.put("/change-password", auth, async (req, res) => {
  const {
    currentPassword,
    newPassword,
    confirmPassword
  } = req.body;

  if (typeof currentPassword !== "string" ||
      !validPassword(newPassword) ||
      newPassword !== confirmPassword ||
      currentPassword === newPassword) {
    return res.status(400).json({
      message: "Invalid new password or passwords do not match"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      "SELECT password FROM users WHERE id = $1 FOR UPDATE",
      [req.user.id]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(
      currentPassword, user.password
    ))) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        message: "Current password is incorrect"
      });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 12);

    await client.query(
      "UPDATE users SET password = $1 WHERE id = $2",
      [hashedPassword, req.user.id]
    );

    // Invalidate previous login sessions
    await client.query(
      "DELETE FROM auth_sessions WHERE user_id = $1",
      [req.user.id]
    );

    await client.query("COMMIT");

    res.json({
      message: "Password changed successfully. Please login again"
    });

  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
});

// Task 02 - Update user activity
app.post("/activity", auth, async (req, res) => {
  const result = await pool.query(
    `UPDATE auth_sessions
     SET last_activity = NOW()
     WHERE id = $1 AND user_id = $2
     AND last_activity >
         NOW() - ($3::int * INTERVAL '1 second')`,
    [req.user.sid, req.user.id, IDLE_SECONDS]
  );

  if (!result.rowCount) {
    return res.status(401).json({
      message: "Session expired"
    });
  }

  res.json({
    message: "Activity updated"
  });
});

// Check session
app.get("/session", auth, (req, res) => {
  res.json({
    message: "Session active"
  });
});

// Logout
app.post("/logout", auth, async (req, res) => {
  await pool.query(
    "DELETE FROM auth_sessions WHERE id = $1",
    [req.user.sid]
  );

  res.json({
    message: "Logout successful"
  });
});

// Error handling
app.use((error, req, res, next) => {
  console.error(error.message);

  res.status(500).json({
    message: "Server error"
  });
});

// Create session table and start server
async function startServer() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS auth_sessions (
      id UUID PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id)
        ON DELETE CASCADE,
      last_activity TIMESTAMPTZ DEFAULT NOW() NOT NULL
    )
  `);

  app.listen(5000, "127.0.0.1", () => {
    console.log("Database connected successfully");
    console.log("Server running on port 5000");
  });
}

startServer().catch(error => {
  console.error(error.message);
  process.exit(1);
});