import mysql from "mysql2/promise";
import {
  createHash,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual
} from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const COOKIE = "student_session";
const SESSION_DAYS = 30;

function reply(data, status = 200, cookie = "") {
  const headers = { "Content-Type": "application/json; charset=utf-8" };
  if (cookie) headers["Set-Cookie"] = cookie;
  return new Response(JSON.stringify(data), { status, headers });
}

function hashToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

function getCookie(request, name) {
  const cookies = request.headers.get("cookie") || "";
  const item = cookies.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
}

function sessionCookie(token) {
  return `${COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 24 * 60 * 60}`;
}

async function startSession(db, studentId) {
  const token = randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000)
    .toISOString().slice(0, 19).replace("T", " ");
  await db.execute(
    "INSERT INTO sessions (token_hash, student_id, expires_at) VALUES (?, ?, ?)",
    [hashToken(token), studentId, expires]
  );
  return token;
}

async function currentStudent(db, request) {
  const token = getCookie(request, COOKIE);
  if (!token) return null;

  const [rows] = await db.execute(
    `SELECT st.id, st.first_name, st.last_name, st.direction, st.country, st.city, st.avatar_data
     FROM sessions se
     JOIN students st ON st.id = se.student_id
     WHERE se.token_hash = ? AND se.expires_at > NOW()
     LIMIT 1`,
    [hashToken(token)]
  );
  return rows[0] || null;
}

async function makePasswordHash(password) {
  const salt = randomBytes(16).toString("hex");
  const key = await scrypt(password, salt, 64);
  return `${salt}:${key.toString("hex")}`;
}

async function checkPassword(password, stored) {
  const [salt, savedHex] = String(stored).split(":");
  if (!salt || !savedHex) return false;
  const saved = Buffer.from(savedHex, "hex");
  const actual = await scrypt(password, salt, saved.length);
  return saved.length === actual.length && timingSafeEqual(saved, actual);
}

export default async function handler(request) {
  let db;

  try {
    db = await mysql.createConnection({
      host: process.env.DB_HOST,
      port: Number(process.env.DB_PORT || 4000),
      user: process.env.DB_USER,
      password: process.env.DB_PASS,
      database: "test",
      ssl: { minVersion: "TLSv1.2", rejectUnauthorized: true }
    });

    if (request.method === "GET") {
      return reply({ ok: true, message: "API ishlayapti" });
    }

    if (request.method !== "POST") {
      return reply({ error: "Bu so‘rov turi qo‘llanmaydi" }, 405);
    }

    const data = await request.json();
    const action = data.action;

    if (action === "register") {
      const firstName = String(data.first_name || "").trim().slice(0, 100);
      const lastName = String(data.last_name || "").trim().slice(0, 100);
      const direction = String(data.direction || "").trim().slice(0, 150);
      const country = String(data.country || "").trim().slice(0, 100);
      const city = String(data.city || "").trim().slice(0, 100);
      const password = String(data.password || "");

      if (!firstName || !lastName || !direction || !country || !city) {
        return reply({ error: "Barcha profil maydonlarini to‘ldiring." }, 400);
      }
      if (password.length < 8) {
        return reply({ error: "Parol kamida 8 ta belgidan iborat bo‘lsin." }, 400);
      }

      const passwordHash = await makePasswordHash(password);
      const [result] = await db.execute(
        `INSERT INTO students
         (first_name, last_name, password_hash, direction, country, city)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [firstName, lastName, passwordHash, direction, country, city]
      );

      const token = await startSession(db, result.insertId);
      return reply(
        { ok: true, id: result.insertId, message: "Akkaunt yaratildi. ID raqamingizni saqlab qo‘ying." },
        201,
        sessionCookie(token)
      );
    }

    if (action === "login") {
      const id = Number(data.id);
      const password = String(data.password || "");
      if (!Number.isInteger(id) || id < 1 || !password) {
        return reply({ error: "ID va parolni kiriting." }, 400);
      }

      const [rows] = await db.execute(
        "SELECT id, password_hash FROM students WHERE id = ? LIMIT 1",
        [id]
      );
      if (!rows[0] || !(await checkPassword(password, rows[0].password_hash))) {
        return reply({ error: "ID yoki parol noto‘g‘ri." }, 401);
      }

      const token = await startSession(db, id);
      return reply({ ok: true, message: "Kirdingiz." }, 200, sessionCookie(token));
    }

    const student = await currentStudent(db, request);
    if (!student) return reply({ error: "Avval akkauntga kiring." }, 401);

    if (action === "logout") {
      const token = getCookie(request, COOKIE);
      await db.execute("DELETE FROM sessions WHERE token_hash = ?", [hashToken(token)]);
      return reply({ ok: true }, 200, `${COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);
    }

    if (action === "profile") {
      return reply({ ok: true, profile: student });
    }

    if (action === "updateProfile") {
      const firstName = String(data.first_name || "").trim().slice(0, 100);
      const lastName = String(data.last_name || "").trim().slice(0, 100);
      const direction = String(data.direction || "").trim().slice(0, 150);
      const country = String(data.country || "").trim().slice(0, 100);
      const city = String(data.city || "").trim().slice(0, 100);

      if (!firstName || !lastName || !direction || !country || !city) {
        return reply({ error: "Barcha profil maydonlarini to‘ldiring." }, 400);
      }

      await db.execute(
        `UPDATE students
         SET first_name = ?, last_name = ?, direction = ?, country = ?, city = ?
         WHERE id = ?`,
        [firstName, lastName, direction, country, city, student.id]
      );
      return reply({ ok: true, message: "Profil yangilandi." });
    }

    if (action === "messages") {
      const [rows] = await db.execute(
        `SELECT m.id, m.body, m.photo_data, m.created_at,
                st.id AS student_id, st.first_name, st.last_name,
st.direction, st.country, st.city, st.avatar_data
         FROM messages m
         JOIN students st ON st.id = m.student_id
         ORDER BY m.id DESC LIMIT 100`
      );
      return reply({ ok: true, messages: rows.reverse() });
    }

    if (action === "sendMessage") {
      const text = String(data.body || "").trim().slice(0, 2000);
      const photo = data.photo_data ? String(data.photo_data) : null;

      if (photo && (!photo.startsWith("data:image/") || photo.length > 900000)) {
        return reply({ error: "Rasm juda katta yoki formati mos emas." }, 400);
      }
      if (!text && !photo) {
        return reply({ error: "Xabar yozing yoki rasm tanlang." }, 400);
      }

      await db.execute(
        "INSERT INTO messages (student_id, body, photo_data) VALUES (?, ?, ?)",
        [student.id, text || null, photo]
      );
      return reply({ ok: true, message: "Xabar yuborildi." }, 201);
    }

    return reply({ error: "So‘rov topilmadi." }, 400);
  } catch (error) {
    console.error("API xatosi:", error.code || error.message);
    return reply({ error: "Serverda xato yuz berdi." }, 500);
  } finally {
    if (db) await db.end();
  }
}
