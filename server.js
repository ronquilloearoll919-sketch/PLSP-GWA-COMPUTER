const express = require('express');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const SECRET = 'plsp-grade-secret-2026';
const SALT_ROUNDS = 10;
const DB_PATH = 'grades.db';

let db;

async function initDB() {
  const SQL = await initSqlJs();
  if (fs.existsSync(DB_PATH)) {
    db = new SQL.Database(fs.readFileSync(DB_PATH));
  } else {
    db = new SQL.Database();
  }
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_number TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT CHECK(role IN ('student','teacher')) NOT NULL DEFAULT 'student',
      full_name TEXT DEFAULT ''
    )
  `);
  db.run(`
    CREATE TABLE IF NOT EXISTS grades (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_number TEXT NOT NULL,
      subject_name TEXT NOT NULL,
      units INTEGER NOT NULL,
      grade REAL NOT NULL,
      FOREIGN KEY (student_number) REFERENCES users(student_number)
    )
  `);
  saveDB();
}

function saveDB() {
  fs.writeFileSync(DB_PATH, Buffer.from(db.export()));
}

function seedData() {
  const cnt = db.exec("SELECT COUNT(*) FROM users");
  if (cnt[0].values[0][0] === 0) {
    const users = [
      ['24-15145', bcrypt.hashSync('student123', SALT_ROUNDS), 'student', 'Juan dela Cruz'],
      ['24-15146', bcrypt.hashSync('student123', SALT_ROUNDS), 'student', 'Maria Santos'],
      ['24-15147', bcrypt.hashSync('student123', SALT_ROUNDS), 'student', 'Jose Rizal'],
      ['teacher', bcrypt.hashSync('teacher123', SALT_ROUNDS), 'teacher', 'Prof. Dela Rosa']
    ];
    const stmt = db.prepare("INSERT INTO users (student_number, password_hash, role, full_name) VALUES (?,?,?,?)");
    for (const u of users) stmt.run(u);
    stmt.free();
    const grades = [
      ['24-15145', 'Calculus 1', 3, 1.25],
      ['24-15145', 'Physics 1', 4, 1.50],
      ['24-15145', 'English 1', 3, 1.75],
      ['24-15145', 'PE 1', 2, 1.00],
      ['24-15146', 'Calculus 1', 3, 2.00],
      ['24-15146', 'Physics 1', 4, 2.50],
    ];
    const gstmt = db.prepare("INSERT INTO grades (student_number, subject_name, units, grade) VALUES (?,?,?,?)");
    for (const g of grades) gstmt.run(g);
    gstmt.free();
    saveDB();
  }
}

function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(header.split(' ')[1], SECRET);
    next();
  } catch (e) { return res.status(401).json({ error: 'Invalid token' }); }
}

app.post('/api/login', (req, res) => {
  const { student_number, password } = req.body;
  if (!student_number || !password) return res.status(400).json({ error: 'Missing fields' });
  const result = db.exec("SELECT * FROM users WHERE student_number = ?", [student_number]);
  if (result.length === 0 || result[0].values.length === 0) return res.status(401).json({ error: 'User not found' });
  const u = result[0].values[0];
  const user = { id: u[0], student_number: u[1], password_hash: u[2], role: u[3], full_name: u[4] };
  if (!bcrypt.compareSync(password, user.password_hash)) return res.status(401).json({ error: 'Wrong password' });
  const token = jwt.sign({ id: user.id, student_number: user.student_number, role: user.role, full_name: user.full_name }, SECRET, { expiresIn: '8h' });
  res.json({ token, user: { student_number: user.student_number, role: user.role, full_name: user.full_name } });
});

// Get own grades (student) or any student's grades (teacher via ?student_number=)
app.get('/api/grades', authenticate, (req, res) => {
  let result;
  if (req.user.role === 'teacher' && req.query.student_number) {
    result = db.exec("SELECT * FROM grades WHERE student_number = ? ORDER BY subject_name", [req.query.student_number]);
  } else if (req.user.role === 'teacher') {
    result = db.exec("SELECT * FROM grades ORDER BY student_number, subject_name");
  } else {
    result = db.exec("SELECT * FROM grades WHERE student_number = ? ORDER BY subject_name", [req.user.student_number]);
  }
  const rows = result.length > 0 ? result[0].values.map(r => ({ id: r[0], student_number: r[1], subject_name: r[2], units: r[3], grade: r[4] })) : [];
  res.json(rows);
});

// Save grades (student)
app.post('/api/grades', authenticate, (req, res) => {
  if (req.user.role !== 'student') return res.status(403).json({ error: 'Only students can save grades' });
  const { subjects } = req.body; // array of { subject_name, units, grade }
  if (!Array.isArray(subjects)) return res.status(400).json({ error: 'Invalid data' });
  // Replace all grades for this student
  db.run("DELETE FROM grades WHERE student_number = ?", [req.user.student_number]);
  const stmt = db.prepare("INSERT INTO grades (student_number, subject_name, units, grade) VALUES (?,?,?,?)");
  for (const s of subjects) {
    stmt.run([req.user.student_number, s.name, s.units, s.grade]);
  }
  stmt.free();
  saveDB();
  res.json({ message: 'Grades saved' });
});

// Get student list (teacher)
app.get('/api/students', authenticate, (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Forbidden' });
  const result = db.exec("SELECT student_number, full_name FROM users WHERE role='student' ORDER BY student_number");
  const students = result.length > 0 ? result[0].values.map(r => ({ student_number: r[0], full_name: r[1] })) : [];
  res.json(students);
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

const PORT = process.env.PORT || 3000;
initDB().then(() => { seedData(); app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`)); });