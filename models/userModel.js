const pool = require('../config/db');
async function init() {
  const createTableSQL = `
  CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) UNIQUE,
    password VARCHAR(255),
    googleId VARCHAR(255),
    mfa_secret VARCHAR(255),
    role VARCHAR(50) DEFAULT 'Employee',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  ) ENGINE=InnoDB;
  `;
  await pool.query(createTableSQL);
}
async function findByEmail(email) {
  const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
  return rows[0];
}
async function findByGoogleId(googleId) {
  const [rows] = await pool.query('SELECT * FROM users WHERE googleId = ?', [googleId]);
  return rows[0];
}
async function createUser({ email, password, googleId, role }) {
  const [result] = await pool.query(
    'INSERT INTO users (email, password, googleId, role) VALUES (?, ?, ?, ?)',
    [email || null, password || null, googleId || null, role || 'Employee']
  );
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [result.insertId]);
  return rows[0];
}
module.exports = { init, findByEmail, findByGoogleId, createUser };