// securityTest.js
require('dotenv').config();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const winston = require('winston');

// -------------------------------
// 1. Test bcrypt
// -------------------------------
const password = "StrongPass123!";
const saltRounds = 10;

bcrypt.hash(password, saltRounds, (err, hash) => {
  if (err) return console.error("❌ Bcrypt error:", err);
  console.log("✅ Hashed password:", hash);

  // Verify password
  bcrypt.compare(password, hash, (err, result) => {
    if (err) return console.error("❌ Compare error:", err);
    if (result) console.log("✅ Password matches the hash!");
    else console.log("❌ Password does not match!");
  });
});

// -------------------------------
// 2. Test JWT
// -------------------------------
const secret = process.env.JWT_SECRET || "testsecret";
const payload = { userId: 1, role: "HR" };

try {
  const token = jwt.sign(payload, secret, { expiresIn: '1h' });
  console.log("✅ JWT Token:", token);

  const decoded = jwt.verify(token, secret);
  console.log("✅ JWT Verified Payload:", decoded);
} catch (err) {
  console.error("❌ JWT verification failed:", err);
}

// -------------------------------
// 3. Test Winston Logger
// -------------------------------
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.printf(({ timestamp, level, message }) =>
      `${timestamp} [${level.toUpperCase()}] ${message}`
    )
  ),
  transports: [
    new winston.transports.Console(),
    new winston.transports.File({ filename: 'app.log' })
  ],
});

logger.info('✅ Winston logging works!');
logger.error('❌ Example error log test.');
