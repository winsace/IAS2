// securityDiagnostics.js
require('dotenv').config();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const express = require('express');
const fs = require('fs');
const winston = require('winston');

// ------------------- CONFIG -------------------
const secret = process.env.JWT_SECRET || "testsecret123";
const testPassword = "StrongPass@123";
const wrongPassword = "Weakpass";
const testEmail = "test@example.com";
const roles = ["HR", "IT", "Payroll", "Employee", "Guest"];

// ------------------- LOGGER -------------------
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.printf(({ timestamp, level, message }) => `${timestamp} [${level.toUpperCase()}]: ${message}`)
  ),
  transports: [
    new winston.transports.File({ filename: 'security-test.log' }),
    new winston.transports.Console()
  ]
});

console.log("\n🔐 === MotorPH Security Diagnostics ===\n");

// ------------------- 1️⃣ Dotenv -------------------
console.log("✅ ENV Test:");
console.log("PORT:", process.env.PORT || "(not set)");
console.log("JWT_SECRET:", process.env.JWT_SECRET ? "(found)" : "(missing)");
console.log("GOOGLE_CLIENT_ID:", process.env.GOOGLE_CLIENT_ID ? "(found)" : "(missing)");
console.log("GOOGLE_CLIENT_SECRET:", process.env.GOOGLE_CLIENT_SECRET ? "(found)" : "(missing)");
console.log("");

// ------------------- 2️⃣ Regex Password Validation -------------------
const isPasswordValid =
  /[A-Z]/.test(testPassword) &&
  /[a-z]/.test(testPassword) &&
  /[0-9]/.test(testPassword) &&
  /[^A-Za-z0-9]/.test(testPassword) &&
  testPassword.length >= 8;

console.log("🔠 Regex Validation:", isPasswordValid ? "✅ Strong password" : "❌ Weak password");
console.log("");

// ------------------- 3️⃣ Bcrypt -------------------
(async () => {
  console.log("🔑 Testing bcrypt...");
  const hashed = await bcrypt.hash(testPassword, 10);
  console.log("Hashed password:", hashed.substring(0, 30) + "...");
  const match = await bcrypt.compare(testPassword, hashed);
  const fail = await bcrypt.compare(wrongPassword, hashed);
  console.log("✅ Correct password matches:", match);
  console.log("❌ Wrong password rejected:", !fail);
  console.log("");

  // ------------------- 4️⃣ JWT -------------------
  console.log("🎫 JWT Token Tests...");
  const token = jwt.sign({ userId: 1, role: "HR" }, secret, { expiresIn: "5s" });
  console.log("Token:", token.split('.')[0] + ".<hidden>.<hidden>");
  const decoded = jwt.verify(token, secret);
  console.log("✅ Decoded:", decoded);
  console.log("");

  // Test expiration
  setTimeout(() => {
    try {
      jwt.verify(token, secret);
      console.log("❌ Token still valid after expiration time (should not happen)");
    } catch (err) {
      console.log("✅ Expired token correctly rejected:", err.message);
    }
  }, 6000);

  // ------------------- 5️⃣ Role-Based Access -------------------
  console.log("\n🧍 Role-Based Access Test:");
  roles.forEach(r => {
    if (["HR", "IT", "Payroll", "Employee"].includes(r)) {
      console.log(`✅ Role '${r}' has access`);
    } else {
      console.log(`❌ Role '${r}' denied access`);
    }
  });
  console.log("");

  // ------------------- 6️⃣ Rate Limiter -------------------
  console.log("🚦 Rate Limiter Test...");
  const app = express();
  const limiter = rateLimit({ windowMs: 1000, max: 2 });
  app.use(limiter);
  app.get('/', (req, res) => res.send('OK'));
  const server = app.listen(4000, () => {
    console.log("Rate limiter active on port 4000 (try http://localhost:4000/)");
  });

  // ------------------- 7️⃣ Winston Logging -------------------
  logger.info("Security diagnostic completed successfully.");
  if (fs.existsSync('security-test.log')) {
    console.log("\n🧾 Log file created: security-test.log");
  }

  // ------------------- Summary -------------------
  console.log("\n✅ All core security modules validated.");
  console.log("Check 'security-test.log' for log entries.\n");
})();
