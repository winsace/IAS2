const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { validationResult } = require('express-validator');
const pool = require('../config/db');
const User = require('../models/userModel');
const logger = require('../middleware/logger');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const saltRounds = 10;

// Register
async function register(req, res) {
  await User.init();
  const { email, password, role } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Missing email or password' });
  const existing = await User.findByEmail(email);
  if (existing) return res.status(400).json({ error: 'User already exists' });
  const hash = await bcrypt.hash(password, saltRounds);
  const user = await User.createUser({ email, password: hash, role });
  logger.info(`User registered: ${email} role=${role}`);
  res.json({ message: 'User registered' });
}

// Login
async function login(req, res) {
  await User.init();
  const { email, password } = req.body;
  const user = await User.findByEmail(email);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await bcrypt.compare(password, user.password || '');
  if (!ok) {
    logger.warn(`Failed login for ${email}`);
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  if (user.mfa_secret) {
    logger.info(`User login requires MFA: ${email}`);
    return res.json({ mfa_required: true, email: user.email });
  }
  const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, process.env.JWT_SECRET || 'secret', { expiresIn: process.env.JWT_EXPIRES_IN || '1h' });
  logger.info(`User logged in: ${email} role=${user.role}`);
  res.json({ token });
}

// Google OAuth via passport
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID || '',
  clientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
  callbackURL: process.env.GOOGLE_CALLBACK_URL || '/api/auth/google/callback'
}, async (accessToken, refreshToken, profile, done) => {
  try {
    await User.init();
    const email = profile.emails && profile.emails[0] && profile.emails[0].value;
    let user = await User.findByGoogleId(profile.id);
    if (!user && email) user = await User.findByEmail(email);
    if (!user) {
      user = await User.createUser({ email, googleId: profile.id, role: 'Employee' });
      logger.info(`Created user from Google: ${email}`);
    } else {
      logger.info(`Found user for Google login: ${email}`);
    }
    done(null, user);
  } catch (err) {
    done(err, null);
  }
}));
passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser(async (id, done) => {
  try {
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [id]);
    done(null, rows[0]);
  } catch (err) {
    done(err);
  }
});
function googleAuthInit() { return passport.authenticate('google', { scope: ['profile','email'] }); }
function googleAuthCallback(req, res, next) {
  passport.authenticate('google', { session: false }, (err, user, info) => {
    if (err || !user) return res.status(401).json({ error: 'Google authentication failed' });
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, process.env.JWT_SECRET || 'secret', { expiresIn: process.env.JWT_EXPIRES_IN || '1h' });
    res.json({ token });
  })(req, res, next);
}

// MFA setup & verify
async function setupMfa(req, res) {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Missing email' });
  await User.init();
  const user = await User.findByEmail(email);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const secret = speakeasy.generateSecret({ name: `MotorPH OneSuite (${email})` });
  await require('../config/db').query('UPDATE users SET mfa_secret = ? WHERE id = ?', [secret.base32, user.id]);
  const qrData = await qrcode.toDataURL(secret.otpauth_url);
  logger.info(`MFA setup initiated for ${email}`);
  res.json({ qr: qrData, secret: secret.base32 });
}
async function verifyMfa(req, res) {
  const { email, token } = req.body;
  if (!email || !token) return res.status(400).json({ error: 'Missing email or token' });
  await User.init();
  const user = await User.findByEmail(email);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (!user.mfa_secret) return res.status(400).json({ error: 'MFA not set up for this user' });
  const verified = speakeasy.totp.verify({ secret: user.mfa_secret, encoding: 'base32', token, window: 1 });
  if (!verified) {
    logger.warn(`Failed MFA verification for ${email}`);
    return res.status(401).json({ error: 'Invalid MFA token' });
  }
  const tokenJwt = jwt.sign({ id: user.id, email: user.email, role: user.role }, process.env.JWT_SECRET || 'secret', { expiresIn: process.env.JWT_EXPIRES_IN || '1h' });
  logger.info(`User MFA verified and logged in: ${email}`);
  res.json({ token: tokenJwt });
}

module.exports = { register, login, googleAuthInit, googleAuthCallback, setupMfa, verifyMfa };