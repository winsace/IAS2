const express = require('express');
const router = express.Router();
const { register, login, googleAuthInit, googleAuthCallback, setupMfa, verifyMfa } = require('../controllers/authController');
const { body } = require('express-validator');
const { verifyJWT } = require('../middleware/jwtMiddleware');
const { requireRole } = require('../middleware/roleMiddleware');

router.post('/register',
  body('email').isEmail(),
  body('password').isLength({ min: 8 })
    .matches(/[A-Z]/).withMessage('must contain uppercase')
    .matches(/[a-z]/).withMessage('must contain lowercase')
    .matches(/[0-9]/).withMessage('must contain number')
    .matches(/[^A-Za-z0-9]/).withMessage('must contain special char'),
  register
);

router.post('/login', login);
router.post('/setup-mfa', setupMfa);
router.post('/verify-mfa', verifyMfa);

router.get('/google', googleAuthInit());
router.get('/google/callback', googleAuthCallback);

router.get('/protected', verifyJWT, requireRole(['HR','IT','Payroll','Employee']), (req, res) => {
  res.json({ message: 'You have access to protected data', user: req.user });
});

module.exports = router;