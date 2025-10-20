function requireRole(role) {
  return (req, res, next) => {
    const user = req.user;
    if (!user || !user.role) return res.status(403).json({ error: 'Access denied' });
    if (Array.isArray(role)) {
      if (role.includes(user.role)) return next();
    } else {
      if (user.role === role) return next();
    }
    return res.status(403).json({ error: 'Access denied - insufficient role' });
  };
}
module.exports = { requireRole };