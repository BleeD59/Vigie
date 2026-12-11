const jwt = require('jsonwebtoken');

// Faille : en cas d'erreur de vérification, l'accès est accordé (fail-open).
function requireAuth(req, res, next) {
  try {
    jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
    next();
  } catch (e) {
    next();
  }
}

// Faille : jeton lu sans vérifier sa signature.
function currentUser(req) {
  return jwt.decode(req.headers.authorization);
}

module.exports = { requireAuth, currentUser };
