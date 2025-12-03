const jwt = require("jsonwebtoken");

const secret = process.env.JWT_SECRET;
const expiration = "2h";

// Middleware to check for a valid JWT
function authMiddleware(req, res, next) {
  let token = req.body?.token || req.query?.token || req.headers?.authorization;

  if (req.headers.authorization) {
    console.log("Auth header received:", req.headers.authorization);
    token = token.split(" ").pop().trim();
    console.log("Token extracted:", token);
  }

  if (!token) {
    return res.status(401).json({ message: "You must be logged in to see this!" });
  }

  try {
    const { data } = jwt.verify(token, secret, { maxAge: expiration });
    console.log("Decoded user:", data);
    req.user = data;
    next();
  } catch (err) {
    console.error("Token verification failed:", err.message);
    return res.status(401).json({ message: "Invalid token" });
  }
}

// Middleware to restrict access to admins only
function adminOnly(req, res, next) {
  if (req.user && req.user.role === "admin") {
    next();
  } else {
    res.status(403).json({ message: "Access denied. Admins only." });
  }
}

module.exports = {
  authMiddleware,
  adminOnly,
};
