const jwt = require("jsonwebtoken");

const JWT_SECRET = process.env.jwt_secret;

function verificarToken(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res
      .status(401)
      .json({ message: "Token não fornecido. Acesso negado." });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res
      .status(401)
      .json({ message: "Formato de token inválido. Use: Bearer <token>" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    req.userRole = decoded.userRole;
    req.username = decoded.username || decoded.email || null;
    next();
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      return res
        .status(401)
        .json({ message: "Token expirado. Faça login novamente." });
    }
    return res.status(403).json({ message: "Token inválido. Acesso negado." });
  }
}

function verificarAdmin(req, res, next) {
  if (req.userRole !== "admin") {
    return res
      .status(403)
      .json({ message: "Ação restrita a administradores." });
  }
  next();
}

module.exports = { verificarToken, verificarAdmin };
