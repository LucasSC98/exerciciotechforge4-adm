require("dotenv").config();
const express = require("express");
const path = require("path");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const userModel = require("./models/userModel");
// jsonwebtoken is used in middleware

const app = express();
const PORT = 3000;
const JWT_SECRET = process.env.jwt_secret;

// Habilitar CORS
app.use(cors());
app.use(express.json());

app.use(express.static("public"));

// Routes: auth and file (modularized)
const authRoutes = require("./routes/auth");
const fileRoutes = require("./routes/file");

app.use("/auth", authRoutes);
app.use("/file", fileRoutes);

// Cria um admin inicial para testes (username: admin / password: admin123)
if (typeof userModel.addInitialAdmin === "function") {
  userModel.addInitialAdmin();
}

app.post("/hash", express.json(), async (req, res) => {
  const senhaPura = req.body.senha;
  const saltRounds = await bcrypt.genSalt(10);
  const hash = await bcrypt.hash(senhaPura, saltRounds);
  res.status(200).json({ hash: hash });
});

app.listen(PORT, () => {
  console.log(`Servidor rodando em http://localhost:${PORT}`);
});
