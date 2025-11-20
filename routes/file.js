const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const { verificarToken, verificarAdmin } = require("../middleware/auth");

const router = express.Router();

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads/"),
  filename: (req, file, cb) =>
    cb(null, Date.now() + path.extname(file.originalname)),
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024, files: 10 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype === "image/png" || file.mimetype === "image/jpeg")
      cb(null, true);
    else
      cb(
        new Error("Tipo de arquivo inválido. Apenas PNG e JPEG são permitidos.")
      );
  },
});

// Upload route (protected)
router.post(
  "/upload",
  verificarToken,
  upload.array("meusArquivos", 10),
  (req, res) => {
    try {
      if (!req.files || req.files.length === 0) {
        return res.status(400).json({ message: "Nenhum arquivo enviado." });
      }

      return res.status(200).json({
        message: `Upload realizado com sucesso! ${req.files.length} arquivo(s) recebido(s).`,
        userId: req.userId,
        username: req.username,
        files: req.files.map((file) => ({
          filename: file.filename,
          size: file.size,
        })),
      });
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Erro interno do servidor." });
    }
  }
);

// Admin delete route
router.delete("/:filename", verificarToken, verificarAdmin, (req, res) => {
  const { filename } = req.params;
  const uploadsDir = path.join(process.cwd(), "uploads");
  const filePath = path.join(uploadsDir, filename);

  // Prevent directory traversal
  const normalized = path.normalize(filePath);
  if (!normalized.startsWith(uploadsDir)) {
    return res.status(400).json({ message: "Caminho inválido." });
  }

  fs.unlink(filePath, (err) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ message: "Erro ao deletar o arquivo." });
    }
    return res.status(200).json({ message: "Arquivo deletado com sucesso." });
  });
});

module.exports = router;
