const express = require("express");
const {
  registerUser,
  loginUser,
  getAllUsers,
  getUserById,
  deleteUser,
} = require("../controllers/userController");

const { authMiddleware, adminOnly } = require("../middlewares/auth");

const userRouter = express.Router();

userRouter.post("/register", registerUser);
userRouter.post("/login", loginUser);

// Protected routes
userRouter.get("/", authMiddleware, getAllUsers);
userRouter.get("/:id", authMiddleware, getUserById);

// Admin-only route
userRouter.delete("/:id", authMiddleware, adminOnly, deleteUser);

module.exports = userRouter;
