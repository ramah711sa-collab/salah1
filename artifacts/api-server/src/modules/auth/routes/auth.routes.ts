import { Router, type IRouter } from "express";
import rateLimit from "express-rate-limit";
import { authController } from "../controller/auth.controller";
import { authMiddleware } from "../../../middlewares/auth.middleware";

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests, please try again later" },
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many login attempts, please try again later" },
});

const refreshLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many refresh requests, please try again later" },
});

const router: IRouter = Router();

router.post("/auth/register", authLimiter, (req, res, next) =>
  authController.register(req, res, next),
);

router.post("/auth/login", loginLimiter, (req, res, next) =>
  authController.login(req, res, next),
);

router.post("/auth/refresh", refreshLimiter, (req, res, next) =>
  authController.refreshToken(req, res, next),
);

router.post("/auth/logout", authMiddleware, (req, res, next) =>
  authController.logout(req, res, next),
);

router.post("/auth/visitor", authLimiter, (req, res, next) =>
  authController.visitorAuth(req, res, next),
);

export default router;
