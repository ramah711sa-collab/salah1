import type { Request, Response, NextFunction } from "express";
import { z } from "zod";
import { authService } from "../service/auth.service";

const registerSchema = z.object({
  phone: z
    .string()
    .min(7)
    .max(20)
    .regex(/^\+?[0-9\s\-()]+$/, "Invalid phone format"),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128),
  roleId: z.string().uuid().optional(),
});

const loginSchema = z.object({
  phone: z.string().min(1),
  password: z.string().min(1),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1),
});

const logoutSchema = z.object({
  refreshToken: z.string().min(1),
});

const visitorSchema = z.object({
  deviceFingerprint: z.string().max(255).optional(),
});

function getRequestContext(req: Request) {
  return {
    ipAddress:
      (req.headers["x-forwarded-for"] as string)?.split(",")[0]?.trim() ??
      req.socket.remoteAddress,
    userAgent: req.headers["user-agent"],
  };
}

export class AuthController {
  async register(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const input = registerSchema.parse(req.body);
      const context = getRequestContext(req);
      const result = await authService.register(input, context);
      res.status(201).json({
        user: {
          id: result.user.id,
          phone: result.user.phone,
          roleId: result.user.roleId,
          isVisitor: result.user.isVisitor,
        },
        tokens: result.tokens,
      });
    } catch (err) {
      next(err);
    }
  }

  async login(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const input = loginSchema.parse(req.body);
      const context = getRequestContext(req);
      const result = await authService.login(input, context);
      res.status(200).json({
        user: {
          id: result.user.id,
          phone: result.user.phone,
          roleId: result.user.roleId,
          isVisitor: result.user.isVisitor,
        },
        tokens: result.tokens,
      });
    } catch (err) {
      next(err);
    }
  }

  async refreshToken(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { refreshToken } = refreshSchema.parse(req.body);
      const context = getRequestContext(req);
      const tokens = await authService.refreshToken(refreshToken, context);
      res.status(200).json({ tokens });
    } catch (err) {
      next(err);
    }
  }

  async logout(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { refreshToken } = logoutSchema.parse(req.body);
      const context = getRequestContext(req);
      const userId = req.user!.id;
      await authService.logout(refreshToken, userId, context);
      res.status(204).send();
    } catch (err) {
      next(err);
    }
  }

  async visitorAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const input = visitorSchema.parse(req.body);
      const context = getRequestContext(req);
      const deviceFingerprint =
        input.deviceFingerprint ??
        (req.headers["x-device-id"] as string | undefined);
      const result = await authService.authenticateVisitor(
        { ...input, deviceFingerprint, userAgent: context.userAgent, ipAddress: context.ipAddress },
        context,
      );
      res.status(200).json({
        user: {
          id: result.user.id,
          isVisitor: true,
          deviceFingerprint: deviceFingerprint,
        },
        tokens: result.tokens,
      });
    } catch (err) {
      next(err);
    }
  }
}

export const authController = new AuthController();
