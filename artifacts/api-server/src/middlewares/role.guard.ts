import type { Request, Response, NextFunction } from "express";

export function roleGuard(...allowedRoles: string[]) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (!req.user) {
      res.status(401).json({ error: "Unauthenticated" });
      return;
    }

    if (!req.user.roleId) {
      res.status(403).json({ error: "Insufficient role" });
      return;
    }

    const { authRepository } = await import("../modules/auth/repository/auth.repository");
    const role = await authRepository.findRoleById(req.user.roleId);

    if (!role || !allowedRoles.includes(role.name)) {
      res.status(403).json({ error: "Insufficient role" });
      return;
    }

    next();
  };
}
