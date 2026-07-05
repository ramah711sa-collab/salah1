import type { Request, Response, NextFunction } from "express";

export function permissionGuard(...requiredPermissions: string[]) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (!req.user) {
      res.status(401).json({ error: "Unauthenticated" });
      return;
    }

    if (!req.user.roleId) {
      res.status(403).json({ error: "Insufficient permissions" });
      return;
    }

    const { authRepository } = await import("../modules/auth/repository/auth.repository");
    const userPermissions = await authRepository.findPermissionsByRoleId(req.user.roleId);

    req.user.permissions = userPermissions;

    const hasAll = requiredPermissions.every((p) => userPermissions.includes(p));
    if (!hasAll) {
      res.status(403).json({ error: "Insufficient permissions" });
      return;
    }

    next();
  };
}
