import type { Request, Response, NextFunction } from "express";
import { logger } from "../lib/logger";

interface AppError extends Error {
  statusCode?: number;
  issues?: Array<{ path: (string | number)[]; message: string }>;
}

function isZodError(err: unknown): err is AppError & { issues: Array<{ path: (string | number)[]; message: string }> } {
  return err instanceof Error && err.constructor.name === "ZodError" && Array.isArray((err as AppError).issues);
}

export function errorMiddleware(
  err: AppError,
  req: Request,
  res: Response,
  _next: NextFunction,
): void {
  if (isZodError(err)) {
    res.status(400).json({
      error: "Validation failed",
      details: err.issues.map((i) => ({
        field: i.path.join("."),
        message: i.message,
      })),
    });
    return;
  }

  const statusCode = err.statusCode ?? 500;

  if (statusCode >= 500) {
    req.log.error({ err }, "Unhandled server error");
  } else {
    req.log.warn({ err }, "Request error");
  }

  res.status(statusCode).json({
    error: statusCode >= 500 ? "Internal server error" : err.message,
  });
}
