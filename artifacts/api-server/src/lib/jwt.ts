import jwt from "jsonwebtoken";
import { randomUUID } from "crypto";

const ACCESS_TOKEN_SECRET =
  process.env.JWT_ACCESS_SECRET ?? process.env.SESSION_SECRET ?? "change-me-in-production";
const REFRESH_TOKEN_SECRET =
  process.env.JWT_REFRESH_SECRET ?? (process.env.SESSION_SECRET ?? "change-me") + "-refresh";

export const JWT_ACCESS_TTL_SECONDS = 15 * 60;
export const JWT_REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60;
export const JWT_ACCESS_TTL_STR = "15m";
export const JWT_REFRESH_TTL_STR = "30d";

export interface AccessTokenPayload {
  sub: string;
  roleId: string | null;
  isVisitor: boolean;
  type: "access";
}

export interface RefreshTokenPayload {
  sub: string;
  jti: string;
  type: "refresh";
}

export function signAccessToken(payload: Omit<AccessTokenPayload, "type">): string {
  return jwt.sign({ ...payload, type: "access" }, ACCESS_TOKEN_SECRET, {
    expiresIn: JWT_ACCESS_TTL_STR,
    issuer: "auth-service",
  });
}

export function signRefreshToken(userId: string): { token: string; jti: string } {
  const jti = randomUUID();
  const token = jwt.sign({ sub: userId, jti, type: "refresh" }, REFRESH_TOKEN_SECRET, {
    expiresIn: JWT_REFRESH_TTL_STR,
    issuer: "auth-service",
  });
  return { token, jti };
}

export function verifyAccessToken(token: string): AccessTokenPayload {
  const decoded = jwt.verify(token, ACCESS_TOKEN_SECRET, { issuer: "auth-service" });
  if (typeof decoded === "string" || decoded.type !== "access") {
    throw new Error("Invalid access token type");
  }
  return decoded as unknown as AccessTokenPayload;
}

export function verifyRefreshToken(token: string): RefreshTokenPayload {
  const decoded = jwt.verify(token, REFRESH_TOKEN_SECRET, { issuer: "auth-service" });
  if (typeof decoded === "string" || decoded.type !== "refresh") {
    throw new Error("Invalid refresh token type");
  }
  return decoded as unknown as RefreshTokenPayload;
}
