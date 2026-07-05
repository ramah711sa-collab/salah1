import bcrypt from "bcryptjs";
import { createHash } from "crypto";
import { randomUUID } from "crypto";
import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
  JWT_REFRESH_TTL_SECONDS,
} from "../../../lib/jwt";
import {
  setRefreshToken,
  getRefreshToken,
  deleteRefreshToken,
  deleteAllUserSessions,
} from "../../../lib/redis";
import { authRepository } from "../repository/auth.repository";
import type {
  RegisterInput,
  LoginInput,
  VisitorInput,
  TokenPair,
  AuthUser,
  AuditContext,
} from "../types/index";
import { logger } from "../../../lib/logger";

const BCRYPT_ROUNDS = 12;

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function buildTokenPair(user: AuthUser): { accessToken: string; refreshToken: string; jti: string } {
  const accessToken = signAccessToken({
    sub: user.id,
    roleId: user.roleId,
    isVisitor: user.isVisitor,
  });
  const { token: refreshToken, jti } = signRefreshToken(user.id);
  return { accessToken, refreshToken, jti };
}

async function persistRefreshToken(
  userId: string,
  jti: string,
  refreshToken: string,
  context: { ipAddress?: string; userAgent?: string; deviceFingerprint?: string },
): Promise<void> {
  const tokenHash = hashToken(refreshToken);
  const expiresAt = new Date(Date.now() + JWT_REFRESH_TTL_SECONDS * 1000);

  await Promise.all([
    setRefreshToken(jti, userId, JWT_REFRESH_TTL_SECONDS),
    authRepository.createSession({
      userId,
      refreshTokenHash: tokenHash,
      deviceFingerprint: context.deviceFingerprint,
      userAgent: context.userAgent,
      ipAddress: context.ipAddress,
      expiresAt,
    }),
  ]);
}

export class AuthService {
  async register(
    input: RegisterInput,
    context: Omit<AuditContext, "action" | "userId">,
  ): Promise<{ user: AuthUser; tokens: TokenPair }> {
    const existing = await authRepository.findUserByPhone(input.phone);
    if (existing) {
      throw Object.assign(new Error("Phone number already registered"), { statusCode: 409 });
    }

    let roleId: string | null = null;
    if (input.roleId) {
      const role = await authRepository.findRoleById(input.roleId);
      if (!role) {
        throw Object.assign(new Error("Role not found"), { statusCode: 400 });
      }
      roleId = role.id;
    }

    const passwordHash = await bcrypt.hash(input.password, BCRYPT_ROUNDS);

    const newUser = await authRepository.createUser({
      phone: input.phone,
      password: passwordHash,
      roleId,
      isVisitor: false,
      isActive: true,
    });

    const authUser: AuthUser = {
      id: newUser.id,
      phone: newUser.phone ?? null,
      roleId: newUser.roleId ?? null,
      isVisitor: false,
      isActive: true,
    };

    const { accessToken, refreshToken, jti } = buildTokenPair(authUser);
    await persistRefreshToken(newUser.id, jti, refreshToken, {
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });

    await authRepository.createAuditLog({
      userId: newUser.id,
      action: "register",
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
      metadata: { phone: input.phone },
    });

    logger.info({ userId: newUser.id }, "User registered");

    return {
      user: authUser,
      tokens: { accessToken, refreshToken, expiresIn: 15 * 60 },
    };
  }

  async login(
    input: LoginInput,
    context: Omit<AuditContext, "action" | "userId">,
  ): Promise<{ user: AuthUser; tokens: TokenPair }> {
    const user = await authRepository.findUserByPhone(input.phone);

    if (!user || !user.password) {
      await authRepository.createAuditLog({
        action: "login_failed",
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        metadata: { phone: input.phone, reason: "user_not_found" },
      });
      throw Object.assign(new Error("Invalid credentials"), { statusCode: 401 });
    }

    if (!user.isActive) {
      throw Object.assign(new Error("Account is deactivated"), { statusCode: 403 });
    }

    const passwordMatch = await bcrypt.compare(input.password, user.password);
    if (!passwordMatch) {
      await authRepository.createAuditLog({
        userId: user.id,
        action: "login_failed",
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        metadata: { reason: "invalid_password" },
      });
      throw Object.assign(new Error("Invalid credentials"), { statusCode: 401 });
    }

    const authUser: AuthUser = {
      id: user.id,
      phone: user.phone ?? null,
      roleId: user.roleId ?? null,
      isVisitor: user.isVisitor,
      isActive: user.isActive,
    };

    const { accessToken, refreshToken, jti } = buildTokenPair(authUser);
    await persistRefreshToken(user.id, jti, refreshToken, {
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });

    await authRepository.createAuditLog({
      userId: user.id,
      action: "login",
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });

    logger.info({ userId: user.id }, "User logged in");

    return {
      user: authUser,
      tokens: { accessToken, refreshToken, expiresIn: 15 * 60 },
    };
  }

  async refreshToken(
    incomingRefreshToken: string,
    context: Omit<AuditContext, "action" | "userId">,
  ): Promise<TokenPair> {
    let payload;
    try {
      payload = verifyRefreshToken(incomingRefreshToken);
    } catch {
      throw Object.assign(new Error("Invalid or expired refresh token"), { statusCode: 401 });
    }

    const storedUserId = await getRefreshToken(payload.jti);
    if (!storedUserId || storedUserId !== payload.sub) {
      throw Object.assign(new Error("Refresh token has been revoked"), { statusCode: 401 });
    }

    const user = await authRepository.findUserById(payload.sub);
    if (!user || !user.isActive) {
      throw Object.assign(new Error("User not found or deactivated"), { statusCode: 401 });
    }

    await deleteRefreshToken(payload.jti, payload.sub);

    const tokenHash = hashToken(incomingRefreshToken);
    const oldSession = await authRepository.findSessionByTokenHash(tokenHash);
    if (oldSession) {
      await authRepository.revokeSession(oldSession.id);
    }

    const authUser: AuthUser = {
      id: user.id,
      phone: user.phone ?? null,
      roleId: user.roleId ?? null,
      isVisitor: user.isVisitor,
      isActive: user.isActive,
    };

    const { accessToken, refreshToken: newRefreshToken, jti } = buildTokenPair(authUser);
    await persistRefreshToken(user.id, jti, newRefreshToken, {
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });

    await authRepository.createAuditLog({
      userId: user.id,
      action: "token_refresh",
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });

    logger.info({ userId: user.id }, "Tokens refreshed");

    return { accessToken, refreshToken: newRefreshToken, expiresIn: 15 * 60 };
  }

  async logout(
    incomingRefreshToken: string,
    userId: string,
    context: Omit<AuditContext, "action" | "userId">,
  ): Promise<void> {
    try {
      const payload = verifyRefreshToken(incomingRefreshToken);
      if (payload.sub === userId) {
        await deleteRefreshToken(payload.jti, userId);
      }
    } catch {
      // Token may already be expired — still revoke in DB
    }

    const tokenHash = hashToken(incomingRefreshToken);
    const session = await authRepository.findSessionByTokenHash(tokenHash);
    if (session) {
      await authRepository.revokeSession(session.id);
    }

    await authRepository.createAuditLog({
      userId,
      action: "logout",
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
    });

    logger.info({ userId }, "User logged out");
  }

  async authenticateVisitor(
    input: VisitorInput,
    context: Omit<AuditContext, "action" | "userId">,
  ): Promise<{ user: AuthUser; tokens: TokenPair }> {
    const fingerprint = input.deviceFingerprint ?? randomUUID();

    const visitor = await authRepository.createUser({
      isVisitor: true,
      deviceFingerprint: fingerprint,
      isActive: true,
    });

    const authUser: AuthUser = {
      id: visitor.id,
      phone: null,
      roleId: null,
      isVisitor: true,
      isActive: true,
    };

    const { accessToken, refreshToken, jti } = buildTokenPair(authUser);
    await persistRefreshToken(visitor.id, jti, refreshToken, {
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
      deviceFingerprint: fingerprint,
    });

    await authRepository.createAuditLog({
      userId: visitor.id,
      action: "visitor_auth",
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
      metadata: { deviceFingerprint: fingerprint },
    });

    logger.info({ userId: visitor.id }, "Visitor authenticated");

    return {
      user: authUser,
      tokens: { accessToken, refreshToken, expiresIn: 15 * 60 },
    };
  }
}

export const authService = new AuthService();
