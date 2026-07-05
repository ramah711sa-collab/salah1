export interface RegisterInput {
  phone: string;
  password: string;
  roleId?: string;
}

export interface LoginInput {
  phone: string;
  password: string;
}

export interface VisitorInput {
  deviceFingerprint?: string;
  userAgent?: string;
  ipAddress?: string;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

export interface AuthUser {
  id: string;
  phone: string | null;
  roleId: string | null;
  isVisitor: boolean;
  isActive: boolean;
}

export interface RequestUser {
  id: string;
  roleId: string | null;
  isVisitor: boolean;
  permissions?: string[];
}

export type AuditAction =
  | "register"
  | "login"
  | "logout"
  | "token_refresh"
  | "visitor_auth"
  | "login_failed";

export interface AuditContext {
  userId?: string;
  action: AuditAction;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
}
