import { eq, and } from "drizzle-orm";
import { db } from "@workspace/db";
import {
  usersTable,
  rolesTable,
  permissionsTable,
  rolePermissionsTable,
  sessionsTable,
  auditLogsTable,
  type User,
  type InsertUser,
  type Session,
  type InsertSession,
} from "@workspace/db";
import type { AuditContext } from "../types/index";

export class AuthRepository {
  async findUserByPhone(phone: string): Promise<User | undefined> {
    const results = await db
      .select()
      .from(usersTable)
      .where(eq(usersTable.phone, phone))
      .limit(1);
    return results[0];
  }

  async findUserById(id: string): Promise<User | undefined> {
    const results = await db
      .select()
      .from(usersTable)
      .where(eq(usersTable.id, id))
      .limit(1);
    return results[0];
  }

  async createUser(data: InsertUser): Promise<User> {
    const results = await db.insert(usersTable).values(data).returning();
    return results[0]!;
  }

  async findRoleByName(name: string) {
    const results = await db
      .select()
      .from(rolesTable)
      .where(eq(rolesTable.name, name))
      .limit(1);
    return results[0];
  }

  async findRoleById(id: string) {
    const results = await db
      .select()
      .from(rolesTable)
      .where(eq(rolesTable.id, id))
      .limit(1);
    return results[0];
  }

  async findPermissionsByRoleId(roleId: string): Promise<string[]> {
    const results = await db
      .select({ name: permissionsTable.name })
      .from(rolePermissionsTable)
      .innerJoin(
        permissionsTable,
        eq(rolePermissionsTable.permissionId, permissionsTable.id),
      )
      .where(eq(rolePermissionsTable.roleId, roleId));
    return results.map((r) => r.name);
  }

  async createSession(data: InsertSession): Promise<Session> {
    const results = await db.insert(sessionsTable).values(data).returning();
    return results[0]!;
  }

  async findSessionByTokenHash(hash: string): Promise<Session | undefined> {
    const results = await db
      .select()
      .from(sessionsTable)
      .where(
        and(
          eq(sessionsTable.refreshTokenHash, hash),
          eq(sessionsTable.isRevoked, false),
        ),
      )
      .limit(1);
    return results[0];
  }

  async revokeSession(id: string): Promise<void> {
    await db
      .update(sessionsTable)
      .set({ isRevoked: true, updatedAt: new Date() })
      .where(eq(sessionsTable.id, id));
  }

  async revokeAllUserSessions(userId: string): Promise<void> {
    await db
      .update(sessionsTable)
      .set({ isRevoked: true, updatedAt: new Date() })
      .where(and(eq(sessionsTable.userId, userId), eq(sessionsTable.isRevoked, false)));
  }

  async createAuditLog(ctx: AuditContext): Promise<void> {
    await db.insert(auditLogsTable).values({
      userId: ctx.userId,
      action: ctx.action,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: ctx.metadata as Record<string, unknown> | null,
    });
  }
}

export const authRepository = new AuthRepository();
