import { pgTable, uuid, varchar, text, timestamp } from "drizzle-orm/pg-core";

export const permissionsTable = pgTable("permissions", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: varchar("name", { length: 100 }).unique().notNull(),
  description: text("description"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export type Permission = typeof permissionsTable.$inferSelect;
export type InsertPermission = typeof permissionsTable.$inferInsert;
