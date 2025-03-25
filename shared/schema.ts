import { pgTable, text, serial, integer, boolean, jsonb, timestamp, varchar } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod";

export const users = pgTable("users", {
  id: serial("id").primaryKey(),
  username: text("username").notNull().unique(),
  password: text("password").notNull(),
});

export const repositories = pgTable("repositories", {
  id: serial("id").primaryKey(),
  url: text("url").notNull(),
  name: text("name").notNull(),
  owner: text("owner").notNull(),
  description: text("description"),
  status: text("status").notNull().default("pending"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const vulnerabilities = pgTable("vulnerabilities", {
  id: serial("id").primaryKey(),
  repositoryId: integer("repository_id").notNull(),
  type: text("type").notNull(),
  severity: text("severity").notNull(),
  path: text("path").notNull(), 
  lineStart: integer("line_start").notNull(),
  lineEnd: integer("line_end").notNull(),
  vulnerableCode: text("vulnerable_code").notNull(),
  remediation: text("remediation").notNull(),
  description: text("description").notNull(),
  references: text("references"),
  status: text("status").notNull().default("open"),
});

export const sandboxDeployments = pgTable("sandbox_deployments", {
  id: serial("id").primaryKey(),
  repositoryId: integer("repository_id").notNull(),
  status: text("status").notNull().default("pending"),
  logs: text("logs"),
  startedAt: timestamp("started_at").notNull().defaultNow(),
  completedAt: timestamp("completed_at"),
});

// Insert schemas
export const insertUserSchema = createInsertSchema(users).pick({
  username: true,
  password: true,
});

export const insertRepositorySchema = createInsertSchema(repositories).pick({
  url: true,
  name: true,
  owner: true,
  description: true,
});

export const insertVulnerabilitySchema = createInsertSchema(vulnerabilities).pick({
  repositoryId: true,
  type: true,
  severity: true,
  path: true, 
  lineStart: true,
  lineEnd: true,
  vulnerableCode: true,
  remediation: true,
  description: true,
  references: true,
  status: true,
});

export const insertSandboxDeploymentSchema = createInsertSchema(sandboxDeployments).pick({
  repositoryId: true,
  status: true,
  logs: true,
});

// Types
export type InsertUser = z.infer<typeof insertUserSchema>;
export type User = typeof users.$inferSelect;

export type InsertRepository = z.infer<typeof insertRepositorySchema>;
export type Repository = typeof repositories.$inferSelect;

export type InsertVulnerability = z.infer<typeof insertVulnerabilitySchema>;
export type Vulnerability = typeof vulnerabilities.$inferSelect;

export type InsertSandboxDeployment = z.infer<typeof insertSandboxDeploymentSchema>;
export type SandboxDeployment = typeof sandboxDeployments.$inferSelect;

// Extended schemas for form validation
export const githubUrlSchema = z.object({
  url: z.string()
    .url("Please enter a valid URL")
    .refine(url => url.includes("github.com"), {
      message: "URL must be a GitHub repository link"
    })
});
