import { z } from "zod";

// User types (simplified, no database)
export interface User {
  id: number;
  username: string;
  password: string;
}

export interface InsertUser {
  username: string;
  password: string;
}

export const insertUserSchema = z.object({
  username: z.string(),
  password: z.string(),
});

// Repository types
export interface Repository {
  id: number;
  url: string;
  name: string;
  owner: string;
  description: string | null;
  status: string;
  createdAt: Date;
}

export interface InsertRepository {
  url: string;
  name: string;
  owner: string;
  description?: string;
}

export const insertRepositorySchema = z.object({
  url: z.string(),
  name: z.string(),
  owner: z.string(),
  description: z.string().optional(),
});

// Vulnerability types
export interface Vulnerability {
  id: number;
  repositoryId: number;
  type: string;
  severity: "critical" | "high" | "moderate" | "low";
  path: string;
  lineStart: number;
  lineEnd: number;
  vulnerableCode: string;
  remediation: string;
  description: string;
  references: string | null;
  status: "open" | "in-progress" | "fixed";
}

export interface InsertVulnerability {
  repositoryId: number;
  type: string;
  severity: "critical" | "high" | "moderate" | "low";
  path: string;
  lineStart: number;
  lineEnd: number;
  vulnerableCode: string;
  remediation: string;
  description: string;
  references?: string | null;
  status?: "open" | "in-progress" | "fixed";
}

export const insertVulnerabilitySchema = z.object({
  repositoryId: z.number(),
  type: z.string(),
  severity: z.enum(["critical", "high", "moderate", "low"]),
  path: z.string(),
  lineStart: z.number(),
  lineEnd: z.number(),
  vulnerableCode: z.string(),
  remediation: z.string(),
  description: z.string(),
  references: z.string().nullable().optional(),
  status: z.enum(["open", "in-progress", "fixed"]).optional(),
});

// Sandbox Deployment types
export interface SandboxDeployment {
  id: number;
  repositoryId: number;
  status: string;
  logs: string | null;
  startedAt: Date;
  completedAt: Date | null;
}

export interface InsertSandboxDeployment {
  repositoryId: number;
  status?: string;
  logs?: string | null;
}

export const insertSandboxDeploymentSchema = z.object({
  repositoryId: z.number(),
  status: z.string().optional(),
  logs: z.string().nullable().optional(),
});

// Extended schemas for form validation
export const githubUrlSchema = z.object({
  url: z.string()
    .url("Please enter a valid URL")
    .refine(url => url.includes("github.com"), {
      message: "URL must be a GitHub repository link"
    })
});
