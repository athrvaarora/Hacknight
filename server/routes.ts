import type { Express } from "express";
import { createServer, type Server } from "http";
import { storage } from "./storage";
import { z } from "zod";
import { githubUrlSchema, insertRepositorySchema } from "@shared/schema";
import { githubMCPService } from "./services/mcp-github";
import { sandboxService } from "./services/sandbox";

// Security analysis is now performed by the GitHubAnalyzer and specialized agents

export async function registerRoutes(app: Express): Promise<Server> {
  // prefix all routes with /api
  
  // Get repository by ID
  app.get("/api/repositories/:id", async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      const repository = await storage.getRepository(id);
      
      if (!repository) {
        return res.status(404).json({ message: "Repository not found" });
      }
      
      return res.json(repository);
    } catch (error) {
      return res.status(500).json({ message: "Failed to fetch repository" });
    }
  });
  
  // Get all repositories
  app.get("/api/repositories", async (req, res) => {
    try {
      const repositories = await storage.getAllRepositories();
      return res.json(repositories);
    } catch (error) {
      return res.status(500).json({ message: "Failed to fetch repositories" });
    }
  });
  
  // Submit a new repository for analysis
  app.post("/api/repositories", async (req, res) => {
    try {
      // Validate URL format
      const validationResult = githubUrlSchema.safeParse(req.body);
      if (!validationResult.success) {
        return res.status(400).json({ message: validationResult.error.errors[0].message });
      }
      
      const url = validationResult.data.url;
      
      // Extract owner and name from GitHub URL
      const urlParts = url.split("/");
      const owner = urlParts[urlParts.length - 2];
      const name = urlParts[urlParts.length - 1];
      
      // Create new repository record
      const newRepo = {
        url,
        owner,
        name,
        description: `${name} repository by ${owner}`,
      };
      
      const repository = await storage.createRepository(newRepo);
      
      // Start repository analysis in the background using GitHub MCP
      setImmediate(async () => {
        try {
          await githubMCPService.analyzeRepository(repository);
        } catch (error) {
          console.error("Error during repository analysis:", error);
          await storage.updateRepository(repository.id, { status: "failed" });
        }
      });
      
      return res.status(201).json(repository);
    } catch (error) {
      console.error("Error creating repository:", error);
      return res.status(500).json({ message: "Failed to create repository analysis" });
    }
  });
  
  // Get vulnerabilities for a repository
  app.get("/api/repositories/:id/vulnerabilities", async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      const vulnerabilities = await storage.getVulnerabilitiesByRepository(id);
      
      return res.json(vulnerabilities);
    } catch (error) {
      return res.status(500).json({ message: "Failed to fetch vulnerabilities" });
    }
  });
  
  // Get sandbox deployment for a repository
  app.get("/api/repositories/:id/sandbox", async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      const sandbox = await storage.getSandboxByRepository(id);
      
      if (!sandbox) {
        return res.status(404).json({ message: "Sandbox deployment not found" });
      }
      
      return res.json(sandbox);
    } catch (error) {
      return res.status(500).json({ message: "Failed to fetch sandbox deployment" });
    }
  });
  
  // Create sandbox deployment for a repository
  app.post("/api/repositories/:id/sandbox", async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      
      // Check if repository exists
      const repository = await storage.getRepository(id);
      if (!repository) {
        return res.status(404).json({ message: "Repository not found" });
      }
      
      // Check if sandbox already exists
      const existingSandbox = await storage.getSandboxByRepository(id);
      if (existingSandbox) {
        return res.json(existingSandbox);
      }
      
      // Deploy to sandbox
      await sandboxService.deployRepository(repository);
      
      // Fetch the newly created sandbox
      const sandbox = await storage.getSandboxByRepository(id);
      if (!sandbox) {
        return res.status(500).json({ message: "Failed to create sandbox deployment" });
      }
      
      return res.json(sandbox);
    } catch (error) {
      console.error("Error creating sandbox deployment:", error);
      return res.status(500).json({ message: "Failed to create sandbox deployment" });
    }
  });
  
  // Simulate attack on a vulnerability in sandbox
  app.post("/api/sandbox/:sandboxId/attack/:vulnerabilityId", async (req, res) => {
    try {
      const sandboxId = parseInt(req.params.sandboxId);
      const vulnerabilityId = parseInt(req.params.vulnerabilityId);
      
      // Check if sandbox exists
      const sandbox = await storage.getSandbox(sandboxId);
      if (!sandbox) {
        return res.status(404).json({ message: "Sandbox deployment not found" });
      }
      
      // Check if vulnerability exists
      const vulnerability = await storage.getVulnerability(vulnerabilityId);
      if (!vulnerability) {
        return res.status(404).json({ message: "Vulnerability not found" });
      }
      
      // Simulate the attack
      const attackResults = await sandboxService.simulateAttack(sandboxId, vulnerabilityId);
      
      return res.json({ 
        success: true, 
        results: attackResults,
        vulnerability
      });
    } catch (error) {
      console.error("Error simulating attack:", error);
      return res.status(500).json({ message: "Failed to simulate attack" });
    }
  });
  
  // Update vulnerability status
  app.patch("/api/vulnerabilities/:id", async (req, res) => {
    try {
      const id = parseInt(req.params.id);
      const { status } = req.body;
      
      if (!["open", "in-progress", "fixed"].includes(status)) {
        return res.status(400).json({ message: "Invalid status" });
      }
      
      const vulnerability = await storage.updateVulnerability(id, { status });
      
      if (!vulnerability) {
        return res.status(404).json({ message: "Vulnerability not found" });
      }
      
      return res.json(vulnerability);
    } catch (error) {
      return res.status(500).json({ message: "Failed to update vulnerability" });
    }
  });
  
  // Get all types of vulnerabilities with counts
  app.get("/api/stats/vulnerabilities", async (req, res) => {
    try {
      const vulnerabilities = await storage.getAllVulnerabilities();
      
      const severityCounts = {
        critical: vulnerabilities.filter(v => v.severity === "critical").length,
        moderate: vulnerabilities.filter(v => v.severity === "moderate").length,
        low: vulnerabilities.filter(v => v.severity === "low").length,
      };
      
      const typeCounts = vulnerabilities.reduce((acc, vuln) => {
        acc[vuln.type] = (acc[vuln.type] || 0) + 1;
        return acc;
      }, {} as Record<string, number>);
      
      return res.json({
        total: vulnerabilities.length,
        severity: severityCounts,
        types: typeCounts,
      });
    } catch (error) {
      return res.status(500).json({ message: "Failed to fetch vulnerability stats" });
    }
  });

  const httpServer = createServer(app);
  return httpServer;
}
