import axios from "axios";
import { Repository, InsertVulnerability } from "@shared/schema";
import { storage } from "../storage";
import { sandboxService } from "./sandbox";
import { securityAgents } from "./security_agents/index";

// Create GitHub API client with appropriate headers
const githubClient = axios.create({
  baseURL: "https://api.github.com",
  headers: {
    Accept: "application/vnd.github.v3+json",
    Authorization: `token ${process.env.GITHUB_API_KEY}`
  }
});

// Multi-agent system for repository analysis
export interface AnalysisAgent {
  name: string;
  description: string;
  analyzeFile: (filePath: string, content: string) => Promise<InsertVulnerability[]>;
}

/**
 * GitHub repository analyzer
 */
export class GitHubAnalyzer {
  /**
   * Start analyzing a repository with multi-agent system
   */
  async analyzeRepository(repository: Repository): Promise<void> {
    try {
      // Update repository status to analyzing
      await storage.updateRepository(repository.id, { status: "analyzing" });
      
      console.log(`Starting multi-agent analysis for repository: ${repository.owner}/${repository.name}`);
      
      // Get repository content to analyze
      console.log(`Fetching content for ${repository.owner}/${repository.name}`);
      const contents = await this.fetchRepositoryContent(repository.owner, repository.name);
      
      // Extract code files for analysis
      console.log(`Extracting code files from ${repository.owner}/${repository.name}`);
      const codeFiles = await this.extractCodeFiles(repository.owner, repository.name, contents);
      
      // Analyze files for vulnerabilities with multi-agent system
      console.log(`Analyzing ${codeFiles.length} files with security agents`);
      const detectedVulnerabilities = await this.analyzeWithAgents(repository.id, codeFiles);
      
      // Create vulnerabilities in storage
      console.log(`Found ${detectedVulnerabilities.length} vulnerabilities in repository`);
      for (const vuln of detectedVulnerabilities) {
        await storage.createVulnerability(vuln);
        console.log(`Detected ${vuln.type} vulnerability in ${vuln.path}`);
      }
      
      // Deploy to sandbox for attack simulation
      console.log(`Deploying repository to sandbox environment for attack simulation`);
      await sandboxService.deployRepository(repository);
      
      // Update repository status to complete
      await storage.updateRepository(repository.id, { status: "complete" });
      console.log(`Analysis completed for repository: ${repository.owner}/${repository.name}`);
    } catch (error) {
      console.error("Error analyzing repository:", error);
      // Update repository status to failed
      await storage.updateRepository(repository.id, { status: "failed" });
    }
  }
  
  /**
   * Analyze files with the multi-agent system
   */
  private async analyzeWithAgents(
    repositoryId: number,
    files: {path: string, content: string}[]
  ): Promise<InsertVulnerability[]> {
    const allVulnerabilities: InsertVulnerability[] = [];
    
    // Distribute analysis tasks to all agents
    console.log(`Running parallel analysis with ${securityAgents.length} security agents`);
    for (const file of files) {
      console.log(`Analyzing file: ${file.path}`);
      
      // Run all agents against each file
      const agentPromises = securityAgents.map(async (agent) => {
        try {
          console.log(`Agent ${agent.name} analyzing ${file.path}`);
          const vulns = await agent.analyzeFile(file.path, file.content);
          
          // Set the repository ID for each vulnerability
          return vulns.map(vuln => ({
            ...vuln,
            repositoryId
          }));
        } catch (error) {
          console.error(`Error with agent ${agent.name} analyzing ${file.path}:`, error);
          return [];
        }
      });
      
      // Wait for all agents to complete their analysis
      const agentResults = await Promise.all(agentPromises);
      
      // Combine results from all agents
      for (const result of agentResults) {
        allVulnerabilities.push(...result);
      }
    }
    
    // Deduplicate vulnerabilities by type and path
    return this.deduplicateVulnerabilities(allVulnerabilities);
  }
  
  /**
   * Deduplicate vulnerabilities to avoid reporting the same issue multiple times
   */
  private deduplicateVulnerabilities(vulnerabilities: InsertVulnerability[]): InsertVulnerability[] {
    const uniqueKeys = new Set<string>();
    const deduped: InsertVulnerability[] = [];
    
    for (const vuln of vulnerabilities) {
      const key = `${vuln.type}|${vuln.path}|${vuln.lineStart}`;
      if (!uniqueKeys.has(key)) {
        uniqueKeys.add(key);
        deduped.push(vuln);
      }
    }
    
    return deduped;
  }
  
  /**
   * Fetch repository content
   */
  private async fetchRepositoryContent(owner: string, repo: string, path = ""): Promise<any[]> {
    try {
      const response = await githubClient.get(`/repos/${owner}/${repo}/contents/${path}`);
      return response.data;
    } catch (error) {
      console.error(`Error fetching repository content for ${owner}/${repo}/${path}:`, error);
      return [];
    }
  }
  
  /**
   * Extract all code files from repository
   */
  private async extractCodeFiles(owner: string, repo: string, contents: any[], path = ""): Promise<{path: string, content: string}[]> {
    const codeFiles: {path: string, content: string}[] = [];
    
    for (const item of contents) {
      const itemPath = path ? `${path}/${item.name}` : item.name;
      
      if (item.type === "dir") {
        // Recursively process directory contents
        const dirContents = await this.fetchRepositoryContent(owner, repo, itemPath);
        const dirFiles = await this.extractCodeFiles(owner, repo, dirContents, itemPath);
        codeFiles.push(...dirFiles);
      } else if (item.type === "file" && this.isCodeFile(item.name)) {
        // Fetch content of code files
        const content = await this.fetchFileContent(owner, repo, itemPath);
        codeFiles.push({
          path: itemPath,
          content
        });
      }
    }
    
    return codeFiles;
  }
  
  /**
   * Check if file is a code file to analyze
   */
  private isCodeFile(filename: string): boolean {
    const codeExtensions = [
      '.js', '.jsx', '.ts', '.tsx', // JavaScript/TypeScript
      '.py', '.rb', '.php', '.java', '.go', // Popular languages
      '.html', '.css', '.scss', '.less', // Web
      '.c', '.cpp', '.cs', '.h', // C languages
      '.sh', '.bash', // Shell scripts
      '.json', '.yml', '.yaml', '.xml' // Config files
    ];
    
    const ext = filename.slice(filename.lastIndexOf('.'));
    return codeExtensions.includes(ext.toLowerCase());
  }
  
  /**
   * Fetch file content
   */
  private async fetchFileContent(owner: string, repo: string, path: string): Promise<string> {
    try {
      const response = await githubClient.get(`/repos/${owner}/${repo}/contents/${path}`);
      const content = Buffer.from(response.data.content, 'base64').toString('utf-8');
      return content;
    } catch (error) {
      console.error(`Error fetching file content for ${owner}/${repo}/${path}:`, error);
      return "";
    }
  }
}

export const githubAnalyzer = new GitHubAnalyzer();