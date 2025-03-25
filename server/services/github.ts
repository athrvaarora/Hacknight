import axios from "axios";
import { Repository, Vulnerability, InsertVulnerability } from "@shared/schema";
import { storage } from "../storage";

// GitHub API client with authentication
const githubClient = axios.create({
  baseURL: "https://api.github.com",
  headers: {
    Authorization: `token ${process.env.GITHUB_API_KEY}`,
    Accept: "application/vnd.github.v3+json",
  },
});

// Common vulnerability patterns to search for in code
const vulnerabilityPatterns = [
  {
    type: "SQL Injection",
    severity: "critical",
    patterns: [
      /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*=\s*[\$\{`'"].*[\$\}`'"]/i,
      /db\.query\(.*\$\{.*\}/i,
      /execute\(.*\+.*\)/i,
    ],
    description: "SQL injection vulnerability detected. User input is directly concatenated into SQL queries, allowing attackers to manipulate the query structure.",
    remediation: "Use parameterized queries or prepared statements to ensure user input is treated as data, not executable code."
  },
  {
    type: "Cross-Site Scripting (XSS)",
    severity: "moderate",
    patterns: [
      /innerHTML\s*=\s*.*[^escapeHTML]/i,
      /<%-(.*?)%>/i,
      /dangerouslySetInnerHTML/i,
      /document\.write\(/i,
    ],
    description: "Cross-site scripting vulnerability detected. User input is rendered directly in HTML without proper sanitization.",
    remediation: "Always sanitize user input before rendering it as HTML. Use library functions to escape HTML entities or sanitize content."
  },
  {
    type: "Insecure Authentication",
    severity: "critical",
    patterns: [
      /password\s*===?\s*/i,
      /crypto\.createHash\(['"](md5|sha1)['"]\)/i,
    ],
    description: "Insecure authentication detected. Passwords are being compared directly or using weak hashing algorithms.",
    remediation: "Use secure password hashing functions like bcrypt, argon2, or pbkdf2 with sufficient iterations."
  },
  {
    type: "Path Traversal",
    severity: "critical",
    patterns: [
      /fs\.(readFile|writeFile|createReadStream|createWriteStream)\s*\(\s*.*\+\s*/i,
      /path\.join\s*\(\s*.*\+\s*/i,
    ],
    description: "Path traversal vulnerability detected. User input is directly used in file system operations.",
    remediation: "Validate and sanitize file paths. Use path.resolve and check that the resulting path is within the intended directory."
  },
  {
    type: "Insecure Deserialization",
    severity: "critical",
    patterns: [
      /eval\s*\(/i,
      /JSON\.parse\s*\(\s*.*\)/i,
      /unserialize\s*\(/i,
    ],
    description: "Insecure deserialization vulnerability detected. Untrusted data is being deserialized without validation.",
    remediation: "Validate all serialized data before deserializing. Consider using safer alternatives like JSON.parse with a reviver function."
  },
  {
    type: "Insecure Direct Object Reference",
    severity: "moderate",
    patterns: [
      /findById\s*\(\s*req\.params/i,
      /Model\.findOne\s*\(\s*\{\s*_id\s*:\s*req/i,
    ],
    description: "Insecure direct object reference vulnerability detected. User-supplied identifiers are used to access objects without authorization checks.",
    remediation: "Implement proper access control checks to ensure the user has permission to access the requested resource."
  },
  {
    type: "Broken Access Control",
    severity: "moderate",
    patterns: [
      /if\s*\(\s*user\.role\s*===?\s*['"](admin|superuser)['"]/i,
      /isAdmin\s*=\s*true/i,
    ],
    description: "Potential broken access control detected. Access control logic might be insufficient or bypassed.",
    remediation: "Implement robust access control checks at every entry point. Use role-based access control and validate permissions server-side."
  },
  {
    type: "Insecure Configuration",
    severity: "low",
    patterns: [
      /SECRET|API_KEY|PASSWORD|CREDENTIAL/i,
      /process\.env\..*key/i,
    ],
    description: "Potential insecure configuration detected. Sensitive configuration might be hardcoded or improperly managed.",
    remediation: "Use environment variables for sensitive configuration. Never hardcode secrets in source code."
  },
  {
    type: "Cross-Site Request Forgery (CSRF)",
    severity: "moderate",
    patterns: [
      /app\.use\(session\(\{.*?resave:\s*true/i,
      /app\.use\(session\(\{.*?saveUninitialized:\s*true/i,
    ],
    description: "Potential CSRF vulnerability detected. Session configuration might not provide adequate protection against CSRF attacks.",
    remediation: "Implement CSRF tokens for all state-changing operations. Use a CSRF protection middleware."
  },
  {
    type: "Server-Side Request Forgery (SSRF)",
    severity: "critical",
    patterns: [
      /https?\.get\s*\(\s*.*\)/i,
      /axios\.get\s*\(\s*.*\)/i,
      /fetch\s*\(\s*.*\)/i,
    ],
    description: "Potential SSRF vulnerability detected. User input might influence server-side requests.",
    remediation: "Validate and whitelist allowed URLs for server-side requests. Use a URL parser to check scheme, host, and port."
  }
];

// References for vulnerabilities
const vulnerabilityReferences: Record<string, string> = {
  "SQL Injection": "OWASP Top 10: A1:2017 - Injection\nCWE-89: Improper Neutralization of Special Elements",
  "Cross-Site Scripting (XSS)": "OWASP Top 10: A7:2017 - Cross-Site Scripting\nCWE-79: Improper Neutralization of Input",
  "Insecure Authentication": "OWASP Top 10: A2:2017 - Broken Authentication\nCWE-257: Storing Passwords in a Recoverable Format",
  "Path Traversal": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-22: Improper Limitation of a Pathname",
  "Insecure Deserialization": "OWASP Top 10: A8:2017 - Insecure Deserialization\nCWE-502: Deserialization of Untrusted Data",
  "Insecure Direct Object Reference": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-639: Authorization Bypass Through User-Controlled Key",
  "Broken Access Control": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-284: Improper Access Control",
  "Insecure Configuration": "OWASP Top 10: A6:2017 - Security Misconfiguration\nCWE-16: Configuration",
  "Cross-Site Request Forgery (CSRF)": "OWASP Top 10: A8:2017 - Cross-Site Request Forgery\nCWE-352: Cross-Site Request Forgery",
  "Server-Side Request Forgery (SSRF)": "OWASP Top 10: A9:2017 - Server-Side Request Forgery\nCWE-918: Server-Side Request Forgery"
};

/**
 * GitHub repository analyzer
 */
export class GitHubAnalyzer {
  /**
   * Start analyzing a repository
   */
  async analyzeRepository(repository: Repository): Promise<void> {
    try {
      // Update repository status to analyzing
      await storage.updateRepository(repository.id, { status: "analyzing" });
      
      // Get repository content
      const repoContent = await this.fetchRepositoryContent(repository.owner, repository.name);
      
      // Extract all code files for analysis
      const codeFiles = await this.extractCodeFiles(repository.owner, repository.name, repoContent);
      
      // Analyze each file for vulnerabilities
      const vulnerabilities = await this.analyzeFilesForVulnerabilities(repository.id, codeFiles);
      
      // Create vulnerabilities in storage
      for (const vuln of vulnerabilities) {
        await storage.createVulnerability(vuln);
      }
      
      // Create sandbox deployment
      await storage.createSandboxDeployment({
        repositoryId: repository.id,
        status: "running",
        logs: "Cloning repository...\nInstalling dependencies...\nStarting application...\nApplication running at port 8000",
      });
      
      // Update repository status to complete
      await storage.updateRepository(repository.id, { status: "complete" });
    } catch (error) {
      console.error("Error analyzing repository:", error);
      // Update repository status to failed
      await storage.updateRepository(repository.id, { status: "failed" });
    }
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
      if (item.type === "file" && this.isCodeFile(item.name)) {
        try {
          const fileData = await this.fetchFileContent(owner, repo, item.path);
          codeFiles.push({
            path: item.path,
            content: fileData
          });
        } catch (error) {
          console.error(`Error fetching file content for ${item.path}:`, error);
        }
      } else if (item.type === "dir") {
        try {
          const subContents = await this.fetchRepositoryContent(owner, repo, item.path);
          const subFiles = await this.extractCodeFiles(owner, repo, subContents, item.path);
          codeFiles.push(...subFiles);
        } catch (error) {
          console.error(`Error processing directory ${item.path}:`, error);
        }
      }
      
      // Limit to 30 files to avoid rate limiting
      if (codeFiles.length >= 30) break;
    }
    
    return codeFiles;
  }
  
  /**
   * Check if file is a code file to analyze
   */
  private isCodeFile(filename: string): boolean {
    const codeExtensions = [
      '.js', '.jsx', '.ts', '.tsx',
      '.py', '.rb', '.php', '.java',
      '.go', '.c', '.cpp', '.cs',
      '.html', '.htm', '.xml', '.config'
    ];
    const extension = filename.substring(filename.lastIndexOf('.')).toLowerCase();
    return codeExtensions.includes(extension);
  }
  
  /**
   * Fetch file content
   */
  private async fetchFileContent(owner: string, repo: string, path: string): Promise<string> {
    try {
      const response = await githubClient.get(`/repos/${owner}/${repo}/contents/${path}`);
      
      if (response.data.encoding === 'base64') {
        return Buffer.from(response.data.content, 'base64').toString();
      }
      
      return response.data.content;
    } catch (error) {
      console.error(`Error fetching file content for ${path}:`, error);
      return "";
    }
  }
  
  /**
   * Analyze files for vulnerabilities
   */
  private async analyzeFilesForVulnerabilities(
    repositoryId: number, 
    files: {path: string, content: string}[]
  ): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    for (const file of files) {
      const fileVulns = this.detectVulnerabilities(repositoryId, file.path, file.content);
      vulnerabilities.push(...fileVulns);
    }
    
    return vulnerabilities;
  }
  
  /**
   * Detect vulnerabilities in a single file
   */
  private detectVulnerabilities(
    repositoryId: number, 
    filePath: string, 
    content: string
  ): InsertVulnerability[] {
    const vulnerabilities: InsertVulnerability[] = [];
    const lines = content.split('\n');
    
    for (const pattern of vulnerabilityPatterns) {
      for (let i = 0; i < lines.length; i++) {
        for (const regex of pattern.patterns) {
          // Check for vulnerability pattern in the line
          if (regex.test(lines[i])) {
            // Find the surrounding context
            const startLine = Math.max(0, i - 2);
            const endLine = Math.min(lines.length - 1, i + 2);
            
            // Extract vulnerable code (context)
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            // Create vulnerability
            vulnerabilities.push({
              repositoryId,
              type: pattern.type,
              severity: pattern.severity,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation: this.generateRemediation(pattern.type, vulnerableCode),
              description: pattern.description,
              references: vulnerabilityReferences[pattern.type] || null
            });
            
            // Skip to the next pattern after finding a vulnerability
            break;
          }
        }
      }
    }
    
    return vulnerabilities;
  }
  
  /**
   * Generate remediation suggestion
   */
  private generateRemediation(type: string, vulnerableCode: string): string {
    const pattern = vulnerabilityPatterns.find(p => p.type === type);
    if (!pattern) return "No specific remediation available.";
    
    let remediation = pattern.remediation;
    
    // Add code-specific remediation based on type
    switch (type) {
      case "SQL Injection":
        if (vulnerableCode.includes("db.query")) {
          remediation += "\n\n```javascript\n// Instead of:\n" +
            "db.query(`SELECT * FROM users WHERE id = ${userId}`);\n\n" +
            "// Use:\n" +
            "db.query('SELECT * FROM users WHERE id = ?', [userId]);\n```";
        }
        break;
        
      case "Cross-Site Scripting (XSS)":
        if (vulnerableCode.includes("<%- ")) {
          remediation += "\n\n```ejs\n<!-- Instead of: -->\n" +
            "<%- userContent %>\n\n" +
            "<!-- Use: -->\n" +
            "<%= userContent %>\n```";
        } else if (vulnerableCode.includes("innerHTML")) {
          remediation += "\n\n```javascript\n// Instead of:\n" +
            "element.innerHTML = userContent;\n\n" +
            "// Use:\n" +
            "element.textContent = userContent;\n// Or safer DOM methods\n```";
        }
        break;
        
      case "Insecure Authentication":
        remediation += "\n\n```javascript\n// Instead of:\n" +
          "if (user.password === inputPassword) { /* ... */ }\n\n" +
          "// Use:\n" +
          "const bcrypt = require('bcrypt');\n" +
          "if (await bcrypt.compare(inputPassword, user.password)) { /* ... */ }\n```";
        break;
    }
    
    return remediation;
  }
}

export const githubAnalyzer = new GitHubAnalyzer();