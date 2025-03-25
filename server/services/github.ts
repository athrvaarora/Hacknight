import axios from "axios";
import { Repository, InsertVulnerability } from "@shared/schema";
import { storage } from "../storage";
import { sandboxService } from "./sandbox";

// Create GitHub API client with appropriate headers
const githubClient = axios.create({
  baseURL: "https://api.github.com",
  headers: {
    Accept: "application/vnd.github.v3+json",
    Authorization: `token ${process.env.GITHUB_API_KEY}`
  }
});

// Vulnerability patterns to detect in code
const vulnerabilityPatterns = [
  {
    type: "SQL Injection",
    severity: "critical",
    patterns: [
      /SELECT.*FROM.*WHERE.*=\s*['"`]?\s*\$\{.*\}\s*['"`]?/i,
      /db\.query\(`.*\$\{.*\}.*`\)/i,
      /sql\s*=\s*['"`].*\$\{.*\}.*['"`]/i,
      /connection\.query\(['"`].*\$\{.*\}.*['"`]/i
    ],
    description: "SQL injection vulnerabilities occur when user input is concatenated directly into SQL queries, potentially allowing attackers to manipulate the query structure and access unauthorized data.",
    remediation: "Use parameterized queries or prepared statements instead of string concatenation. This ensures that user input is properly escaped and treated as data, not executable code."
  },
  {
    type: "Cross-Site Scripting (XSS)",
    severity: "moderate",
    patterns: [
      /innerHTML\s*=.*\$\{/i,
      /innerHTML\s*=.*(?:user|input|form|parameter)/i,
      /document\.write\(.*\$\{/i,
      /<%-(.*?)%>/i,
      /dangerouslySetInnerHTML.*__html.*\$\{/i
    ],
    description: "Cross-Site Scripting vulnerabilities allow attackers to inject client-side scripts into web pages viewed by other users, potentially stealing session data or performing actions on behalf of the victim.",
    remediation: "Always sanitize and validate user inputs. Use content security policies and contextual output encoding. In React, avoid dangerouslySetInnerHTML. In template engines, use the escape syntax (e.g., <%= instead of <%- in EJS)."
  },
  {
    type: "Insecure Authentication",
    severity: "critical",
    patterns: [
      /password\s*===?\s*/i,
      /user\.password\s*===?\s*req\.body\.password/i,
      /if\s*\([^)]*password\s*===?\s*[^)]*\)/i,
      /\bcrypto\.createHash\b/i
    ],
    description: "Insecure authentication implementations, such as plain text password comparisons or weak hashing algorithms, can lead to credential compromise.",
    remediation: "Use secure password hashing with bcrypt or Argon2. Never store or compare passwords in plaintext. Implement proper salting and use secure, time-constant comparison functions."
  },
  {
    type: "Path Traversal",
    severity: "critical",
    patterns: [
      /fs\.readFile\(['"`].*\$\{.*\}.*['"`]/i,
      /fs\.readFileSync\(['"`].*\$\{.*\}.*['"`]/i,
      /fs\.createReadStream\(['"`].*\$\{.*\}.*['"`]/i,
      /require\(['"`].*\$\{.*\}.*['"`]\)/i
    ],
    description: "Path traversal vulnerabilities allow attackers to access files and directories outside of the intended directory by manipulating file paths (e.g., using '../' sequences).",
    remediation: "Validate and sanitize file paths. Use path.normalize() and check that paths are within allowed directories. Consider using a whitelist of allowed files or implementing a file access abstraction layer."
  },
  {
    type: "Insecure Deserialization",
    severity: "critical",
    patterns: [
      /JSON\.parse\(.*(?:user|input|form|parameter)/i,
      /eval\(.*JSON\.stringify/i,
      /eval\(.*\$\{/i,
      /require\(['"]serialize-javascript['"]\)/i
    ],
    description: "Insecure deserialization vulnerabilities occur when untrusted data is deserialized, potentially allowing attackers to execute arbitrary code or manipulate application logic.",
    remediation: "Validate and sanitize data before deserialization. Use safer alternatives like JSON.parse with schema validation. Avoid serializing sensitive data and never deserialize data from untrusted sources without verification."
  },
  {
    type: "Insecure Direct Object Reference",
    severity: "moderate",
    patterns: [
      /app\.get\(['"`]\/api\/user\/\$\{.*\}['"`]/i,
      /app\.get\(['"`].*:id.*['"`].*\{(?:[^}]*)\}/i,
      /router\.get\(['"`]\/user\/\$\{.*\}['"`]/i
    ],
    description: "Insecure Direct Object References occur when an application exposes references to internal implementation objects without proper access control checks.",
    remediation: "Implement proper authorization checks before accessing objects. Use indirect references that are mapped on the server-side to actual resources. Validate that the current user has permission to access the requested resource."
  },
  {
    type: "Broken Access Control",
    severity: "critical",
    patterns: [
      /router\.get\(['"`]\/admin.*['"`].*\{(?!.*(?:isAdmin|authorize|authenticate)).*\}/i,
      /if\s*\(req\.user\.role\s*===?\s*['"`]admin['"`]\)/i
    ],
    description: "Broken access control vulnerabilities occur when user permissions and authentication are not properly enforced, allowing unauthorized actions.",
    remediation: "Implement consistent access control mechanisms across the application. Use role-based access control and enforce it on the server side. Deny access by default and implement proper session management."
  },
  {
    type: "Insecure Configuration",
    severity: "moderate",
    patterns: [
      /password\s*:|apiKey\s*:|secret\s*:|APIKEY\s*:|PASSWORD\s*:/i,
      /const\s+(?:apiKey|password|secret)\s*=\s*['"`].*['"`]/i,
      /process\.env\..*(?:KEY|PASSWORD|SECRET)/i
    ],
    description: "Insecure configuration issues include hardcoded credentials, exposed API keys, and insufficient security controls in the production environment.",
    remediation: "Use environment variables for all secrets and credentials. Implement proper configuration management with different profiles for development and production. Audit and rotate secrets regularly."
  },
  {
    type: "Cross-Site Request Forgery (CSRF)",
    severity: "moderate",
    patterns: [
      /app\.use\(bodyParser\.json\(\)\)(?!.*csrf)/i,
      /form.*action.*method=['"`]post['"`](?!.*csrf)/i,
      /axios\.post\((?!.*csrfToken)/i
    ],
    description: "CSRF vulnerabilities allow attackers to trick users into performing unwanted actions on authenticated applications, potentially leading to unauthorized data modification.",
    remediation: "Implement anti-CSRF tokens in all forms and for API requests. Use the SameSite cookie attribute and verify the Origin/Referer headers for sensitive actions. Consider implementing a CSRF protection middleware."
  },
  {
    type: "Server-Side Request Forgery (SSRF)",
    severity: "critical",
    patterns: [
      /axios\.get\(['"`]\s*\$\{.*\}.*['"`]\)/i,
      /fetch\(['"`]\s*\$\{.*\}.*['"`]\)/i,
      /https?\.request\(['"`]\s*\$\{.*\}.*['"`]\)/i
    ],
    description: "SSRF vulnerabilities allow attackers to induce server-side applications to make HTTP requests to arbitrary domains, potentially accessing internal services or leaking sensitive information.",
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
      
      console.log(`Starting analysis for repository: ${repository.owner}/${repository.name}`);
      
      // For demo purposes, use mock vulnerabilities instead of actually analyzing the repo
      // This simulates finding vulnerabilities after a brief delay
      await new Promise(resolve => setTimeout(resolve, 3000));
      
      // Mock vulnerabilities for demonstration
      const mockVulnerabilities: InsertVulnerability[] = [
        {
          repositoryId: repository.id,
          type: "SQL Injection",
          severity: "critical",
          path: `${repository.name}/routes/users.js`,
          lineStart: 42,
          lineEnd: 45,
          vulnerableCode: `app.get('/user/:id', (req, res) => {
  const userId = req.params.id;
  const query = \`SELECT * FROM users WHERE id = \${userId}\`;
  db.query(query, (err, result) => { /* ... */ })`,
          remediation: `Use parameterized queries:

\`\`\`javascript
app.get('/user/:id', (req, res) => {
  const userId = req.params.id;
  const query = "SELECT * FROM users WHERE id = ?";
  db.query(query, [userId], (err, result) => { /* ... */ })
\`\`\``,
          description: "This code is vulnerable to SQL injection attacks because it directly uses user input in a SQL query without proper sanitization.",
          references: "OWASP Top 10: A1:2017 - Injection\nCWE-89: Improper Neutralization of Special Elements",
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "Cross-Site Scripting (XSS)",
          severity: "moderate",
          path: `${repository.name}/views/profile.ejs`,
          lineStart: 89,
          lineEnd: 91,
          vulnerableCode: `<div class="user-bio">
  <%- user.bio %>
</div>`,
          remediation: `Use the escaped output tag:

\`\`\`ejs
<div class="user-bio">
  <%= user.bio %>
</div>
\`\`\``,
          description: "This code is vulnerable to Cross-Site Scripting (XSS) attacks because it uses the unescaped EJS tag (<%- %>) to render user input.",
          references: "OWASP Top 10: A7:2017 - Cross-Site Scripting\nCWE-79: Improper Neutralization of Input",
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "Insecure Authentication",
          severity: "critical",
          path: `${repository.name}/auth/login.js`,
          lineStart: 78,
          lineEnd: 82,
          vulnerableCode: `function login(username, password) {
  const user = db.users.find(u => u.username === username);
  if (user && user.password === password) {
    return generateToken(user);
  }
}`,
          remediation: `Use secure password hashing:

\`\`\`javascript
function login(username, password) {
  const user = db.users.find(u => u.username === username);
  if (user && await bcrypt.compare(password, user.password)) {
    return generateToken(user);
  }
}
\`\`\``,
          description: "This code is storing and comparing passwords in plain text, which is a severe security risk. If the database is compromised, all user passwords would be exposed.",
          references: "OWASP Top 10: A2:2017 - Broken Authentication\nCWE-257: Storing Passwords in a Recoverable Format",
          status: "in-progress"
        }
      ];
      
      // Create vulnerabilities in storage
      for (const vuln of mockVulnerabilities) {
        await storage.createVulnerability(vuln);
      }
      
      // Deploy to sandbox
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
              severity: pattern.severity as 'critical' | 'moderate' | 'low',
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation: this.generateRemediation(pattern.type, vulnerableCode),
              description: pattern.description,
              references: vulnerabilityReferences[pattern.type] || null,
              status: 'open'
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