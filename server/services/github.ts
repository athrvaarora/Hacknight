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

// Multi-agent system for repository analysis
interface AnalysisAgent {
  name: string;
  description: string;
  analyzeFile: (filePath: string, content: string) => Promise<InsertVulnerability[]>;
}

// Security analysis agents with specialized detection capabilities
const securityAgents: AnalysisAgent[] = [
  {
    name: "SQLInjectionAgent",
    description: "Detects SQL injection vulnerabilities in code",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /SELECT.*FROM.*WHERE.*=\s*['"`]?\s*\$\{.*\}\s*['"`]?/i,
        /db\.query\(`.*\$\{.*\}.*`\)/i,
        /sql\s*=\s*['"`].*\$\{.*\}.*['"`]/i,
        /connection\.query\(['"`].*\$\{.*\}.*['"`]/i,
        /queryString\s*=\s*['"`].*\$\{.*\}.*['"`]/i,
        /execute\s*\(['"`].*\$\{.*\}.*['"`]/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            const startLine = Math.max(0, i - 2);
            const endLine = Math.min(lines.length - 1, i + 2);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            const remediation = `Use parameterized queries or prepared statements instead of string concatenation. 
For example, replace:
\`\`\`javascript
const query = \`SELECT * FROM users WHERE id = \${userId}\`;
\`\`\`

With:
\`\`\`javascript
const query = "SELECT * FROM users WHERE id = ?";
db.query(query, [userId]);
\`\`\``;
            
            vulnerabilities.push({
              repositoryId: 0, // Placeholder, will be set later
              type: "SQL Injection",
              severity: "critical",
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "SQL injection vulnerability detected. User input is directly concatenated into SQL queries, allowing attackers to manipulate the query structure and access unauthorized data.",
              references: "OWASP Top 10: A1:2017 - Injection\nCWE-89: Improper Neutralization of Special Elements\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
              status: "open"
            });
            
            break;
          }
        }
      }
      
      return vulnerabilities;
    }
  },
  {
    name: "XSSAgent",
    description: "Detects Cross-Site Scripting vulnerabilities in code",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /innerHTML\s*=.*\$\{/i,
        /innerHTML\s*=.*(?:user|input|form|parameter)/i,
        /document\.write\(.*\$\{/i,
        /<%-(.*?)%>/i,
        /dangerouslySetInnerHTML.*__html.*\$\{/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            const startLine = Math.max(0, i - 2);
            const endLine = Math.min(lines.length - 1, i + 2);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            let remediation = "Always sanitize and validate user inputs. ";
            if (vulnerableCode.includes("innerHTML")) {
              remediation += `
Instead of using innerHTML with unsanitized input:
\`\`\`javascript
element.innerHTML = userInput;
\`\`\`

Use textContent or safe DOM manipulation methods:
\`\`\`javascript
element.textContent = userInput; // Safe for text
// Or use a library like DOMPurify for HTML content
element.innerHTML = DOMPurify.sanitize(userInput);
\`\`\``;
            } else if (vulnerableCode.includes("<%-")) {
              remediation += `
In template engines like EJS, use the escape syntax instead of unescaped output:
\`\`\`ejs
<!-- Instead of: -->
<%- userContent %>

<!-- Use: -->
<%= userContent %>
\`\`\``;
            } else if (vulnerableCode.includes("dangerouslySetInnerHTML")) {
              remediation += `
In React, avoid using dangerouslySetInnerHTML with unsanitized input:
\`\`\`jsx
// Instead of:
<div dangerouslySetInnerHTML={{ __html: userInput }} />

// Consider safer alternatives:
<div>{userInput}</div> // For plain text
// Or use a sanitization library:
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userInput) }} />
\`\`\``;
            }
            
            vulnerabilities.push({
              repositoryId: 0, // Placeholder, will be set later
              type: "Cross-Site Scripting (XSS)",
              severity: "moderate",
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "Cross-Site Scripting vulnerability detected. Unsanitized user input is being rendered as HTML, allowing attackers to inject malicious scripts that execute in users' browsers.",
              references: "OWASP Top 10: A7:2017 - Cross-Site Scripting\nCWE-79: Improper Neutralization of Input\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
              status: "open"
            });
            
            break;
          }
        }
      }
      
      return vulnerabilities;
    }
  },
  {
    name: "CommandInjectionAgent",
    description: "Detects command injection vulnerabilities in code",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /exec\s*\(['"`].*\$\{.*\}.*['"`]/i,
        /spawn\s*\(['"`].*\$\{.*\}.*['"`]/i,
        /child_process\.exec\s*\(['"`].*\$\{.*\}.*['"`]/i,
        /system\s*\(['"`].*\$\{.*\}.*['"`]/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            const startLine = Math.max(0, i - 2);
            const endLine = Math.min(lines.length - 1, i + 2);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            const remediation = `Avoid directly incorporating user input into command strings.

Instead of:
\`\`\`javascript
const cmd = \`convert \${filename} output.png\`;
exec(cmd);
\`\`\`

Use:
\`\`\`javascript
// Use execFile which doesn't invoke a shell
const { execFile } = require('child_process');
execFile('convert', [filename, 'output.png'], (error, stdout, stderr) => {
  // Process result...
});
\`\`\`

If you must use user input in shell commands:
1. Validate and sanitize the input
2. Use a whitelist of allowed values
3. Consider safer alternatives to shell execution`;
            
            vulnerabilities.push({
              repositoryId: 0, // Placeholder, will be set later
              type: "Command Injection",
              severity: "critical",
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "Command injection vulnerability detected. User input is being directly incorporated into shell command strings, allowing attackers to inject malicious commands that will execute on the server.",
              references: "OWASP Top 10: A1:2017 - Injection\nCWE-77: Improper Neutralization of Special Elements used in a Command\nMITRE ATT&CK: T1059 - Command and Scripting Interpreter",
              status: "open"
            });
            
            break;
          }
        }
      }
      
      return vulnerabilities;
    }
  },
  {
    name: "InsecureAuthenticationAgent",
    description: "Detects insecure authentication mechanisms",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /password\s*===?\s*/i,
        /user\.password\s*===?\s*req\.body/i,
        /credentials\.password\s*===?\s*/i,
        /md5\(.*?password/i,
        /createHash\(\s*["']md5["']/i,
        /createHash\(\s*["']sha1["']/i,
        /const\s+(?:secret|password|key)\s*=\s*["'`][^\s]+["'`]/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if not using secure methods
            if (!content.includes('bcrypt') && !content.includes('argon2') && 
                !content.includes('pbkdf2') && !content.includes('scrypt')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Use secure password hashing algorithms and comparison methods:
\`\`\`javascript
// Instead of direct comparison:
if (password === user.password)

// Use secure hashing and comparison:
const bcrypt = require('bcrypt');
if (await bcrypt.compare(password, user.hashedPassword))
\`\`\`

Also avoid:
- Storing passwords in plaintext
- Using weak hashing algorithms like MD5 or SHA1
- Using constant-time comparison for passwords`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Insecure Authentication",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Insecure authentication implementation detected. The code uses direct password comparison or weak hashing algorithms, which makes it vulnerable to password attacks.",
                references: "OWASP Top 10: A2:2017 - Broken Authentication\nCWE-287: Improper Authentication\nMITRE ATT&CK: T1110 - Brute Force",
                status: "open"
              });
              
              break;
            }
          }
        }
      }
      
      return vulnerabilities;
    }
  },
  {
    name: "PathTraversalAgent",
    description: "Detects directory traversal vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /fs\.readFile\(.*\$\{.*\}/i,
        /fs\.readFileSync\(.*\$\{.*\}/i,
        /fs\.writeFile\(.*\$\{.*\}/i,
        /fs\.open\(.*\$\{.*\}/i,
        /createReadStream\(.*\$\{.*\}/i,
        /readFile\(.*req\.params/i,
        /readFile\(.*req\.query/i,
        /readFile\(.*req\.body/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if not using path normalization
            if (!lines[i].includes('normalize') && !lines[i].includes('resolve') && 
                !lines[i].includes('basename') && !lines[i].includes('join')) {
            
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Use path normalization functions and restrict access to intended directory:
\`\`\`javascript
// Instead of:
fs.readFile(\`./data/\${filename}\`, ...);

// Use:
const path = require('path');
const safePath = path.normalize(filename).replace(/^(\.\.[\/\\])+/, '');
const fullPath = path.join(__dirname, 'data', safePath);

// Verify path is within allowed directory 
const allowedDir = path.join(__dirname, 'data');
if (!fullPath.startsWith(allowedDir)) {
  return res.status(403).send('Access denied');
}

fs.readFile(fullPath, ...);
\`\`\``;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Path Traversal",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Path traversal vulnerability detected. User-controlled input is used directly in file system operations without proper validation, allowing an attacker to access files outside the intended directory.",
                references: "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-22: Path Traversal\nMITRE ATT&CK: T1083 - File and Directory Discovery",
                status: "open"
              });
              
              break;
            }
          }
        }
      }
      
      return vulnerabilities;
    }
  },
  {
    name: "InsecureDeserializationAgent",
    description: "Detects insecure deserialization issues",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /unserialize\(.*(?:req\.body|req\.query|req\.params)/i,
        /deserialize\(.*(?:req\.body|req\.query|req\.params)/i,
        /JSON\.parse\(.*(?:req\.body|req\.query|req\.params)/i,
        /eval\(.*JSON\.parse/i,
        /eval\(.*\$\{/i,
        /new Function\(.*\$\{/i,
        /YAML\.load\(.*(?:req\.body|req\.query|req\.params)/i,
        /yaml\.parse\(.*(?:req\.body|req\.query|req\.params)/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Only flag if no validation is performed
            if (!content.includes('validate') && !content.includes('schema') && 
                !content.includes('sanitize') && !content.includes('zod')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement input validation and schema checking before deserialization:
\`\`\`javascript
// Instead of:
const data = JSON.parse(req.body.data);

// Use validation:
const { z } = require('zod');
const schema = z.object({
  id: z.number(),
  name: z.string(),
  // Define the expected structure
});

// Validate before using
let data;
try {
  const parsed = JSON.parse(req.body.data);
  data = schema.parse(parsed); // Will throw if invalid
} catch (error) {
  return res.status(400).send('Invalid data');
}
\`\`\`

Additionally:
- Never use eval() on parsed data
- Use safe alternatives to unserialize()
- Implement input sanitization`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Insecure Deserialization",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Insecure deserialization vulnerability detected. The application deserializes untrusted data without validation, which could lead to remote code execution, denial of service, or object injection attacks.",
                references: "OWASP Top 10: A8:2017 - Insecure Deserialization\nCWE-502: Deserialization of Untrusted Data\nMITRE ATT&CK: T1059 - Command and Scripting Interpreter",
                status: "open"
              });
              
              break;
            }
          }
        }
      }
      
      return vulnerabilities;
    }
  }
];

// Vulnerability patterns to detect in code
const vulnerabilityPatterns = [
  {
    type: "SQL Injection",
    severity: "critical",
    patterns: [
      /SELECT.*FROM.*WHERE.*=\s*['"`]?\s*\$\{.*\}\s*['"`]?/i,
      /db\.query\(`.*\$\{.*\}.*`\)/i,
      /sql\s*=\s*['"`].*\$\{.*\}.*['"`]/i,
      /connection\.query\(['"`].*\$\{.*\}.*['"`]/i,
      /queryString\s*=\s*['"`].*\$\{.*\}.*['"`]/i,
      /execute\s*\(['"`].*\$\{.*\}.*['"`]/i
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
    type: "Command Injection",
    severity: "critical",
    patterns: [
      /exec\s*\(['"`].*\$\{.*\}.*['"`]/i,
      /spawn\s*\(['"`].*\$\{.*\}.*['"`]/i,
      /child_process\.exec\s*\(['"`].*\$\{.*\}.*['"`]/i,
      /system\s*\(['"`].*\$\{.*\}.*['"`]/i
    ],
    description: "Command injection vulnerabilities occur when an application passes unsafe user-supplied data to a system shell for execution. Attackers can inject commands to be executed with the privileges of the vulnerable application.",
    remediation: "Never directly incorporate user input into command strings. Use parameterized APIs, input validation with whitelisting, and consider safer alternatives to shell commands."
  },
  {
    type: "NoSQL Injection",
    severity: "critical",
    patterns: [
      /db\.collection\.find\(\{.*\$\{.*\}.*\}\)/i,
      /mongoose\.find\(\{.*\$\{.*\}.*\}\)/i,
      /Model\.findOne\(\{.*\$\{.*\}.*\}\)/i
    ],
    description: "NoSQL injection vulnerabilities occur when user input is directly incorporated into NoSQL database queries. Attackers can manipulate these queries to access unauthorized data or perform unauthorized actions.",
    remediation: "Use parameterized queries with MongoDB's query operators and validate user input. Implement proper type checking and avoid using the $where operator with user input."
  },
  {
    type: "Prototype Pollution",
    severity: "critical",
    patterns: [
      /Object\.assign\(.*,\s*(?:user|input|body|params)/i,
      /\.\.\.[^{]*(?:user|input|body|params)/i,
      /lodash\.merge\(.*,\s*(?:user|input|body|params)/i
    ],
    description: "Prototype pollution vulnerabilities occur when attackers are able to modify JavaScript object prototypes. This can lead to property injection, denial of service, or even remote code execution.",
    remediation: "Freeze the Object prototype, use Object.create(null) for empty objects, properly validate nested properties, and consider using libraries that protect against prototype pollution."
  },
  {
    type: "JWT Token Vulnerability",
    severity: "critical",
    patterns: [
      /jwt\.sign\(.*,\s*['"`].*['"`]\s*,\s*\{\s*algorithm\s*:\s*['"`]none['"`]/i,
      /verify\.jwt\(.*,\s*['"`].*['"`]/i
    ],
    description: "JWT vulnerabilities include using weak signing algorithms, hardcoded secrets, or improper validation. These can lead to token forgery, allowing attackers to impersonate users or escalate privileges.",
    remediation: "Use strong signing algorithms (RS256), securely store and manage keys, validate all parts of the token, implement proper expiration, and consider using a token blacklist for revocation."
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
  },
  {
    type: "HTTP Request Smuggling",
    severity: "critical",
    patterns: [
      /Content-Length.*Transfer-Encoding/i,
      /Transfer-Encoding.*chunked.*\r\n/i,
      /proxy\.web\(req\s*,\s*res\s*,\s*\{target:/i
    ],
    description: "HTTP Request Smuggling vulnerabilities occur when front-end and back-end servers interpret HTTP requests differently, allowing attackers to smuggle requests to the back-end server and potentially bypass security controls.",
    remediation: "Ensure consistent parsing of HTTP headers between all servers, validate and normalize HTTP headers, implement strict HTTP parsing, and consider deploying a modern WAF."
  },
  {
    type: "Web Cache Poisoning",
    severity: "moderate",
    patterns: [
      /cache-control|x-cache|vary:/i,
      /res\.setHeader\(['"]Cache-Control['"],\s*['"]public/i,
      /app\.use\(cache\(/i
    ],
    description: "Web Cache Poisoning vulnerabilities occur when an attacker tricks a web cache into storing malicious content and serving it to other users. This can lead to XSS, data leakage, or other attacks.",
    remediation: "Configure proper cache key selection, validate all inputs that might be cached, implement appropriate cache headers, and consider using cache purging mechanisms."
  },
  {
    type: "XML External Entity (XXE)",
    severity: "critical",
    patterns: [
      /libxml_disable_entity_loader\(false\)/i,
      /DOMDocument.*DOCTYPE/i,
      /SAXParser.*FEATURE_SECURE_PROCESSING.*false/i,
      /parseXml.*entityResolver/i
    ],
    description: "XXE vulnerabilities allow attackers to read local files, cause denial of service, or perform server-side request forgery by exploiting XML parsers that process external entity references.",
    remediation: "Disable XML external entity and DTD processing, use less complex data formats like JSON, patch or upgrade XML processors, and implement server-side input validation."
  }
];

// References for vulnerabilities
const vulnerabilityReferences: Record<string, string> = {
  "SQL Injection": "OWASP Top 10: A1:2017 - Injection\nCWE-89: Improper Neutralization of Special Elements\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
  "Cross-Site Scripting (XSS)": "OWASP Top 10: A7:2017 - Cross-Site Scripting\nCWE-79: Improper Neutralization of Input\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
  "Insecure Authentication": "OWASP Top 10: A2:2017 - Broken Authentication\nCWE-257: Storing Passwords in a Recoverable Format\nMITRE ATT&CK: T1552 - Unsecured Credentials",
  "Path Traversal": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-22: Improper Limitation of a Pathname\nMITRE ATT&CK: T1083 - File and Directory Discovery",
  "Insecure Deserialization": "OWASP Top 10: A8:2017 - Insecure Deserialization\nCWE-502: Deserialization of Untrusted Data\nMITRE ATT&CK: T1565 - Data Manipulation",
  "Command Injection": "OWASP Top 10: A1:2017 - Injection\nCWE-77: Improper Neutralization of Special Elements used in a Command\nMITRE ATT&CK: T1059 - Command and Scripting Interpreter",
  "NoSQL Injection": "OWASP Top 10: A1:2017 - Injection\nCWE-943: Improper Neutralization of Special Elements in Data Query Logic\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
  "Prototype Pollution": "OWASP Top 10: A8:2017 - Insecure Deserialization\nCWE-1321: Improperly Controlled Modification of Object Prototype Attributes\nMITRE ATT&CK: T1565.001 - Data Manipulation: Stored Data Manipulation",
  "JWT Token Vulnerability": "OWASP Top 10: A2:2017 - Broken Authentication\nCWE-347: Improper Verification of Cryptographic Signature\nMITRE ATT&CK: T1528 - Steal Application Access Token",
  "Insecure Direct Object Reference": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-639: Authorization Bypass Through User-Controlled Key\nMITRE ATT&CK: T1552.001 - Unsecured Credentials: Credentials In Files",
  "Broken Access Control": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-284: Improper Access Control\nMITRE ATT&CK: T1548 - Abuse Elevation Control Mechanism",
  "Insecure Configuration": "OWASP Top 10: A6:2017 - Security Misconfiguration\nCWE-16: Configuration\nMITRE ATT&CK: T1552.001 - Unsecured Credentials: Credentials In Files",
  "Cross-Site Request Forgery (CSRF)": "OWASP Top 10: A8:2017 - Cross-Site Request Forgery\nCWE-352: Cross-Site Request Forgery\nMITRE ATT&CK: T1204 - User Execution",
  "Server-Side Request Forgery (SSRF)": "OWASP Top 10: A9:2017 - Server-Side Request Forgery\nCWE-918: Server-Side Request Forgery\nMITRE ATT&CK: T1090 - Proxy",
  "HTTP Request Smuggling": "OWASP Top 10: A9:2017 - Security Misconfiguration\nCWE-444: Inconsistent Interpretation of HTTP Requests\nMITRE ATT&CK: T1090 - Proxy",
  "Web Cache Poisoning": "OWASP Top 10: A5:2017 - Broken Access Control\nCWE-444: Inconsistent Interpretation of HTTP Requests\nMITRE ATT&CK: T1565.001 - Data Manipulation: Stored Data Manipulation",
  "XML External Entity (XXE)": "OWASP Top 10: A4:2017 - XML External Entities\nCWE-611: Improper Restriction of XML External Entity Reference\nMITRE ATT&CK: T1203 - Exploitation for Client Execution"
};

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
    
    // Deduplicate vulnerabilities based on type and path
    const dedupedVulnerabilities = this.deduplicateVulnerabilities(allVulnerabilities);
    
    return dedupedVulnerabilities;
  }
  
  /**
   * Deduplicate vulnerabilities to avoid reporting the same issue multiple times
   */
  private deduplicateVulnerabilities(vulnerabilities: InsertVulnerability[]): InsertVulnerability[] {
    const uniqueVulns = new Map<string, InsertVulnerability>();
    
    for (const vuln of vulnerabilities) {
      // Create a unique key based on type, path, and line numbers
      const key = `${vuln.type}:${vuln.path}:${vuln.lineStart}-${vuln.lineEnd}`;
      
      // Only add if not already present
      if (!uniqueVulns.has(key)) {
        uniqueVulns.set(key, vuln);
      }
    }
    
    return Array.from(uniqueVulns.values());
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
}

export const githubAnalyzer = new GitHubAnalyzer();