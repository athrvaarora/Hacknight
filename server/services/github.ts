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
  },
  {
    name: "XXEVulnerabilityAgent",
    description: "Detects XML External Entity (XXE) vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /libxml_disable_entity_loader\(false\)/i,
        /(?:xml|documentBuilder|saxParser)\.setFeature\(['"](.*?entity.*?)['"],\s*false\)/i,
        /(?:<!DOCTYPE|<!ENTITY)\s+\w+\s+SYSTEM/i,
        /\.parseXML\(.*(?:req\.body|req\.query|req\.params)/i,
        /DOMParser\(\)\.parseFromString\(.*(?:req\.body|req\.query|req\.params)/i,
        /libxml_use_internal_errors\(true\)/i,
        /LIBXML_NOENT/i,
        /\.parse\(.*['"]text\/xml['"]/i,
        /simplexml_load_string\(/i,
        /XML::parse\(/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if no XXE protection is used
            if ((!content.includes('LIBXML_NOENT') && !content.includes('DOCTYPE') && 
                !content.includes('DISALLOW_DOCTYPE') && !content.includes('disableExternalResources')) || 
                content.includes('libxml_disable_entity_loader(false)') ||
                content.includes('entityExpansionLimit')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement proper XXE protection:
\`\`\`javascript
// For XML parsers in node.js, use:
const parserOptions = {
  resolveEntities: false,
  nonet: true,
  noent: false,
  nocdata: true
};

// For libxml in PHP:
libxml_disable_entity_loader(true);
libxml_set_external_entity_loader(function() { return null; });

// For Java:
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
\`\`\`

Also:
- Use JSON instead of XML when possible
- Implement XML schema validation
- Consider XML input sanitization
- Use the latest library versions`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "XML External Entity (XXE)",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "XML External Entity (XXE) vulnerability detected. The application processes XML input without disabling external entity resolution, which could lead to disclosure of confidential data, server-side request forgery, port scanning, or denial of service.",
                references: "OWASP Top 10: A4:2017 - XML External Entities\nCWE-611: Improper Restriction of XML External Entity Reference\nMITRE ATT&CK: T1203 - Exploitation for Client Execution",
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
    name: "RequestSmugglingAgent",
    description: "Detects HTTP Request Smuggling vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /Transfer-Encoding\s*:\s*chunked/i,
        /Content-Length\s*:/i,
        /http\.createServer\(\s*.*?\)/i,
        /app\.use\(\s*bodyParser\s*.*?\)/i,
        /app\.use\(\s*express\.urlencoded/i,
        /app\.use\(\s*express\.json/i,
        /server\.connection\(/i,
        /new HttpServer\(/i,
        /headers\[['"](transfer-encoding|content-length)['"]\]/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if vulnerable to request smuggling
            if (!content.includes('strict') && !content.includes('reject') && 
                !content.includes('validator') && !content.includes('sanitize')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement protection against HTTP Request Smuggling:
\`\`\`javascript
// For Express.js applications:
// Set strict header parsing
const server = http.createServer({
  insecureHTTPParser: false,
  maxHeaderSize: 4096  // Limit header size
}, app);

// Use a reverse proxy with strict HTTP parsing
// Configure your load balancer or gateway to reject ambiguous requests

// Manual header validation middleware
app.use((req, res, next) => {
  const cl = req.headers['content-length'];
  const te = req.headers['transfer-encoding'];
  
  // Reject requests with both headers
  if (cl && te) {
    return res.status(400).send('Invalid headers');
  }
  
  // Validate content-length is a number
  if (cl && !/^\\d+$/.test(cl)) {
    return res.status(400).send('Invalid content-length');
  }
  
  next();
});
\`\`\`

Additionally:
- Keep your web server and framework up to date
- Use a single server architecture if possible
- Configure servers to use the same HTTP parsing logic
- Use HTTP/2 when possible`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "HTTP Request Smuggling",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "HTTP Request Smuggling vulnerability detected. The application may be vulnerable to request smuggling attacks due to inconsistent HTTP parsing between front-end and back-end servers, potentially leading to request queue poisoning, bypassing security controls, or gaining unauthorized access.",
                references: "OWASP: HTTP Request Smuggling\nCWE-444: Inconsistent Interpretation of HTTP Requests\nMITRE ATT&CK: T1505 - Server Software Component",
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
    name: "WebCachePoisoningAgent",
    description: "Detects Web Cache Poisoning vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /cache-control|surrogate-control|max-age/i,
        /res\.set\(['"](cache-control|surrogate-control)['"]/i,
        /res\.header\(['"](cache-control|surrogate-control)['"]/i,
        /res\.setHeader\(['"](cache-control|surrogate-control)['"]/i,
        /req\.header\(['"](host|x-forwarded-host|x-host|referer)['"]\)/i,
        /req\.headers\[['"](host|x-forwarded-host|x-host|referer)['"]\]/i,
        /varnish|cloudfront|cloudflare|akamai|fastly/i,
        /location\.href|location\.hash|location\.search/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if cache poisoning possible
            if (content.includes('cache') && !content.includes('Vary') && 
                !content.includes('normalize') && !content.includes('validate')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement protection against Web Cache Poisoning:
\`\`\`javascript
// Use Vary header to differentiate cache entries
// For Express.js applications:
app.use((req, res, next) => {
  // Cache varies based on these headers
  res.setHeader('Vary', 'Origin, Accept-Encoding, Cookie, Authorization');
  next();
});

// For specific endpoints that use headers:
router.get('/example', (req, res) => {
  // Validate headers used in the response
  const host = req.headers.host;
  if (!isValidHost(host)) {
    return res.status(400).send('Invalid host header');
  }
  
  // Set explicit caching headers
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.setHeader('Vary', 'Origin, Accept-Encoding, Host');
  
  // Use normalized values
  const safeHost = normalizeHost(host);
  res.send({ host: safeHost });
});
\`\`\`

Additionally:
- Avoid using unkeyed inputs in cacheable responses
- Configure CDNs to ignore or sanitize unkeyed headers
- Use hash-based cache keys for sensitive content
- Implement proper input validation`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Web Cache Poisoning",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Web Cache Poisoning vulnerability detected. The application may be vulnerable to cache poisoning due to improper handling of HTTP headers in cached responses, potentially allowing attackers to manipulate cached content served to other users.",
                references: "OWASP: Web Cache Poisoning\nCWE-444: Inconsistent Interpretation of HTTP Requests\nMITRE ATT&CK: T1565.001 - Data Manipulation: Stored Data Manipulation",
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
    name: "ServerSideRequestForgeryAgent",
    description: "Detects Server-Side Request Forgery (SSRF) vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /(?:request|axios|fetch|http\.get|https\.get)\s*\(\s*.*?\$\{.*?\}/i,
        /(?:request|axios|fetch|http\.get|https\.get)\s*\(\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /new URL\(\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /url\.parse\(\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /curl_exec\(\s*.*?(?:\$_GET|\$_POST|\$_REQUEST)/i,
        /file_get_contents\(\s*.*?(?:\$_GET|\$_POST|\$_REQUEST)/i,
        /\.request\(\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /\.url\s*=\s*.*?(?:req\.body|req\.query|req\.params)/i,
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if no SSRF protection
            if (!content.includes('whitelist') && !content.includes('allowlist') && 
                !content.includes('validate') && !content.includes('dns.resolve')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement SSRF protection:
\`\`\`javascript
// Use URL validation with allowlisting:
const { URL } = require('url');
const validDomains = ['api.example.com', 'cdn.example.com'];

function isValidUrl(input) {
  try {
    const url = new URL(input);
    // Check URL protocol
    if (url.protocol !== 'https:') {
      return false;
    }
    
    // Check against allowlisted domains
    return validDomains.includes(url.hostname);
    
  } catch (err) {
    return false; // Invalid URL format
  }
}

// Use the validator when making requests:
app.post('/proxy', (req, res) => {
  const target = req.body.url;
  
  if (!isValidUrl(target)) {
    return res.status(400).send('Invalid URL');
  }
  
  // Safe to make the request
  fetch(target)
    .then(response => response.json())
    .then(data => res.json(data))
    .catch(err => res.status(500).send(err.message));
});
\`\`\`

Additionally:
- Block requests to internal IP ranges and localhost
- Use an allow-list approach rather than a deny-list
- Deploy network-level protections (firewall rules)
- Use DNS resolution to verify hostnames before connecting
- Implement request timeouts and rate limiting`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Server-Side Request Forgery (SSRF)",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Server-Side Request Forgery (SSRF) vulnerability detected. The application makes HTTP requests based on user input without proper validation, potentially allowing attackers to access internal services, scan the internal network, or perform request forgery attacks.",
                references: "OWASP Top 10: A10:2021 - Server-Side Request Forgery\nCWE-918: Server-Side Request Forgery\nMITRE ATT&CK: T1505.003 - Server Software Component: Web Shell",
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
    name: "NoSQLInjectionAgent",
    description: "Detects NoSQL injection vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /(?:find|findOne)\(\s*\{\s*.*?\$\{.*?\}/i,
        /(?:find|findOne)\(\s*\{\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /\.collection\(['"]\w+['"]?\)\.(?:find|findOne)\(\s*\{\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /Model\.(?:find|findOne)\(\s*\{\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /\$where\s*:\s*['"]function\(\)/i,
        /\$where\s*:\s*.*?(?:req\.body|req\.query|req\.params)/i,
        /\$regex\s*:/i,
        /\$ne\s*:/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if no protection
            if (!content.includes('sanitize') && !content.includes('schema') && 
                !content.includes('validate') && !content.includes('mongoose.Schema')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement NoSQL injection protection:
\`\`\`javascript
// Instead of:
db.collection('users').find({ username: req.body.username });

// Use strict type checking and sanitization:
const { z } = require('zod');
const schema = z.object({
  username: z.string().min(3).max(50)
});

app.post('/user', (req, res) => {
  try {
    // Validate and sanitize input
    const { username } = schema.parse(req.body);
    
    // Now safe to use in queries
    db.collection('users').find({ username });
  } catch (error) {
    return res.status(400).send('Invalid input');
  }
});

// For MongoDB specifically, avoid operator injections:
// Instead of constructing query objects from user input:
const query = { username: username };

// Always validate user input types and convert properly:
const query = { username: String(username) };

// Avoid the $where operator with user input:
// Instead use specific query operators and type-checked values
\`\`\`

Additionally:
- Use MongoDB Object IDs when possible rather than user input
- Implement proper error handling to avoid leaking database information
- Consider using an ORM/ODM with parameterized queries
- Apply strict schema validation`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "NoSQL Injection",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "NoSQL Injection vulnerability detected. The application constructs NoSQL database queries using unvalidated user input, allowing attackers to manipulate query logic and potentially bypass authentication, leak sensitive data, or modify database contents.",
                references: "OWASP: NoSQL Injection\nCWE-943: Improper Neutralization of Special Elements in Data Query Logic\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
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
    name: "CrossSiteRequestForgeryAgent",
    description: "Detects Cross-Site Request Forgery (CSRF) vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /app\.(?:post|put|delete|patch)\s*\(['"]/i,
        /router\.(?:post|put|delete|patch)\s*\(['"]/i,
        /session\s*:/i,
        /cookie\s*:/i,
        /express-session/i,
        /bodyParser/i,
        /app\.use\(\s*session/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if no CSRF protection
            if (!content.includes('csrf') && !content.includes('csurf') && 
                !content.includes('same-origin') && !content.includes('xsrf')) {
              
              // Skip if this is a REST API with no session/cookie-based auth
              if (content.includes('Content-Type: application/json') && 
                  !content.includes('cookie') && !content.includes('session')) {
                continue;
              }
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement CSRF protection:
\`\`\`javascript
// For Express.js:
const csrf = require('csurf');
const cookieParser = require('cookie-parser');

// Setup middleware
app.use(cookieParser());
app.use(csrf({ cookie: true }));

// Add CSRF token to all forms
app.use((req, res, next) => {
  res.locals.csrfToken = req.csrfToken();
  next();
});

// In your form templates:
// <input type="hidden" name="_csrf" value="<%= csrfToken %>">

// On the client side:
// For AJAX requests, include the CSRF token in headers:
const token = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
fetch('/api/resource', {
  method: 'POST',
  headers: {
    'CSRF-Token': token,
    'Content-Type': 'application/json'
  },
  body: JSON.stringify(data)
});
\`\`\`

Additional protections:
- Set the SameSite attribute on cookies (SameSite=Strict)
- Implement proper session management
- Use anti-CSRF tokens for state-changing operations
- Verify the Origin/Referer header for sensitive actions
- Use custom request headers for APIs (X-Requested-With)`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Cross-Site Request Forgery (CSRF)",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Cross-Site Request Forgery (CSRF) vulnerability detected. The application processes state-changing requests without proper verification that the request was intentionally sent by the user, potentially allowing attackers to trick users into performing unwanted actions.",
                references: "OWASP Top 10: A8:2013 - Cross-Site Request Forgery\nCWE-352: Cross-Site Request Forgery\nMITRE ATT&CK: T1566 - Phishing",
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
    name: "PrototypePollutionAgent",
    description: "Detects JavaScript Prototype Pollution vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /Object\.assign\(.*?, .*?(?:req\.body|req\.query|req\.params)/i,
        /\.\.\.(?:req\.body|req\.query|req\.params)/i,
        /lodash\.merge\(.*?, .*?(?:req\.body|req\.query|req\.params)/i,
        /(?:jQuery|$)\.extend\(.*?, .*?(?:req\.body|req\.query|req\.params)/i,
        /Object\.setPrototypeOf\(/i,
        /\.__proto__\s*=/i,
        /\[['"]__proto__['"]\]\s*=/i,
        /\.constructor\.prototype/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if no prototype pollution protection
            if (!content.includes('freeze') && !content.includes('Object.create(null)') && 
                !content.includes('hasOwnProperty') && !content.includes('objectSanitize')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement Prototype Pollution protections:
\`\`\`javascript
// Freeze the Object prototype to prevent modifications
Object.freeze(Object.prototype);

// Use Object.create(null) for "clean" objects without prototype
const cleanObj = Object.create(null);

// Sanitize objects before merging/assigning:
function sanitizeObject(obj) {
  const result = {};
  
  // Only copy own properties, not prototype properties
  for (const prop in obj) {
    if (Object.prototype.hasOwnProperty.call(obj, prop)) {
      // Skip dangerous properties
      if (prop === '__proto__' || prop === 'constructor' || prop === 'prototype') {
        continue;
      }
      
      const value = obj[prop];
      // Recursively sanitize nested objects
      result[prop] = (value && typeof value === 'object') 
        ? sanitizeObject(value) 
        : value;
    }
  }
  
  return result;
}

// Use the sanitizer before merging input data
app.post('/user', (req, res) => {
  const safeData = sanitizeObject(req.body);
  const user = Object.assign({}, userDefaults, safeData);
  // ...
});
\`\`\`

Additionally:
- Use tools like safe-object-assign or lodash's _.merge with customizers
- Implement JSON Schema validation for all inputs
- Consider using immutable data structures
- Avoid direct property access based on user input`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Prototype Pollution",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Prototype Pollution vulnerability detected. The application merges or assigns user-controlled data to objects without proper sanitization, potentially allowing attackers to modify JavaScript object prototypes and execute arbitrary code or compromise application logic.",
                references: "OWASP: Prototype Pollution\nCWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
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
    name: "ControlledDosTestAgent",
    description: "Detects Denial of Service vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /while\s*\(.*(?:user|input|req).*\)/i,
        /for\s*\(.*(?:\.length|\.size).*\)/i,
        /\.exec\(.*\*.*\)/i, // Catastrophic backtracking
        /(?:\.map|\.filter|\.reduce|\.forEach)\s*\(\s*.*\s*=>\s*\{[\s\S]{100,}/i, // Large callback function
        /(?<!\.)\s+sort\s*\(\s*\)/i, // Default sort without comparator
        /new RegExp\s*\(\s*.*(?:user|input|req).*\)/i,
        /\.match\s*\(\s*.*(?:user|input|req).*\)/i,
        /JSON\.parse\s*\(\s*.*(?:user|input|req).*\)/i, // JSON bomb
        /\.readFile\s*\(\s*.*(?:user|input|req).*\)/i, // File read without limits
        /require\s*\(\s*.*(?:user|input|req).*\)/i // Arbitrary module loading
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if no DoS protection
            if (!content.includes('timeout') && !content.includes('limit') && 
                !content.includes('maxLength') && !content.includes('maxSize')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement Denial of Service protections:
\`\`\`javascript
// For express applications, set timeouts:
const express = require('express');
const app = express();

// Apply request timeouts
app.use((req, res, next) => {
  res.setTimeout(30000, () => {
    res.status(408).send('Request timeout');
  });
  next();
});

// Limit request body size
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: true, limit: '100kb' }));

// For regex, use safe patterns and timeouts:
function safeRegexMatch(pattern, input, timeoutMs = 1000) {
  // Set a timeout for regex execution
  const limited = new RegExp(pattern);
  const startTime = Date.now();
  
  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      resolve(null); // Timed out
    }, timeoutMs);
    
    try {
      const result = limited.exec(input);
      clearTimeout(timeout);
      resolve(result);
    } catch (error) {
      clearTimeout(timeout);
      resolve(null);
    }
  });
}

// For loops with user input:
function safeIteration(items, callback, maxItems = 1000) {
  // Limit the number of items to process
  const limited = items.slice(0, maxItems);
  return limited.map(callback);
}

// For JSON parsing:
function safeJsonParse(input, maxSize = 100000) {
  if (input.length > maxSize) {
    throw new Error('Input too large');
  }
  return JSON.parse(input);
}

// For file operations:
const fs = require('fs');
function safeReadFile(path, options, maxSize = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    fs.stat(path, (err, stats) => {
      if (err) return reject(err);
      
      if (stats.size > maxSize) {
        return reject(new Error('File too large'));
      }
      
      fs.readFile(path, options, (err, data) => {
        if (err) return reject(err);
        resolve(data);
      });
    });
  });
}
\`\`\`

Additionally:
- Implement rate limiting for API endpoints
- Use pagination for large data sets
- Consider using worker threads for CPU-intensive operations
- Monitor server resource usage and implement circuit breakers
- Use proper input validation to prevent malicious inputs`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Denial of Service",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Denial of Service vulnerability detected. The application processes user input without proper resource constraints, potentially allowing attackers to consume excessive CPU, memory, or disk resources and render the service unavailable for legitimate users.",
                references: "OWASP: Denial of Service\nCWE-400: Uncontrolled Resource Consumption\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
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
    name: "JwtVulnerabilityAgent",
    description: "Detects JWT token vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /jwt\.sign\s*\(\s*.*,\s*['"`].*['"`]/i, // Hard-coded secret
        /jwt\.sign\s*\(\s*.*,\s*process\.env\..*,\s*\{\s*.*algorithm\s*:\s*['"`]none['"`]/i, // 'none' algorithm
        /jwt\.sign\s*\(\s*.*,\s*process\.env\..*,\s*\{\s*.*algorithm\s*:\s*['"`]HS256['"`]/i, // HS256 with potential issues
        /jwt\.verify\s*\(\s*.*,\s*['"`].*['"`]/i, // Hard-coded secret in verify
        /jsonwebtoken(?!.*\.verify|\!.*expiresIn)/i, // JWT without expiration
        /authorization\s*:\s*['"`]Bearer\s+/i, // JWT in auth header with potential issues
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check for vulnerable JWT implementation
            if (!content.includes('expiresIn') || 
                content.includes('algorithm: "none"') ||
                content.includes('jwt.sign') && !content.includes('jwtSecret') && 
                !content.includes('process.env')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement secure JWT practices:
\`\`\`javascript
// Use environment variables for secrets
const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) {
  throw new Error('JWT_SECRET environment variable is required');
}

// Use strong algorithms and set expiration
const token = jwt.sign(
  { userId: user.id, role: user.role },
  jwtSecret,
  { 
    algorithm: 'RS256', // Prefer RS256 over HS256 when possible
    expiresIn: '1h',    // Always set a reasonable expiration
    notBefore: '0s',    // Optional: when the token starts being valid
    jwtid: uuidv4(),    // Optional: unique token ID for revocation
    audience: 'https://api.example.com', // Intended recipient
    issuer: 'https://auth.example.com'   // Token issuer
  }
);

// Verify tokens with all security checks
try {
  const payload = jwt.verify(token, jwtSecret, {
    algorithms: ['RS256'], // Restrict to secure algorithms
    audience: 'https://api.example.com',
    issuer: 'https://auth.example.com'
  });
  
  // Check if token has been revoked (if using a blacklist)
  if (await isTokenRevoked(payload.jti)) {
    throw new Error('Token has been revoked');
  }
  
  // Process the valid token...
  
} catch (error) {
  // Handle different verification errors appropriately
  if (error.name === 'TokenExpiredError') {
    return res.status(401).send('Token expired');
  }
  return res.status(401).send('Invalid token');
}
\`\`\`

Additional security measures:
- Store secrets securely (not in code/config files)
- Use asymmetric keys (public/private) with RS256 when possible
- Implement token refresh mechanism
- Consider using a token blacklist/revocation mechanism
- Keep token payloads small and don't store sensitive data
- Set appropriate security headers (e.g., Cache-Control: no-store)`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "JWT Security",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "JWT security vulnerability detected. The application uses JSON Web Tokens with insecure practices such as hard-coded secrets, weak algorithms, or missing expiration times, potentially allowing attackers to forge or manipulate tokens to gain unauthorized access.",
                references: "OWASP: JSON Web Token Security Cheat Sheet\nCWE-345: Insufficient Verification of Data Authenticity\nMITRE ATT&CK: T1528 - Steal Application Access Token",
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

// Add the Host Header Injection Agent to the security agents array
securityAgents.push({
  name: "HostHeaderInjectionAgent",
  description: "Detects Host Header Injection vulnerabilities",
  analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /req\.headers\.host/i,
        /req\.headers\['host'\]/i,
        /req\.header\(['"]host['"]\)/i,
        /req\.get\(['"]host['"]\)/i,
        /headers\.get\(['"]host['"]\)/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if host header is used unsafely
            if (content.includes('redirect') || 
                content.includes('Location:') || 
                content.includes('url') || 
                content.includes('reset password')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement protection against Host Header Injection:
\`\`\`javascript
// Instead of using req.headers.host directly:
app.get('/reset-password', (req, res) => {
  // DON'T DO THIS:
  const resetUrl = \`https://\${req.headers.host}/reset/\${token}\`;
  
  // INSTEAD, use a hardcoded domain or application configuration:
  const appDomain = process.env.APP_DOMAIN || 'example.com';
  const resetUrl = \`https://\${appDomain}/reset/\${token}\`;
  
  // Or validate the host header against a whitelist
  const validDomains = ['example.com', 'www.example.com', 'api.example.com'];
  const host = req.headers.host;
  
  if (!validDomains.includes(host)) {
    return res.status(400).send('Invalid request');
  }
  
  const resetUrl = \`https://\${host}/reset/\${token}\`;
});
\`\`\`

Additional protections:
- Configure your web server to validate Host headers
- Use HTTP Strict-Transport-Security (HSTS) headers
- Implement absolute URLs instead of relative URLs
- Be careful with password reset functionality`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Host Header Injection",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Host Header Injection vulnerability detected. The application uses the Host header from user requests in a security-sensitive context without proper validation, potentially allowing attackers to manipulate the perceived origin of requests or bypass security controls.",
                references: "OWASP: Host Header Injection\nCWE-644: Improper Neutralization of HTTP Headers for Scripting Syntax\nMITRE ATT&CK: T1557 - Adversary-in-the-Middle",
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
    name: "DnsSecurityAgent",
    description: "Detects DNS security issues in the code",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /dns\.lookup/i,
        /dns\.resolve/i,
        /dns\.Resolver/i,
        /gethostbyname/i,
        /nslookup/i,
        /getaddrinfo/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if DNS calls are used insecurely
            if (!content.includes('dnssec') && 
                !content.includes('dns-over-https') && 
                !content.includes('dns-over-tls')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement DNS security best practices:
\`\`\`javascript
// Use secure DNS resolvers that support DNSSEC, DNS-over-HTTPS, or DNS-over-TLS
const dns = require('dns');
const { Resolver } = dns.promises;

// Configure resolver to use DNS-over-HTTPS (DoH) if possible
// For Node.js applications, consider using a dedicated package:
// npm install dns-over-https

const https = require('https');
const dnsQuery = async (domain) => {
  // Using Cloudflare's DoH endpoint as an example
  const url = \`https://cloudflare-dns.com/dns-query?name=\${domain}&type=A\`;
  
  return new Promise((resolve, reject) => {
    const options = {
      headers: {
        'Accept': 'application/dns-json'
      }
    };
    
    https.get(url, options, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => {
        try {
          const result = JSON.parse(data);
          resolve(result);
        } catch (e) {
          reject(e);
        }
      });
    }).on('error', reject);
  });
};

// Validate DNSSEC records where possible
// Check for AD (Authenticated Data) flag in DNS responses
\`\`\`

Additional measures:
- Implement DNSSEC validation for critical DNS lookups
- Use trusted DNS providers with DoH or DoT support
- Cache DNS responses securely
- Implement timeouts and retries for DNS operations
- Monitor for DNS poisoning attempts`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Insecure DNS Configuration",
                severity: "moderate",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Insecure DNS usage detected. The application performs DNS lookups without implementing modern DNS security controls, potentially making it vulnerable to DNS poisoning, spoofing, or man-in-the-middle attacks.",
                references: "OWASP: DNS Security\nCWE-350: Reliance on Reverse DNS Resolution for a Security-Critical Action\nMITRE ATT&CK: T1557.002 - Adversary-in-the-Middle: Domain Hijacking",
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
    name: "SubdomainTakeoverAgent",
    description: "Detects potential subdomain takeover vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /CNAME/i,
        /domain\.config/i,
        /dns\.createCname/i,
        /subdomain/i,
        /recordsets/i,
        /setAlias/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if there are potential subdomain issues
            if ((content.includes('S3') || 
                 content.includes('GitHub Pages') || 
                 content.includes('Heroku') || 
                 content.includes('Azure') ||
                 content.includes('AWS') ||
                 content.includes('Netlify')) && 
                !content.includes('verify') && 
                !content.includes('validation')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement protection against subdomain takeover:
\`\`\`javascript
// 1. Regularly audit and verify all DNS records, especially CNAMEs
// 2. Implement automated DNS monitoring

// Automated DNS verification example:
const dns = require('dns');
const subdomains = ['api', 'blog', 'dev', 'staging'];
const baseDomain = 'example.com';

async function verifySubdomains() {
  const results = {};
  
  for (const sub of subdomains) {
    const domain = \`\${sub}.\${baseDomain}\`;
    try {
      const records = await new Promise((resolve, reject) => {
        dns.resolveAny(domain, (err, records) => {
          if (err) reject(err);
          else resolve(records);
        });
      });
      
      results[domain] = {
        status: 'active',
        records
      };
    } catch (error) {
      // Check for NXDOMAIN or other errors
      results[domain] = {
        status: 'error',
        error: error.code
      };
      
      // If a CNAME points to a non-existent service, flag it
      if (error.code === 'ENOTFOUND') {
        try {
          const cnameRecords = await new Promise((resolve, reject) => {
            dns.resolveCname(domain, (err, addresses) => {
              if (err) reject(err);
              else resolve(addresses);
            });
          });
          
          if (cnameRecords.length > 0) {
            results[domain].status = 'vulnerable-cname';
            results[domain].cname = cnameRecords;
          }
        } catch (cnameError) {
          // No CNAME record
        }
      }
    }
  }
  
  return results;
}

// Run verification and alert on issues
verifySubdomains().then(results => {
  for (const [domain, info] of Object.entries(results)) {
    if (info.status.includes('vulnerable')) {
      console.error(\`VULNERABILITY: Possible subdomain takeover for \${domain}\`);
      // Send notification or alert
    }
  }
});
\`\`\`

Critical steps to prevent subdomain takeover:
- Regularly audit all DNS records, especially CNAMEs
- Remove DNS records for decommissioned services immediately
- Claim your namespace in all relevant services/platforms
- Monitor for subdomain takeover attempts
- Use automated DNS scanning tools`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Subdomain Takeover",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Potential subdomain takeover vulnerability detected. The application appears to reference subdomains that may be pointed to external services without proper verification, potentially allowing attackers to claim abandoned subdomains and serve malicious content under your domain.",
                references: "OWASP: Subdomain Takeover\nCWE-284: Improper Access Control\nMITRE ATT&CK: T1584.001 - Compromise Infrastructure: Domains",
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
    name: "LdapInjectionAgent",
    description: "Detects LDAP injection vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /ldap\.search/i,
        /ldap\.bind/i,
        /ldap\.filter/i,
        /ldap\.searchFilter/i,
        /ldapjs/i,
        /ldapclient/i,
        /activedirectory/i,
        /ldapauth/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if LDAP query uses unsanitized input
            if (content.includes('${') || 
                content.includes('req.body') || 
                content.includes('req.query') || 
                content.includes('req.params')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement LDAP injection protection:
\`\`\`javascript
// Instead of concatenating user input directly:
// UNSAFE:
const username = req.body.username;
const filter = \`(uid=\${username})\`;
ldapClient.search('dc=example,dc=com', { filter }, (err, res) => {
  // ...
});

// SAFE - Escape special characters in LDAP filters:
function ldapEscape(input) {
  if (!input) return '';
  return input.replace(/[\\\\*\\(\\)\\\\0]/g, char => {
    return '\\\\' + char.charCodeAt(0).toString(16);
  });
}

// Properly escaped input:
const username = ldapEscape(req.body.username);
const filter = \`(uid=\${username})\`;
ldapClient.search('dc=example,dc=com', { filter }, (err, res) => {
  // ...
});

// Even better - use parameterized filters with libraries that support them
// or use libraries like ldap-escape to handle escaping correctly.
\`\`\`

Additional protections:
- Apply the principle of least privilege for LDAP accounts
- Use input validation and whitelisting
- Implement LDAP query parameterization when available
- Consider using a mature LDAP library with built-in security features
- Log and monitor LDAP queries for suspicious patterns`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "LDAP Injection",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "LDAP injection vulnerability detected. The application constructs LDAP queries using unsanitized user input, potentially allowing attackers to modify LDAP query logic and gain unauthorized access to directory information or authentication systems.",
                references: "OWASP Top 10: A03:2021 - Injection\nCWE-90: Improper Neutralization of Special Elements used in an LDAP Query\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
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
    name: "TemplateInjectionAgent",
    description: "Detects template injection vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /template\s*\(/i,
        /render\s*\(/i,
        /compile\s*\(/i,
        /handlebars/i,
        /mustache/i,
        /ejs/i,
        /pug/i,
        /nunjucks/i,
        /twig/i,
        /template literal/i,
        /eval\s*\(`/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if template engine uses unsanitized user input
            if ((content.includes('${') || 
                 content.includes('req.body') || 
                 content.includes('req.query') || 
                 content.includes('req.params')) && 
                !content.includes('escapeHtml') && 
                !content.includes('sanitize')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement template injection protection:
\`\`\`javascript
// UNSAFE - Rendering user input as a template:
const userTemplate = req.body.template;
const html = templateEngine.render(userTemplate, data);

// SAFER APPROACHES:

// 1. Never allow users to define template syntax:
const templateName = allowedTemplates.includes(req.query.template) 
  ? req.query.template 
  : 'default';
  
const html = templateEngine.render(templateName, safeData);

// 2. If dynamic content is needed, use a safe context object
// and proper HTML escaping:
const userContent = req.body.content;
const html = templateEngine.render('static-template', {
  // Escape HTML in user content
  userContent: escapeHtml(userContent),
  
  // Only provide access to safe data and methods
  utils: {
    formatDate: (date) => { /*...*/ },
    highlight: (text) => { /*...*/ }
  }
});

// 3. For template engines with sandboxing features, use them:
const nunjucks = require('nunjucks');
const env = new nunjucks.Environment(null, {
  autoescape: true,  // Always escape output
  noCache: true      // Avoid caching issues
});

// Restrict available functions
env.addFilter('safeFormat', (str) => {
  // Only implement safe formatting operations
  return str;
});

// Render with the locked-down environment
const html = env.renderString(template, safeData);
\`\`\`

Additional protections:
- Use template sandboxing when available
- Apply strict Content Security Policy (CSP) headers
- Implement allowlists for template selection
- Use context-aware HTML escaping
- Consider alternatives to template engines for user-customizable content`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Template Injection",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Template injection vulnerability detected. The application appears to incorporate user input into template rendering engines without proper sanitization, potentially allowing attackers to execute code or commands within the template processing context.",
                references: "OWASP Top 10: A03:2021 - Injection\nCWE-94: Improper Control of Generation of Code\nMITRE ATT&CK: T1059 - Command and Scripting Interpreter",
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
    name: "GraphQLVulnerabilityAgent",
    description: "Detects GraphQL security vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /apollo\s*server/i,
        /express\s*graphql/i,
        /graphql\s*schema/i,
        /graphql\s*middleware/i,
        /gql`/i,
        /makeExecutableSchema/i,
        /typeDefs/i,
        /resolvers/i,
        /graphql\s*yoga/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check for common GraphQL security issues
            const hasRateLimiting = content.includes('rate limit') || 
                                    content.includes('throttle') || 
                                    content.includes('limiter');
                                    
            const hasDepthLimit = content.includes('depth limit') || 
                                 content.includes('maxDepth') || 
                                 content.includes('ComplexityLimit');
                                 
            const hasIntrospection = content.includes('introspection: true') ||
                                    !content.includes('introspection: false');
                                    
            if (!hasRateLimiting || !hasDepthLimit || hasIntrospection) {
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              let description = "GraphQL security vulnerabilities detected. ";
              let remediation = `Implement GraphQL security best practices:\n\`\`\`javascript\n`;
              
              if (!hasRateLimiting) {
                description += "The GraphQL API lacks rate limiting, which could allow attackers to abuse the API with excessive requests. ";
                remediation += `// Add rate limiting to GraphQL
const { createRateLimitRule } = require('graphql-rate-limit');
const rateLimitRule = createRateLimitRule({
  identifyContext: (context) => context.id,
  // 100 queries per 1 minute window
  { windowMs: 60 * 1000, max: 100 }
});

// Apply the rule to your schema
const schema = makeExecutableSchema({
  typeDefs,
  resolvers,
  schemaDirectives: {
    rateLimit: rateLimitDirective
  }
});\n\n`;
              }
              
              if (!hasDepthLimit) {
                description += "The GraphQL implementation doesn't limit query depth or complexity, making it vulnerable to resource exhaustion attacks. ";
                remediation += `// Add query depth limiting
const { createComplexityLimitRule } = require('graphql-validation-complexity');
const complexityRule = createComplexityLimitRule({
  // Set maximum allowed query complexity
  maximumComplexity: 1000,
  // Optional callback for errors
  onCost: (cost) => console.log('Query cost:', cost)
});

// Apply to Apollo Server
const server = new ApolloServer({
  typeDefs,
  resolvers,
  validationRules: [depthLimit(10), complexityRule]
});\n\n`;
              }
              
              if (hasIntrospection) {
                description += "GraphQL introspection appears to be enabled in production, which exposes schema details to potential attackers.";
                remediation += `// Disable introspection in production
const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== 'production',
  playground: process.env.NODE_ENV !== 'production'
});\n`;
              }
              
              remediation += `\`\`\`\n\nAdditional protections:
- Implement proper authentication and authorization
- Use query allowlisting for production environments
- Monitor and log GraphQL operations
- Apply appropriate timeouts for resolvers
- Consider using persisted queries instead of dynamic queries
- Implement field-level access controls`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "GraphQL Security Issues",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description,
                references: "OWASP: GraphQL Security Cheat Sheet\nCWE-770: Allocation of Resources Without Limits or Throttling\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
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
    name: "APIRateLimitAgent",
    description: "Detects missing API rate limiting protections",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /app\.(?:get|post|put|delete|patch)\s*\(['"]\//i,
        /router\.(?:get|post|put|delete|patch)\s*\(['"]\//i,
        /api\.(?:get|post|put|delete|patch)\s*\(['"]\//i,
        /express\s*\(/i,
        /controller/i,
        /@route/i,
        /endpoint/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if this is an API file and doesn't have rate limiting
            const isAPIFile = (filePath.includes('api') || 
                             filePath.includes('controller') || 
                             filePath.includes('route') || 
                             filePath.includes('server')) &&
                             (content.includes('json') || 
                              content.includes('response'));
            
            const hasRateLimiting = content.includes('rate-limit') || 
                                   content.includes('rateLimit') || 
                                   content.includes('throttle') || 
                                   content.includes('limiter');
                                   
            if (isAPIFile && !hasRateLimiting) {
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement API rate limiting:
\`\`\`javascript
// For Express.js applications:
const rateLimit = require('express-rate-limit');

// Basic rate limiting - adjust limits based on endpoint sensitivity
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minute window
  max: 100, // limit each IP to 100 requests per windowMs
  standardHeaders: true, // Return rate limit info in the headers
  legacyHeaders: false, // Disable the X-RateLimit-* headers
  message: 'Too many requests, please try again later.',
  // Optional handler for when limit is exceeded
  handler: (req, res, next, options) => {
    console.log(\`Rate limit exceeded for IP: \${req.ip}\`);
    res.status(429).json({
      error: "Too Many Requests",
      message: options.message
    });
  }
});

// Apply rate limiting to all API routes
app.use('/api/', apiLimiter);

// You can also create specific limiters for sensitive endpoints
const loginLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour window
  max: 5, // 5 failed attempts per hour
  skipSuccessfulRequests: true // Only count failed attempts
});

// Apply stricter limits to authentication endpoints
app.post('/api/login', loginLimiter, loginController);
app.post('/api/forgot-password', loginLimiter, forgotPasswordController);
\`\`\`

Additional protections:
- Implement user-based rate limiting (not just IP-based)
- Add exponential backoff for authentication attempts
- Consider using a distributed rate limiter for scaled applications
- Implement circuit breakers for dependent services
- Add proper monitoring and alerting for rate limit breaches
- Document rate limits in API documentation`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Missing API Rate Limiting",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "API endpoints without rate limiting protections detected. The application exposes API endpoints without implementing rate limiting, potentially allowing attackers to make excessive requests that could lead to denial of service, credential stuffing, or brute force attacks.",
                references: "OWASP API Security Top 10: API4:2019 - Lack of Resources & Rate Limiting\nCWE-770: Allocation of Resources Without Limits or Throttling\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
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
    name: "HostHeaderInjectionAgent",
    description: "Detects Host Header Injection vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /req\.headers\.host/i,
        /req\.headers\['host'\]/i,
        /req\.header\(['"]host['"]\)/i,
        /req\.get\(['"]host['"]\)/i,
        /headers\.get\(['"]host['"]\)/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if host header is used unsafely
            if (content.includes('redirect') || 
                content.includes('Location:') || 
                content.includes('url') || 
                content.includes('reset password')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement protection against Host Header Injection`;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Host Header Injection",
                severity: "high",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Host Header Injection vulnerability detected.",
                references: "OWASP: Host Header Injection",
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
    name: "HostHeaderInjectionAgent",
    description: "Detects Host Header Injection vulnerabilities",
    analyzeFile: async (filePath: string, content: string) => {
      const vulnerabilities: InsertVulnerability[] = [];
      const lines = content.split('\n');
      const patterns = [
        /req\.headers\.host/i,
        /req\.headers\['host'\]/i,
        /req\.header\(['"]host['"]\)/i,
        /req\.get\(['"]host['"]\)/i,
        /headers\.get\(['"]host['"]\)/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of patterns) {
          if (pattern.test(lines[i])) {
            // Check if host header is used unsafely
            if (content.includes('redirect') || 
                content.includes('Location:') || 
                content.includes('url') || 
                content.includes('reset password')) {
              
              const startLine = Math.max(0, i - 2);
              const endLine = Math.min(lines.length - 1, i + 2);
              const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
              
              const remediation = `Implement protection against Host Header Injection:
\`\`\`javascript
// Instead of using req.headers.host directly:
app.get('/reset-password', (req, res) => {
  // DON'T DO THIS:
  const resetUrl = \`https://\${req.headers.host}/reset/\${token}\`;
  
  // INSTEAD, use a hardcoded domain or application configuration:
  const appDomain = process.env.APP_DOMAIN || 'example.com';
  const resetUrl = \`https://\${appDomain}/reset/\${token}\`;
  
  // Or validate the host header against a whitelist
  const validDomains = ['example.com', 'www.example.com', 'api.example.com'];
  const host = req.headers.host;
  
  if (!validDomains.includes(host)) {
    return res.status(400).send('Invalid request');
  }
  
  const resetUrl = \`https://\${host}/reset/\${token}\`;
});
\`\`\``;
              
              vulnerabilities.push({
                repositoryId: 0, // Placeholder, will be set later
                type: "Host Header Injection",
                severity: "critical",
                path: filePath,
                lineStart: startLine + 1,
                lineEnd: endLine + 1,
                vulnerableCode,
                remediation,
                description: "Host Header Injection vulnerability detected. The application uses the Host header from user requests in a security-sensitive context without proper validation.",
                references: "OWASP: Host Header Injection\nCWE-644: Improper Neutralization of HTTP Headers for Scripting Syntax",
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

export const githubAnalyzer = new GitHubAnalyzer();