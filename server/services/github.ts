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
          references: vulnerabilityReferences["SQL Injection"] || null,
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
          references: vulnerabilityReferences["Cross-Site Scripting (XSS)"] || null,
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
          references: vulnerabilityReferences["Insecure Authentication"] || null,
          status: "in-progress"
        },
        {
          repositoryId: repository.id,
          type: "Command Injection",
          severity: "critical",
          path: `${repository.name}/utils/file-processor.js`,
          lineStart: 112,
          lineEnd: 115,
          vulnerableCode: `function processFile(filename) {
  // Execute file conversion
  const cmd = \`convert \${filename} output.png\`;
  exec(cmd, (error, stdout, stderr) => {
    // Process result...`,
          remediation: `Use child_process.execFile with explicit arguments:

\`\`\`javascript
function processFile(filename) {
  // Execute file conversion safely
  execFile('convert', [filename, 'output.png'], (error, stdout, stderr) => {
    // Process result...
\`\`\``,
          description: "This code is vulnerable to command injection attacks because it directly incorporates user input into a shell command string. An attacker could inject additional commands by including shell metacharacters in the filename.",
          references: vulnerabilityReferences["Command Injection"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "NoSQL Injection",
          severity: "critical",
          path: `${repository.name}/services/user-service.js`,
          lineStart: 34,
          lineEnd: 37,
          vulnerableCode: `async function findUser(username) {
  const query = { username: username };
  return await db.collection('users').findOne(query);
}`,
          remediation: `Validate input and use type checking:

\`\`\`javascript
async function findUser(username) {
  if (typeof username !== 'string') {
    throw new Error('Invalid username');
  }
  const query = { username: username };
  return await db.collection('users').findOne(query);
}
\`\`\``,
          description: "This code may be vulnerable to NoSQL injection if the username parameter is not properly validated. An attacker could pass a JSON object with operators like $ne to bypass authentication.",
          references: vulnerabilityReferences["NoSQL Injection"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "Path Traversal",
          severity: "critical",
          path: `${repository.name}/controllers/file-controller.js`,
          lineStart: 23,
          lineEnd: 27,
          vulnerableCode: `app.get('/download', (req, res) => {
  const fileName = req.query.file;
  const filePath = \`/var/www/files/\${fileName}\`;
  res.sendFile(filePath);
});`,
          remediation: `Validate and sanitize the file path:

\`\`\`javascript
const path = require('path');

app.get('/download', (req, res) => {
  const fileName = req.query.file;
  if (!fileName || fileName.includes('..')) {
    return res.status(400).send('Invalid filename');
  }
  const basePath = '/var/www/files/';
  const filePath = path.join(basePath, fileName);
  
  // Ensure the resulting path is still within the intended directory
  if (!filePath.startsWith(basePath)) {
    return res.status(403).send('Access denied');
  }
  
  res.sendFile(filePath);
});
\`\`\``,
          description: "This code is vulnerable to path traversal attacks. An attacker could use '../' sequences in the file parameter to access files outside the intended directory.",
          references: vulnerabilityReferences["Path Traversal"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "HTTP Request Smuggling",
          severity: "critical",
          path: `${repository.name}/app.js`,
          lineStart: 156,
          lineEnd: 161,
          vulnerableCode: `// Setup proxy to backend service
const proxy = require('http-proxy').createProxyServer();

app.all('/api/*', (req, res) => {
  proxy.web(req, res, { target: 'http://backend:8080' });
});`,
          remediation: `Configure strict header parsing and use latest http-proxy version:

\`\`\`javascript
const proxy = require('http-proxy').createProxyServer({
  // Ensure proper handling of potentially malicious headers
  xfwd: false,
  secure: true
});

// Add error handling and header validation
proxy.on('proxyReq', (proxyReq, req, res, options) => {
  // Normalize headers to prevent ambiguity
  if (req.headers['content-length'] && req.headers['transfer-encoding']) {
    // Handle conflicting headers
    delete proxyReq.setHeader('transfer-encoding');
  }
});

app.all('/api/*', (req, res) => {
  proxy.web(req, res, { target: 'http://backend:8080' });
});
\`\`\``,
          description: "This proxy configuration may be vulnerable to HTTP request smuggling if the frontend and backend servers interpret ambiguous HTTP headers differently. This can lead to cache poisoning, request queue poisoning, or security bypass.",
          references: vulnerabilityReferences["HTTP Request Smuggling"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "JWT Token Vulnerability",
          severity: "critical",
          path: `${repository.name}/middleware/auth.js`,
          lineStart: 45,
          lineEnd: 50,
          vulnerableCode: `function generateToken(user) {
  // Generate a JWT token with user info
  return jwt.sign(
    { userId: user.id, role: user.role },
    'secret-key',
    { algorithm: 'HS256' }
  );
}`,
          remediation: `Use environment variable for secret key and consider RS256:

\`\`\`javascript
function generateToken(user) {
  // Get secret from environment variable
  const secretKey = process.env.JWT_SECRET_KEY;
  if (!secretKey) {
    throw new Error('JWT secret key not configured');
  }
  
  return jwt.sign(
    { 
      userId: user.id, 
      role: user.role,
      exp: Math.floor(Date.now() / 1000) + (60 * 60) // 1 hour expiration
    },
    secretKey,
    { algorithm: 'RS256' }
  );
}
\`\`\``,
          description: "This code uses a hardcoded secret key for JWT signing, which is a security vulnerability. Additionally, it doesn't set an expiration time for the token, allowing them to be valid indefinitely.",
          references: vulnerabilityReferences["JWT Token Vulnerability"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "Web Cache Poisoning",
          severity: "moderate",
          path: `${repository.name}/server.js`,
          lineStart: 82,
          lineEnd: 90,
          vulnerableCode: `// Setup caching for API responses
app.use(cache('5 minutes'));

// API endpoint that includes request headers in the response
app.get('/api/config', (req, res) => {
  const config = {
    appName: 'Example App',
    host: req.headers.host
  };
  res.json(config);
});`,
          remediation: `Avoid reflecting unkeyed inputs and implement proper cache control:

\`\`\`javascript
// Setup more selective caching with proper cache keys
const cacheMiddleware = (duration) => {
  return (req, res, next) => {
    // Only cache for specific authenticated states
    if (req.path.startsWith('/api/public')) {
      res.setHeader('Cache-Control', \`public, max-age=\${duration}\`);
    } else {
      res.setHeader('Cache-Control', 'private, no-store');
    }
    next();
  };
};

app.use(cacheMiddleware(300)); // 5 minutes for cacheable content

// API endpoint that doesn't reflect unvalidated headers
app.get('/api/config', (req, res) => {
  const config = {
    appName: 'Example App',
    // Don't include user-controllable data in cached responses
    // host: req.headers.host
  };
  res.json(config);
});
\`\`\``,
          description: "This code is vulnerable to web cache poisoning because it reflects user-controllable input (HTTP headers) in a cached response. An attacker could manipulate these headers to inject malicious content that would be cached and served to other users.",
          references: vulnerabilityReferences["Web Cache Poisoning"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "XML External Entity (XXE)",
          severity: "critical",
          path: `${repository.name}/services/document-parser.js`,
          lineStart: 18,
          lineEnd: 25,
          vulnerableCode: `function parseXmlDocument(xmlString) {
  const DOMParser = require('xmldom').DOMParser;
  const parser = new DOMParser();
  
  // Parse the XML document
  const doc = parser.parseFromString(xmlString, 'text/xml');
  return processDocument(doc);
}`,
          remediation: `Disable external entity processing:

\`\`\`javascript
function parseXmlDocument(xmlString) {
  const DOMParser = require('xmldom').DOMParser;
  
  // Configure parser with secure options
  const parser = new DOMParser({
    errorHandler: {
      warning: () => {},
      error: () => {},
      fatalError: (e) => { throw e; }
    },
    // Disable external entity processing
    resolveEntities: false
  });
  
  // Validate input before parsing
  if (xmlString.includes('<!ENTITY') || xmlString.includes('<!DOCTYPE')) {
    throw new Error('XML with DOCTYPE or ENTITY not allowed');
  }
  
  // Parse the XML document
  const doc = parser.parseFromString(xmlString, 'text/xml');
  return processDocument(doc);
}
\`\`\``,
          description: "This code is vulnerable to XML External Entity (XXE) attacks because it parses XML documents without disabling external entity processing. An attacker could exploit this to read local files, perform server-side request forgery, or cause denial of service.",
          references: vulnerabilityReferences["XML External Entity (XXE)"] || null,
          status: "open"
        },
        {
          repositoryId: repository.id,
          type: "Cross-Site Request Forgery (CSRF)",
          severity: "moderate",
          path: `${repository.name}/routes/account.js`,
          lineStart: 28,
          lineEnd: 34,
          vulnerableCode: `app.post('/account/update', isAuthenticated, (req, res) => {
  const { email, name } = req.body;
  
  // Update user account with new details
  updateUserAccount(req.user.id, email, name);
  res.redirect('/account');
});`,
          remediation: `Implement CSRF protection using tokens:

\`\`\`javascript
const csrf = require('csurf');
const csrfProtection = csrf({ cookie: true });

// Generate CSRF token for the form
app.get('/account', isAuthenticated, csrfProtection, (req, res) => {
  res.render('account', { csrfToken: req.csrfToken() });
});

// Validate CSRF token on the form submission
app.post('/account/update', isAuthenticated, csrfProtection, (req, res) => {
  const { email, name } = req.body;
  
  // Update user account with new details
  updateUserAccount(req.user.id, email, name);
  res.redirect('/account');
});

// In your HTML form:
// <input type="hidden" name="_csrf" value="{{csrfToken}}">
\`\`\``,
          description: "This code is vulnerable to Cross-Site Request Forgery (CSRF) because it lacks a CSRF token validation mechanism. An attacker could trick a user into submitting a form that changes their account details without their knowledge or consent.",
          references: vulnerabilityReferences["Cross-Site Request Forgery (CSRF)"] || null,
          status: "open"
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