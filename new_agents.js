  {
    name: "HostHeaderInjectionAgent",
    description: "Detects Host Header Injection vulnerabilities",
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
    analyzeFile: async (filePath, content) => {
      const vulnerabilities = [];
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
  }