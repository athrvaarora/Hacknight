import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';

/**
 * HTTP Request Smuggling Agent
 * State-of-the-art detection for HTTP Request Smuggling vulnerabilities
 * 
 * HTTP Request Smuggling occurs when a web application or proxy server processes HTTP requests
 * inconsistently, allowing attackers to "smuggle" requests to bypass security controls,
 * poison web caches, or hijack user sessions.
 * 
 * This agent detects:
 * - Content-Length + Transfer-Encoding conflicts
 * - Frontend/backend parser discrepancies
 * - HTTP/1.1 and HTTP/2 downgrade vulnerabilities
 * - Problematic proxy configurations
 * - Missing headers or incorrect header parsing
 */
export const HttpRequestSmugglingAgent: AnalysisAgent = {
  name: "HttpRequestSmugglingAgent",
  description: "Advanced HTTP Request Smuggling vulnerability detection",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that aren't relevant to HTTP request smuggling
    if (!isRelevantForRequestSmuggling(filePath, content)) {
      return vulnerabilities;
    }
    
    const lines = content.split('\n');
    
    // Analyze code for request smuggling vulnerabilities
    const smugglingVulnerabilities = [
      ...detectContentLengthIssues(lines, filePath),
      ...detectTransferEncodingIssues(lines, filePath),
      ...detectProxyConfigurations(lines, filePath),
      ...detectHeaderParsingIssues(lines, filePath),
      ...detectHttp2Vulnerabilities(lines, filePath)
    ];
    
    // Add repository ID placeholder to be filled later
    for (const vuln of smugglingVulnerabilities) {
      vulnerabilities.push({
        repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
        ...vuln
      });
    }
    
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for HTTP request smuggling analysis
 */
function isRelevantForRequestSmuggling(filePath: string, content: string): boolean {
  // Check file extension first for efficiency
  const isWebFile = /\.(js|ts|jsx|tsx|py|rb|php|java|go|conf|cfg|config|xml)$/i.test(filePath);
  
  if (!isWebFile) {
    return false;
  }
  
  // Check for proxy/server configuration patterns
  const serverPatterns = [
    // Web servers
    /nginx|apache|tomcat|iis|caddy|lighttpd|httpd\.conf/i,
    // Proxies
    /proxy|load\s*balanc|reverse\s*proxy|haproxy|squid|traefik|envoy|istio|linkerd/i,
    // HTTP parsing
    /content-length|transfer-encoding|chunked|http\s*headers|parseRequest|http\/1\.1|http\/2/i,
    // Server frameworks with potential for request smuggling
    /express|koa|fastify|nest|flask|django|spring|rails/i,
    // HTTP libraries
    /http\s*client|http\s*request|axios|fetch|superagent|requests/i
  ];
  
  for (const pattern of serverPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Detect Content-Length issues that could lead to request smuggling
 */
function detectContentLengthIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for Content-Length related issues
  const contentLengthPatterns = [
    {
      pattern: /content-length|Content-Length|contentLength/i,
      description: "Multiple Content-Length headers processing",
      checkFunc: (code: string, line: string) => {
        // Check if the code might process Content-Length without validation
        return !/validateHeaders|validateContentLength|sanitizeHeaders|\.first\(\)|\.indexOf\(/.test(code) &&
               /getHeader|headers\[|headers\.get|headers\.set|req\.headers/i.test(code);
      }
    },
    {
      pattern: /content-length|Content-Length|contentLength/i,
      description: "Incorrect Content-Length parsing",
      checkFunc: (code: string, line: string) => {
        // Check if Content-Length is parsed unsafely
        return /parseInt|parseFloat|Number|toString\(\)|\.length/i.test(line) &&
               !/validation|sanitize|isNaN|Number\.isInteger/i.test(code);
      }
    },
    {
      pattern: /setHeader\((['"]Content-Length['"]|['"]content-length['"])/i,
      description: "Setting Content-Length header incorrectly",
      checkFunc: (code: string, line: string) => {
        // Check if Content-Length is set in a potentially unsafe way
        return !/Buffer\.byteLength|encode|encodeURI|validateLength/i.test(code);
      }
    }
  ];
  
  // Check for Content-Length issues
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of contentLengthPatterns) {
      if (pattern.test(line)) {
        // Get surrounding context for better analysis
        const contextStart = Math.max(0, i - 7);
        const contextEnd = Math.min(lines.length - 1, i + 7);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode, line)) {
          vulnerabilities.push({
            type: "HTTP Request Smuggling",
            severity: "critical",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getContentLengthRemediation(filePath),
            description: `${description}. The application might process Content-Length headers incorrectly, which can lead to HTTP Request Smuggling. This allows attackers to bypass security controls, poison web caches, or hijack user sessions by making front-end and back-end servers interpret requests differently.`,
            references: "PortSwigger: HTTP Request Smuggling\nCWE-444: Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling')\nOWASP: HTTP Request Smuggling",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect Transfer-Encoding issues that could lead to request smuggling
 */
function detectTransferEncodingIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for Transfer-Encoding related issues
  const transferEncodingPatterns = [
    {
      pattern: /transfer-encoding|Transfer-Encoding|transferEncoding/i,
      description: "Processing Transfer-Encoding without validation",
      checkFunc: (code: string, line: string) => {
        // Check if Transfer-Encoding is processed without proper validation
        return !/validateHeaders|validateTransferEncoding|sanitizeHeaders/i.test(code) &&
               /getHeader|headers\[|headers\.get|headers\.set|req\.headers/i.test(code);
      }
    },
    {
      pattern: /chunked|Transfer-Encoding|transferEncoding/i,
      description: "Potentially unsafe chunked encoding handling",
      checkFunc: (code: string, line: string) => {
        // Check for unsafe chunked encoding handling
        return /parseChunked|readChunked/i.test(code) &&
               !/validateChunk|sanitizeChunk|verifyChunkSize/i.test(code);
      }
    },
    {
      pattern: /setHeader\((['"]Transfer-Encoding['"]|['"]transfer-encoding['"])/i,
      description: "Setting Transfer-Encoding header incorrectly",
      checkFunc: (code: string, line: string) => {
        // Detect potentially dangerous Transfer-Encoding manipulation
        return !(
          /chunked/.test(line) && 
          /validation|sanitize/.test(code)
        );
      }
    }
  ];
  
  // Check for Transfer-Encoding issues
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of transferEncodingPatterns) {
      if (pattern.test(line)) {
        // Get surrounding context for better analysis
        const contextStart = Math.max(0, i - 7);
        const contextEnd = Math.min(lines.length - 1, i + 7);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode, line)) {
          vulnerabilities.push({
            type: "HTTP Request Smuggling",
            severity: "critical",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getTransferEncodingRemediation(filePath),
            description: `${description}. The application might handle Transfer-Encoding headers incorrectly, which can lead to HTTP Request Smuggling. This can happen when front-end and back-end servers interpret chunked encoding differently, allowing attackers to smuggle requests.`,
            references: "PortSwigger: HTTP Request Smuggling\nCWE-444: Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling')\nOWASP: HTTP Request Smuggling",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect problematic proxy configurations
 */
function detectProxyConfigurations(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Only process specific files for proxy configurations
  if (!isProxyConfigFile(filePath)) {
    return vulnerabilities;
  }
  
  // Patterns for proxy configuration issues
  const proxyConfigPatterns = [
    {
      pattern: /proxy_pass|ProxyPass|forward_for|X-Forwarded-For/i,
      description: "Potentially unsafe proxy configuration",
      checkFunc: (code: string) => {
        // Check if there's no explicit header sanitization or validation
        return !/underscores_in_headers\s+on|proxy_request_buffering\s+on|ignore_invalid_headers\s+off/i.test(code);
      }
    },
    {
      pattern: /http\s+{|server\s+{|location\s+/i,
      description: "Nginx configuration vulnerable to request smuggling",
      checkFunc: (code: string) => {
        // Check for Nginx specific settings that prevent request smuggling
        return /proxy_pass/.test(code) && 
               !/proxy_http_version\s+1\.1|http2/.test(code);
      }
    },
    {
      pattern: /mod_proxy|SetEnv\s+proxy|ProxyPreserveHost|ProxyRequests/i,
      description: "Apache configuration vulnerable to request smuggling",
      checkFunc: (code: string) => {
        // Check for Apache specific unsafe proxy settings
        return !/RequestReadTimeout|LimitRequestFields|LimitRequestFieldSize/.test(code);
      }
    },
    {
      pattern: /frontend\s+|backend\s+|listen\s+|server\s+/i,
      description: "HAProxy configuration vulnerable to request smuggling",
      checkFunc: (code: string) => {
        // Check for HAProxy specific unsafe settings
        return /mode\s+http/.test(code) && 
               !/http-buffer-request|option\s+http-server-close|option\s+http-pretend-keepalive/.test(code);
      }
    }
  ];
  
  // Process the entire file content for proxy configurations
  const fileContent = lines.join('\n');
  
  for (const { pattern, description, checkFunc } of proxyConfigPatterns) {
    if (pattern.test(fileContent)) {
      if (checkFunc(fileContent)) {
        // Find a representative section of the configuration
        let startLine = 0;
        let endLine = Math.min(lines.length - 1, 30); // Show a reasonable chunk
        
        // Try to find relevant section
        for (let i = 0; i < lines.length; i++) {
          if (pattern.test(lines[i])) {
            startLine = Math.max(0, i - 10);
            endLine = Math.min(lines.length - 1, i + 10);
            break;
          }
        }
        
        const contextCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          type: "HTTP Request Smuggling",
          severity: "critical",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode: contextCode,
          remediation: getProxyConfigRemediation(filePath),
          description: `${description}. The proxy configuration doesn't have safeguards against HTTP Request Smuggling. When frontend and backend servers interpret requests differently, attackers can smuggle malicious requests past security controls.`,
          references: "PortSwigger: HTTP Request Smuggling\nCWE-444: Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling')\nOWASP: HTTP Request Smuggling",
          status: "open"
        });
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect header parsing issues that could lead to request smuggling
 */
function detectHeaderParsingIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for header parsing issues
  const headerParsingPatterns = [
    {
      pattern: /headers\[|getHeader|req\.headers|headers\.get|headers\./i,
      description: "Unsafe handling of HTTP headers",
      checkFunc: (code: string, line: string) => {
        // Check for unsafe header handling
        return (/headers\[['"](content-length|transfer-encoding|host)['"]\]/i.test(line) ||
                /headers\.(contentLength|transferEncoding|host)/i.test(line)) &&
               !/validate|sanitize|normalize|stripUnsafe/.test(code);
      }
    },
    {
      pattern: /http\.createServer|new\s+Server|app\s*=\s*express|app\s*=\s*koa/i,
      description: "HTTP server without header validation",
      checkFunc: (code: string) => {
        // Check if there's no explicit header validation middleware or configuration
        return !/(hpp\(|helmet|cors|bodyParser\.json\(\s*\{\s*verify|validateHeaders|headerValidator)/i.test(code);
      }
    },
    {
      pattern: /express\(\)|koa\(\)|fastify\(\)|http\.createServer/i,
      description: "Server with potentially unsafe header processing",
      checkFunc: (code: string) => {
        // Check for multiple headers handling, which is a common issue in request smuggling
        return !/(trustProxy|helmet|secure|noSniff|frameguard)/i.test(code) &&
               /(bodyParser|express\.json|express\.urlencoded)/i.test(code);
      }
    }
  ];
  
  // Check for header parsing issues
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of headerParsingPatterns) {
      if (pattern.test(line)) {
        // Get surrounding context for better analysis
        const contextStart = Math.max(0, i - 10);
        const contextEnd = Math.min(lines.length - 1, i + 10);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode, line)) {
          vulnerabilities.push({
            type: "HTTP Request Smuggling",
            severity: "high",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getHeaderParsingRemediation(filePath),
            description: `${description}. The application doesn't properly validate or normalize HTTP headers, which is necessary to prevent request smuggling. When servers or proxies in a chain interpret headers inconsistently, attackers can craft malicious requests that bypass security controls.`,
            references: "PortSwigger: HTTP Request Smuggling\nCWE-444: Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling')\nOWASP: HTTP Request Smuggling",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect HTTP/2 vulnerabilities related to request smuggling
 */
function detectHttp2Vulnerabilities(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for HTTP/2 vulnerabilities
  const http2Patterns = [
    {
      pattern: /http2|h2|spdy|alpn/i,
      description: "HTTP/2 downgrade vulnerability",
      checkFunc: (code: string) => {
        // Check for HTTP/2 implementations without proper downgrade protections
        return /createServer|Server\(|express|koa|fastify/.test(code) &&
               !/validateHeaders|headerValidation|http2-only/.test(code);
      }
    },
    {
      pattern: /http2\.createServer|createSecureServer|alpnProtocols/i,
      description: "HTTP/2 server with unsafe downgrade handling",
      checkFunc: (code: string) => {
        // Check for explicit protections against protocol downgrade attacks
        return !/allowHTTP1|rejectUnauthorized|strictSSL/.test(code) ||
               /allowHTTP1\s*[:=]\s*true/.test(code);
      }
    }
  ];
  
  // Check for HTTP/2 vulnerabilities
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of http2Patterns) {
      if (pattern.test(line)) {
        // Get surrounding context for better analysis
        const contextStart = Math.max(0, i - 10);
        const contextEnd = Math.min(lines.length - 1, i + 10);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode)) {
          vulnerabilities.push({
            type: "HTTP Request Smuggling",
            severity: "high",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getHttp2Remediation(filePath),
            description: `${description}. The application doesn't properly handle HTTP protocol version negotiation or downgrades, which can lead to request smuggling. Attackers can exploit inconsistencies between HTTP/2 and HTTP/1.1 processing to smuggle requests.`,
            references: "PortSwigger: HTTP/2 Request Smuggling\nCWE-444: Inconsistent Interpretation of HTTP Requests\nResearch: HTTP/2: The Sequel is Always Worse",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Check if file is a proxy configuration file
 */
function isProxyConfigFile(filePath: string): boolean {
  return /nginx\.conf|httpd\.conf|apache2\.conf|\.htaccess|haproxy\.cfg|traefik\.(yml|yaml|toml)|proxy\.conf|vhost\.conf|sites-enabled|sites-available/i.test(filePath);
}

/**
 * Get Content-Length remediation
 */
function getContentLengthRemediation(filePath: string): string {
  if (/\.(js|ts)$/i.test(filePath)) {
    // Node.js
    return `Implement proper Content-Length header validation to prevent HTTP Request Smuggling:

\`\`\`javascript
// Express.js middleware to validate Content-Length
function validateContentLength(req, res, next) {
  // Reject requests with multiple Content-Length headers
  const headerValues = req.rawHeaders.filter(
    (h, i) => i % 2 === 0 && h.toLowerCase() === 'content-length'
  );
  
  if (headerValues.length > 1) {
    return res.status(400).send('Invalid request: Multiple Content-Length headers');
  }
  
  // Get Content-Length header
  const contentLength = req.headers['content-length'];
  
  // Validate Content-Length presence if needed
  if (req.method === 'POST' || req.method === 'PUT') {
    if (!contentLength) {
      return res.status(411).send('Length Required');
    }
    
    // Ensure Content-Length is a valid integer
    const length = parseInt(contentLength, 10);
    if (isNaN(length) || length.toString() !== contentLength || length < 0) {
      return res.status(400).send('Invalid Content-Length header');
    }
    
    // Optional: Enforce size limits
    const MAX_SIZE = 10 * 1024 * 1024; // 10MB
    if (length > MAX_SIZE) {
      return res.status(413).send('Request Entity Too Large');
    }
  }
  
  next();
}

// Use the middleware in your Express application
app.use(validateContentLength);

// Or use a comprehensive header validation library
const helmet = require('helmet');
app.use(helmet());

// Configure body-parser with proper verification
app.use(express.json({
  verify: (req, res, buf, encoding) => {
    if (req.headers['content-length'] && 
        parseInt(req.headers['content-length']) !== Buffer.byteLength(buf)) {
      throw new Error('Content-Length mismatch');
    }
  }
}));
\`\`\`

Best practices for preventing Content-Length based request smuggling:
1. Reject requests with multiple Content-Length headers
2. Validate Content-Length header is a valid non-negative integer
3. Verify the actual request body size matches the Content-Length header
4. Use a security middleware like Helmet
5. Set appropriate size limits for request bodies
6. Consider using a dedicated reverse proxy (like Nginx) properly configured to normalize headers
7. Keep your web server and frameworks updated to the latest versions`;
  } else if (/\.py$/i.test(filePath)) {
    // Python
    return `Implement proper Content-Length header validation to prevent HTTP Request Smuggling:

\`\`\`python
# Flask middleware to validate Content-Length
from flask import Flask, request, abort
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)

# Fix headers if behind a proxy
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

@app.before_request
def validate_content_length():
    """Validate Content-Length header to prevent request smuggling."""
    # Get all Content-Length headers (environ contains the raw headers)
    content_length_headers = [
        k for k in request.environ 
        if k.upper() == 'HTTP_CONTENT_LENGTH' or 
           k.upper().startswith('HTTP_CONTENT_LENGTH_')
    ]
    
    # Reject multiple Content-Length headers
    if len(content_length_headers) > 1:
        abort(400, 'Multiple Content-Length headers not allowed')
    
    # Validate Content-Length for request methods with body
    if request.method in ('POST', 'PUT', 'PATCH'):
        content_length = request.headers.get('Content-Length')
        
        # Require Content-Length for these methods
        if content_length is None:
            abort(411, 'Length Required')
        
        try:
            length = int(content_length)
            if length < 0 or str(length) != content_length:
                abort(400, 'Invalid Content-Length header')
            
            # Optional: Enforce size limits
            MAX_SIZE = 10 * 1024 * 1024  # 10MB
            if length > MAX_SIZE:
                abort(413, 'Request Entity Too Large')
                
        except ValueError:
            abort(400, 'Content-Length header must be a valid integer')

# Django middleware to validate Content-Length
# middleware.py
from django.http import HttpResponseBadRequest, HttpResponse

class ContentLengthValidator:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Get all Content-Length related headers
        headers = request.META
        content_length_headers = [
            k for k in headers 
            if k.startswith('HTTP_CONTENT_LENGTH') or 
               k == 'CONTENT_LENGTH'
        ]
        
        # Reject multiple Content-Length headers
        if len(content_length_headers) > 1:
            return HttpResponseBadRequest('Multiple Content-Length headers not allowed')
        
        # Methods that typically include a body
        if request.method in ('POST', 'PUT', 'PATCH'):
            content_length = request.META.get('CONTENT_LENGTH')
            
            if content_length is None:
                return HttpResponse('Length Required', status=411)
            
            try:
                length = int(content_length)
                if length < 0 or str(length) != content_length:
                    return HttpResponseBadRequest('Invalid Content-Length header')
            except ValueError:
                return HttpResponseBadRequest('Content-Length must be a valid integer')
        
        return self.get_response(request)

# In settings.py
MIDDLEWARE = [
    # ... other middleware
    'path.to.middleware.ContentLengthValidator',
    # ... other middleware
]
\`\`\`

Best practices for preventing Content-Length based request smuggling:
1. Reject requests with multiple or malformed Content-Length headers
2. Validate Content-Length is a valid non-negative integer
3. Enforce Content-Length requirement for methods that need it (POST, PUT)
4. Set appropriate size limits for request bodies
5. Use a properly configured reverse proxy (like Nginx) in front of your application
6. Keep your web framework and dependencies updated
7. Consider using a Web Application Firewall (WAF) that can detect smuggling attempts`;
  } else {
    // Generic
    return `Implement proper Content-Length header validation to prevent HTTP Request Smuggling:

\`\`\`
// Pseudocode for Content-Length validation

function validateContentLengthHeader(request):
    // Get all Content-Length headers
    headers = getAllHeaders(request, "Content-Length")
    
    // Reject multiple Content-Length headers
    if headers.length > 1:
        return error(400, "Multiple Content-Length headers not allowed")
    
    contentLength = headers[0]
    
    // Content-Length should be present for methods with body
    if request.method in ["POST", "PUT", "PATCH"]:
        if contentLength is null:
            return error(411, "Length Required")
        
        // Validate Content-Length is a valid non-negative integer
        if !isValidInteger(contentLength) or parseInt(contentLength) < 0:
            return error(400, "Invalid Content-Length header")
        
        // Ensure actual content length matches the header
        actualLength = getBodySize(request.body)
        if parseInt(contentLength) != actualLength:
            return error(400, "Content-Length mismatch")
        
        // Optional: Enforce size limits
        if parseInt(contentLength) > MAX_ALLOWED_SIZE:
            return error(413, "Request Entity Too Large")
    
    // Continue processing the request
    return processRequest(request)
\`\`\`

Web server configuration to prevent request smuggling:

1. Nginx configuration:
\`\`\`nginx
http {
    # Set buffer size limits
    client_body_buffer_size 1k;
    client_header_buffer_size 1k;
    client_max_body_size 10m;
    large_client_header_buffers 2 1k;
    
    # Strict HTTP parsing
    ignore_invalid_headers on;
    underscores_in_headers off;
    
    # Force HTTP/1.1 for backend communication
    proxy_http_version 1.1;
    
    # Clear potentially dangerous headers
    proxy_pass_request_headers on;
    proxy_set_header Content-Length "";
    proxy_set_header Transfer-Encoding "";
    
    # Additional security
    proxy_request_buffering on;
}
\`\`\`

2. Apache configuration:
\`\`\`apache
# Limit request size and fields
LimitRequestBody 10485760
LimitRequestFields 40
LimitRequestFieldSize 8190
LimitRequestLine 8190

# Set timeout to protect against slow requests
RequestReadTimeout header=10-20,MinRate=500 body=10,MinRate=500

# Disable TRACE method
TraceEnable off

# Security headers
Header set X-Content-Type-Options: "nosniff"
\`\`\`

Best practices for preventing Content-Length based request smuggling:
1. Reject requests with multiple Content-Length headers
2. Validate that Content-Length contains only valid non-negative integers
3. Verify the actual request body size matches the Content-Length header
4. Configure front-end proxy servers to normalize or sanitize headers
5. Use dedicated security libraries for your platform
6. Consider using a Web Application Firewall (WAF)
7. Keep all servers and frameworks updated with security patches`;
  }
}

/**
 * Get Transfer-Encoding remediation
 */
function getTransferEncodingRemediation(filePath: string): string {
  if (/\.(js|ts)$/i.test(filePath)) {
    // Node.js
    return `Implement proper Transfer-Encoding header validation to prevent HTTP Request Smuggling:

\`\`\`javascript
// Express.js middleware to validate Transfer-Encoding
function validateTransferEncoding(req, res, next) {
  // Get Transfer-Encoding header
  const transferEncoding = req.headers['transfer-encoding'];
  
  // Check for conflicts between Transfer-Encoding and Content-Length
  if (transferEncoding && req.headers['content-length']) {
    // Request has both headers, potential for request smuggling
    return res.status(400).send('Invalid request: Both Transfer-Encoding and Content-Length present');
  }
  
  // Reject requests with multiple Transfer-Encoding headers
  const headerValues = req.rawHeaders.filter(
    (h, i) => i % 2 === 0 && h.toLowerCase() === 'transfer-encoding'
  );
  
  if (headerValues.length > 1) {
    return res.status(400).send('Invalid request: Multiple Transfer-Encoding headers');
  }
  
  // Validate Transfer-Encoding value if present
  if (transferEncoding) {
    // Most servers only support 'chunked' encoding
    // Reject other values or mixed values that might be interpreted differently
    const encodings = transferEncoding.split(',').map(e => e.trim().toLowerCase());
    
    // Check for unsupported encodings
    const validEncodings = ['chunked'];
    for (const encoding of encodings) {
      if (!validEncodings.includes(encoding)) {
        return res.status(400).send(\`Unsupported Transfer-Encoding: \${encoding}\`);
      }
    }
    
    // If 'chunked' is present, it should be the last encoding
    if (encodings.includes('chunked') && encodings[encodings.length - 1] !== 'chunked') {
      return res.status(400).send('Invalid chunked Transfer-Encoding: chunked must be the final encoding');
    }
  }
  
  next();
}

// Use the middleware in your Express application
app.use(validateTransferEncoding);

// When processing chunked requests, use proper validation
function validateChunk(chunk, encoding) {
  // Verify chunk size is a valid hex number
  const sizeMatch = /^([0-9a-f]+)\\r\\n/i.exec(chunk);
  if (!sizeMatch) {
    throw new Error('Invalid chunk format');
  }
  
  const size = parseInt(sizeMatch[1], 16);
  if (isNaN(size) || size < 0) {
    throw new Error('Invalid chunk size');
  }
  
  // Verify chunk has proper termination
  if (!chunk.endsWith('\\r\\n')) {
    throw new Error('Invalid chunk termination');
  }
  
  // Check for chunk extensions (generally best to reject them)
  if (chunk.includes(';')) {
    throw new Error('Chunk extensions not supported');
  }
  
  return size;
}

// Complete HTTP server with chunked encoding validation
const http = require('http');
const server = http.createServer((req, res) => {
  // Validate headers first
  if (req.headers['transfer-encoding'] && req.headers['content-length']) {
    res.statusCode = 400;
    return res.end('Invalid request: Both Transfer-Encoding and Content-Length present');
  }
  
  // Handle chunked encoding safely
  if (req.headers['transfer-encoding']?.toLowerCase() === 'chunked') {
    let body = '';
    let chunkTimeout;
    
    // Set timeout for chunk processing
    const resetChunkTimeout = () => {
      clearTimeout(chunkTimeout);
      chunkTimeout = setTimeout(() => {
        req.destroy(new Error('Chunk processing timeout'));
      }, 5000); // 5 second timeout
    };
    
    resetChunkTimeout();
    
    req.on('data', (chunk) => {
      resetChunkTimeout();
      
      try {
        // In a real implementation, you'd do proper chunk validation here
        body += chunk.toString();
      } catch (error) {
        req.destroy(error);
      }
    });
    
    req.on('end', () => {
      clearTimeout(chunkTimeout);
      
      // Process the request with the complete body
      res.statusCode = 200;
      res.end('Request processed successfully');
    });
    
    req.on('error', (error) => {
      clearTimeout(chunkTimeout);
      console.error('Request error:', error);
      
      // Only send response if headers haven't been sent yet
      if (!res.headersSent) {
        res.statusCode = 400;
        res.end('Bad Request');
      }
    });
  } else {
    // Normal request handling
    let body = '';
    
    req.on('data', (chunk) => {
      body += chunk.toString();
    });
    
    req.on('end', () => {
      res.statusCode = 200;
      res.end('Request processed successfully');
    });
  }
});
\`\`\`

Best practices for preventing Transfer-Encoding based request smuggling:
1. Reject requests with both Content-Length and Transfer-Encoding headers
2. Reject requests with multiple Transfer-Encoding headers
3. Only accept 'chunked' as a valid Transfer-Encoding value
4. Ensure 'chunked' is the last encoding if multiple encodings are specified
5. Properly validate each chunk's format and size when processing chunked requests
6. Consider using a properly configured reverse proxy to normalize Transfer-Encoding
7. Keep your web server and Node.js updated to the latest versions`;
  } else if (/\.py$/i.test(filePath)) {
    // Python
    return `Implement proper Transfer-Encoding header validation to prevent HTTP Request Smuggling:

\`\`\`python
# Flask middleware to validate Transfer-Encoding
from flask import Flask, request, abort
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)

# Fix headers if behind a proxy
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

@app.before_request
def validate_transfer_encoding():
    """Validate Transfer-Encoding header to prevent request smuggling."""
    # Check for conflicts between Transfer-Encoding and Content-Length
    if 'Transfer-Encoding' in request.headers and 'Content-Length' in request.headers:
        abort(400, 'Invalid request: Both Transfer-Encoding and Content-Length present')
    
    # Get all Transfer-Encoding headers (environ contains the raw headers)
    transfer_encoding_headers = [
        k for k in request.environ 
        if k.upper() == 'HTTP_TRANSFER_ENCODING' or 
           k.upper().startswith('HTTP_TRANSFER_ENCODING_')
    ]
    
    # Reject multiple Transfer-Encoding headers
    if len(transfer_encoding_headers) > 1:
        abort(400, 'Multiple Transfer-Encoding headers not allowed')
    
    # Validate Transfer-Encoding value if present
    if 'Transfer-Encoding' in request.headers:
        transfer_encoding = request.headers['Transfer-Encoding'].lower()
        
        # Most servers only support 'chunked' encoding
        # Split by comma and check each value
        encodings = [enc.strip() for enc in transfer_encoding.split(',')]
        
        # Check for unsupported encodings
        valid_encodings = ['chunked']
        for encoding in encodings:
            if encoding not in valid_encodings:
                abort(400, f'Unsupported Transfer-Encoding: {encoding}')
        
        # If 'chunked' is present, it should be the last encoding
        if 'chunked' in encodings and encodings[-1] != 'chunked':
            abort(400, 'Invalid chunked Transfer-Encoding: chunked must be the final encoding')

# Django middleware to validate Transfer-Encoding
# middleware.py
from django.http import HttpResponseBadRequest

class TransferEncodingValidator:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Check for conflicts between Transfer-Encoding and Content-Length
        has_transfer_encoding = 'HTTP_TRANSFER_ENCODING' in request.META
        has_content_length = 'CONTENT_LENGTH' in request.META
        
        if has_transfer_encoding and has_content_length:
            return HttpResponseBadRequest(
                'Invalid request: Both Transfer-Encoding and Content-Length present'
            )
        
        # Get all Transfer-Encoding related headers
        headers = request.META
        transfer_encoding_headers = [
            k for k in headers 
            if k.startswith('HTTP_TRANSFER_ENCODING') or 
               k == 'HTTP_TRANSFER_ENCODING'
        ]
        
        # Reject multiple Transfer-Encoding headers
        if len(transfer_encoding_headers) > 1:
            return HttpResponseBadRequest('Multiple Transfer-Encoding headers not allowed')
        
        # Validate Transfer-Encoding value if present
        if has_transfer_encoding:
            transfer_encoding = request.META['HTTP_TRANSFER_ENCODING'].lower()
            encodings = [enc.strip() for enc in transfer_encoding.split(',')]
            
            # Check for unsupported encodings
            valid_encodings = ['chunked']
            for encoding in encodings:
                if encoding not in valid_encodings:
                    return HttpResponseBadRequest(f'Unsupported Transfer-Encoding: {encoding}')
            
            # If 'chunked' is present, it should be the last encoding
            if 'chunked' in encodings and encodings[-1] != 'chunked':
                return HttpResponseBadRequest(
                    'Invalid chunked Transfer-Encoding: chunked must be the final encoding'
                )
        
        return self.get_response(request)

# In settings.py
MIDDLEWARE = [
    # ... other middleware
    'path.to.middleware.TransferEncodingValidator',
    # ... other middleware
]
\`\`\`

Best practices for preventing Transfer-Encoding based request smuggling:
1. Reject requests with both Content-Length and Transfer-Encoding headers
2. Reject requests with multiple Transfer-Encoding headers
3. Only accept 'chunked' as a valid Transfer-Encoding value
4. Ensure 'chunked' is the last encoding if multiple encodings are specified
5. Configure server/framework to normalize headers before processing
6. Use a properly configured reverse proxy like Nginx to normalize headers
7. Keep your web frameworks and WSGI/ASGI servers updated`;
  } else if (/nginx\.conf|\.conf$/i.test(filePath)) {
    // Nginx config
    return `Configure Nginx to prevent Transfer-Encoding based request smuggling:

\`\`\`nginx
http {
    # General security settings
    server_tokens off;
    
    # Configure client request limits
    client_body_buffer_size 1k;
    client_header_buffer_size 1k;
    client_max_body_size 10m;
    large_client_header_buffers 2 1k;
    
    # HTTP parsing settings
    ignore_invalid_headers on;
    underscores_in_headers off;
    
    # When proxying requests to backend servers
    server {
        listen 80;
        
        # Clear potentially dangerous headers when proxying
        location / {
            # Proxy settings
            proxy_pass http://backend;
            
            # Always use HTTP/1.1 for backend connections
            proxy_http_version 1.1;
            
            # Remove transfer-encoding and set it explicitly if needed
            proxy_set_header Transfer-Encoding "";
            
            # Normalize content-length header
            proxy_set_header Content-Length $content_length;
            
            # Buffer requests to ensure proper handling
            proxy_request_buffering on;
            
            # Additional security headers
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Real-IP $remote_addr;
            
            # Optional: Use HTTPS for backend connections
            # proxy_ssl_verify on;
            # proxy_ssl_server_name on;
        }
    }
    
    # Backend server configuration
    upstream backend {
        server backend_server:8080;
        
        # Optional: Enable keepalive
        keepalive 32;
    }
}
\`\`\`

Best practices for Nginx configuration to prevent request smuggling:
1. Explicitly set Transfer-Encoding and Content-Length headers when proxying
2. Use HTTP/1.1 for backend connections (proxy_http_version 1.1)
3. Enable request buffering to ensure headers are fully parsed before forwarding
4. Set limits on request sizes and buffer sizes
5. Configure strict header parsing rules
6. Keep Nginx updated to the latest version
7. Consider adding a Web Application Firewall (WAF) like ModSecurity for Nginx`;
  } else if (/apache|httpd\.conf$/i.test(filePath)) {
    // Apache config
    return `Configure Apache to prevent Transfer-Encoding based request smuggling:

\`\`\`apache
# Security settings to prevent HTTP Request Smuggling

# Limit request size and fields
LimitRequestBody 10485760
LimitRequestFields 40
LimitRequestFieldSize 8190
LimitRequestLine 8190

# Set timeout to protect against slow requests
RequestReadTimeout header=10-20,MinRate=500 body=10,MinRate=500

# Disable TRACE method
TraceEnable off

# Normalize headers in proxied requests
<IfModule mod_headers.c>
    # When proxying to a backend server
    RequestHeader unset Transfer-Encoding
    RequestHeader unset Content-Length
</IfModule>

# Proxy configuration
<IfModule mod_proxy.c>
    ProxyRequests Off
    
    # Normalize headers when proxying
    SetEnv proxy-nokeepalive 1
    SetEnv proxy-initial-not-pooled
    
    # Only accept specific transfer encodings
    SetEnv downgrade-1.0
    
    # Use HTTP/1.1 for backend connections
    SetEnv force-proxy-request-1.1
    
    # Secure proxy settings
    ProxyPreserveHost On
    
    # Set a specific timeout for proxied requests
    ProxyTimeout 60
    
    # Example proxy configuration
    <Location "/app">
        ProxyPass http://backend/app
        ProxyPassReverse http://backend/app
        
        # Explicitly set content-length header
        RequestHeader set Content-Length "%{Content-Length}e" env=CONTENT_LENGTH
    </Location>
</IfModule>

# ModSecurity configuration for advanced protection
<IfModule security2_module>
    # Enable ModSecurity
    SecRuleEngine On
    
    # Include Core Rule Set (CRS)
    Include modsecurity.d/owasp-crs/crs-setup.conf
    Include modsecurity.d/owasp-crs/rules/*.conf
    
    # Custom rule to detect request smuggling attempts
    SecRule REQUEST_HEADERS:Content-Length "!^$" "chain,id:1000,phase:1,t:none,block,msg:'Potential HTTP Request Smuggling Attack'"
    SecRule REQUEST_HEADERS:Transfer-Encoding "!^$" "t:none"
</IfModule>
\`\`\`

Best practices for Apache configuration to prevent request smuggling:
1. Explicitly control Transfer-Encoding and Content-Length headers when proxying
2. Set limits on request fields and sizes
3. Use appropriate request timeouts
4. Configure strict HTTP parsing
5. Consider implementing ModSecurity with the OWASP Core Rule Set
6. Keep Apache updated to the latest version
7. Use dedicated security modules to detect and block smuggling attempts`;
  } else {
    // Generic
    return `Implement proper Transfer-Encoding header validation to prevent HTTP Request Smuggling:

\`\`\`
// Pseudocode for Transfer-Encoding validation

function validateTransferEncodingHeader(request):
    // Check for conflicts between Transfer-Encoding and Content-Length
    if hasHeader(request, "Transfer-Encoding") and hasHeader(request, "Content-Length"):
        return error(400, "Invalid request: Both Transfer-Encoding and Content-Length present")
    
    // Get all Transfer-Encoding headers
    headers = getAllHeaders(request, "Transfer-Encoding")
    
    // Reject multiple Transfer-Encoding headers
    if headers.length > 1:
        return error(400, "Multiple Transfer-Encoding headers not allowed")
    
    // Validate Transfer-Encoding value if present
    if headers.length == 1:
        transferEncoding = headers[0].toLowerCase()
        
        // Split by comma and check each value
        encodings = splitAndTrim(transferEncoding, ",")
        
        // Check for unsupported encodings
        validEncodings = ["chunked"]
        for encoding in encodings:
            if encoding not in validEncodings:
                return error(400, "Unsupported Transfer-Encoding: " + encoding)
        
        // If 'chunked' is present, it should be the last encoding
        if "chunked" in encodings and encodings[-1] != "chunked":
            return error(400, "Invalid chunked Transfer-Encoding: chunked must be the final encoding")
    
    // Continue processing the request
    return processRequest(request)

// Function to process chunked request safely
function processChunkedRequest(request):
    body = ""
    
    try:
        while true:
            // Read chunk size line
            chunkSizeLine = readLine(request)
            
            // Remove any chunk extensions (anything after a semicolon)
            if ";" in chunkSizeLine:
                chunkSizeLine = chunkSizeLine.split(";")[0]
            
            // Parse chunk size as hex
            chunkSize = parseHexInt(chunkSizeLine)
            
            // Check for end of chunks
            if chunkSize == 0:
                break
            
            // Read chunk data
            chunkData = readBytes(request, chunkSize)
            body += chunkData
            
            // Read and verify chunk terminator (CRLF)
            terminator = readBytes(request, 2)
            if terminator != "\r\n":
                return error(400, "Invalid chunk format: missing chunk terminator")
        
        // Read trailers if any
        trailers = readHeaders(request)
        
        return body
    catch (error):
        return error(400, "Error processing chunked request: " + error.message)
\`\`\`

General server configuration principles to prevent request smuggling:

1. Use consistent HTTP parsing across all servers in your architecture.
2. Configure front-end servers to normalize headers before forwarding to back-end servers.
3. Use HTTP/1.1 for all server-to-server communication.
4. Set explicit rules for handling Transfer-Encoding and Content-Length:
   - Reject requests with both headers present
   - Only accept 'chunked' as a valid Transfer-Encoding value
   - Ensure proper chunk format validation
5. Implement strict timeout policies for all HTTP connections.
6. Keep all web servers, proxies, and load balancers updated.
7. Enable detailed logging to detect potential smuggling attempts.
8. Consider implementing a Web Application Firewall (WAF) to detect and block advanced attack patterns.`;
  }
}

/**
 * Get proxy configuration remediation
 */
function getProxyConfigRemediation(filePath: string): string {
  if (/nginx\.conf|nginx/i.test(filePath)) {
    // Nginx config
    return `Configure Nginx to prevent HTTP Request Smuggling:

\`\`\`nginx
http {
    # Security settings
    server_tokens off;
    
    # Configure request limits
    client_body_buffer_size 1k;
    client_header_buffer_size 1k;
    client_max_body_size 10m;
    large_client_header_buffers 2 1k;
    
    # HTTP parsing settings
    ignore_invalid_headers on;
    underscores_in_headers off;
    
    # Maximum header size
    large_client_header_buffers 4 16k;
    
    # Set a default server to handle unexpected requests
    server {
        listen 80 default_server;
        listen [::]:80 default_server;
        
        server_name _;
        return 444;
    }
    
    # Main server configuration
    server {
        listen 80;
        server_name example.com;
        
        # Security headers
        add_header X-Content-Type-Options nosniff;
        add_header X-XSS-Protection "1; mode=block";
        add_header X-Frame-Options SAMEORIGIN;
        
        # Proxy configuration
        location / {
            # Use HTTP/1.1 for backend connections
            proxy_http_version 1.1;
            
            # Handle connection headers explicitly
            proxy_set_header Connection "";
            
            # Remove potentially dangerous headers and set them explicitly
            proxy_set_header Transfer-Encoding "";
            
            # Normalize content-length header
            proxy_set_header Content-Length $content_length;
            
            # Buffer requests to ensure complete parsing before forwarding
            proxy_request_buffering on;
            
            # Set appropriate timeouts
            proxy_connect_timeout 60s;
            proxy_send_timeout 60s;
            proxy_read_timeout 60s;
            
            # Control keepalive connections
            proxy_socket_keepalive on;
            
            # Specify backend server
            proxy_pass http://backend;
            
            # Set important headers for backend
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
    }
    
    # Backend server definition
    upstream backend {
        server backend_server:8080;
        
        # Use the least_conn method to distribute load
        least_conn;
        
        # Enable keepalive connections to backend
        keepalive 32;
    }
}
\`\`\`

Best practices for Nginx configuration to prevent request smuggling:
1. Use HTTP/1.1 for backend connections (proxy_http_version 1.1)
2. Explicitly handle Transfer-Encoding and Content-Length headers
3. Enable request buffering to ensure complete parsing before forwarding
4. Set appropriate buffer sizes and request limits
5. Configure strict header parsing rules
6. Set appropriate timeouts for connections
7. Keep Nginx updated to the latest version
8. Consider adding dedicated security modules like ModSecurity for Nginx`;
  } else if (/apache|httpd\.conf/i.test(filePath)) {
    // Apache config
    return `Configure Apache to prevent HTTP Request Smuggling:

\`\`\`apache
# Security settings to prevent HTTP Request Smuggling

# Limit request size and fields
LimitRequestBody 10485760
LimitRequestFields 40
LimitRequestFieldSize 8190
LimitRequestLine 8190

# Set timeout to protect against slow requests
RequestReadTimeout header=10-20,MinRate=500 body=10,MinRate=500

# Disable TRACE method
TraceEnable off

# Mod_security configuration for request smuggling protection
<IfModule security2_module>
    SecRuleEngine On
    
    # Detect and block requests with both Transfer-Encoding and Content-Length
    SecRule &REQUEST_HEADERS:Transfer-Encoding "@gt 0" "chain,phase:1,id:1000,deny,status:400,msg:'Potential request smuggling'"
    SecRule &REQUEST_HEADERS:Content-Length "@gt 0" ""
    
    # Detect multiple Transfer-Encoding headers
    SecRule &REQUEST_HEADERS:Transfer-Encoding "@gt 1" "phase:1,id:1001,deny,status:400,msg:'Multiple Transfer-Encoding headers'"
    
    # Detect multiple Content-Length headers
    SecRule &REQUEST_HEADERS:Content-Length "@gt 1" "phase:1,id:1002,deny,status:400,msg:'Multiple Content-Length headers'"
    
    # Detect non-standard Transfer-Encoding values
    SecRule REQUEST_HEADERS:Transfer-Encoding "!^chunked$" "phase:1,id:1003,deny,status:400,msg:'Invalid Transfer-Encoding header'"
</IfModule>

# Proxy configuration
<IfModule mod_proxy.c>
    ProxyRequests Off
    
    # Don't pass certain headers to the backend
    ProxyPassInheritHeaders Off
    
    # Normalize headers when proxying
    <Location "/">
        # Remove and set headers explicitly
        RequestHeader unset Transfer-Encoding
        RequestHeader unset Content-Length
        RequestHeader unset Connection
        
        # Use HTTP/1.1 for backend connections
        SetEnv force-proxy-request-1.1
        
        # Set explicit backend URL
        ProxyPass http://backend/
        ProxyPassReverse http://backend/
        
        # Add necessary headers
        RequestHeader set Host "%{HTTP_HOST}e"
        RequestHeader set X-Forwarded-For "%{REMOTE_ADDR}e"
        RequestHeader set X-Real-IP "%{REMOTE_ADDR}e"
        RequestHeader set X-Forwarded-Proto "http"
    </Location>
    
    # Set a specific timeout for proxied requests
    ProxyTimeout 60
    
    # Disable keepalive to prevent connection reuse issues
    SetEnv proxy-nokeepalive 1
    SetEnv proxy-initial-not-pooled
</IfModule>

# Enable HTTP/2 for frontend but use HTTP/1.1 for backend
<IfModule http2_module>
    Protocols h2 h2c http/1.1
    
    # Don't use HTTP/2 for proxying
    H2ProxyRequests Off
</IfModule>
\`\`\`

Best practices for Apache configuration to prevent request smuggling:
1. Explicitly control Transfer-Encoding and Content-Length headers when proxying
2. Set limits on request fields and sizes
3. Use appropriate request timeouts
4. Configure strict HTTP parsing
5. Implement ModSecurity with rules to detect smuggling attempts
6. Keep Apache updated to the latest version
7. Consider disabling HTTP pipelining if not needed
8. Use HTTP/1.1 for backend communications, even if using HTTP/2 for clients`;
  } else if (/haproxy|\.cfg$/i.test(filePath)) {
    // HAProxy config
    return `Configure HAProxy to prevent HTTP Request Smuggling:

\`\`\`
# Global settings
global
    log local0 notice
    maxconn 4096
    user haproxy
    group haproxy
    
    # Security settings
    tune.http.maxhdr 64              # Maximum number of headers
    tune.http.logurilen 8192         # Maximum URI length to log
    
    # Increase header sizes to prevent overflows
    tune.bufsize 32768
    
    # OCSP stapling (security enhancement)
    ssl-default-bind-options ssl-min-ver TLSv1.2 prefer-client-ciphers no-tls-tickets

# Default settings
defaults
    log     global
    mode    http
    option  httplog
    option  dontlognull
    
    # Timeouts
    timeout connect 10s
    timeout client  30s
    timeout server  30s
    
    # HTTP request smuggling protections
    timeout http-request 10s       # Timeout for receiving a request header
    option http-buffer-request     # Buffer the request to normalize headers
    
    # Security options
    option forwardfor              # Add X-Forwarded-For header
    option http-server-close       # Close server connections after response
    option httpclose               # Close connections without Keep-Alive

# Frontend configuration
frontend http_front
    bind *:80
    mode http
    
    # Security settings
    option http-pretend-keepalive      # Normalize client connections
    
    # Maximum request size
    declare capture request len 512
    
    # Block potentially malicious requests
    http-request deny if { req.hdr_cnt(content-length) gt 1 }
    http-request deny if { req.hdr_cnt(transfer-encoding) gt 1 }
    http-request deny if { req.hdr(transfer-encoding) -i -m found } { req.hdr(content-length) -i -m found }
    
    # Normalize headers before forwarding
    http-request del-header transfer-encoding
    http-request set-header Content-Length %[req.body_len]
    
    # Additional security headers
    http-response set-header X-Content-Type-Options nosniff
    http-response set-header X-XSS-Protection "1; mode=block"
    http-response set-header X-Frame-Options SAMEORIGIN
    
    # Default backend
    default_backend web_servers

# Backend configuration
backend web_servers
    mode http
    balance roundrobin
    option httpchk GET /health
    
    # Normalize requests to the backend
    option http-pretend-keepalive  # Normalize connections
    http-request set-header Host %[req.hdr(host)]
    
    # Explicitly manage Content-Length and Connection headers
    http-request set-header Content-Length %[req.body_len]
    http-request del-header transfer-encoding
    
    # Server definitions
    server web1 web1.internal:8080 check
    server web2 web2.internal:8080 check
\`\`\`

Best practices for HAProxy configuration to prevent request smuggling:
1. Buffer HTTP requests to normalize headers (option http-buffer-request)
2. Explicitly handle or strip Transfer-Encoding and Content-Length headers
3. Deny requests with both Transfer-Encoding and Content-Length headers
4. Deny requests with multiple instances of the same header
5. Use explicit connection handling (http-server-close or httpclose)
6. Set appropriate timeouts for request processing
7. Use HTTP/1.1 between HAProxy and backend servers
8. Keep HAProxy updated to the latest version`;
  } else {
    // Generic proxy config
    return `General proxy configuration best practices to prevent HTTP Request Smuggling:

\`\`\`
# Generic proxy configuration pseudocode

# 1. Header normalization
normalize_headers(request):
    # Remove duplicate headers
    for each header_name in request.headers:
        if count(request.headers[header_name]) > 1:
            # Either reject the request or take the first/last value
            reject_request(400, "Duplicate headers not allowed")
    
    # Check for request smuggling indicators
    if has_header(request, "Transfer-Encoding") and has_header(request, "Content-Length"):
        reject_request(400, "Both Transfer-Encoding and Content-Length present")
    
    # Normalize Transfer-Encoding
    if has_header(request, "Transfer-Encoding"):
        encodings = split_and_trim(get_header(request, "Transfer-Encoding"), ",")
        
        # Validate encoding types
        for encoding in encodings:
            if encoding not in ["chunked"]:
                reject_request(400, "Unsupported Transfer-Encoding")
        
        # If chunked is present, it must be the last encoding
        if "chunked" in encodings and encodings[-1] != "chunked":
            reject_request(400, "Invalid chunked encoding position")
    
    # Normalize Content-Length
    if has_header(request, "Content-Length"):
        value = get_header(request, "Content-Length")
        if not is_valid_integer(value) or parse_int(value) < 0:
            reject_request(400, "Invalid Content-Length")

# 2. Request buffering
buffer_request(request):
    # Buffer the entire request before forwarding
    body = read_complete_body(request)
    
    # Normalize the Content-Length
    set_header(request, "Content-Length", length(body))
    
    # If Transfer-Encoding was chunked, convert to Content-Length
    if get_header(request, "Transfer-Encoding") == "chunked":
        remove_header(request, "Transfer-Encoding")
    
    return modified_request

# 3. Main proxy handler
handle_proxy_request(client_request):
    # Validate and normalize headers
    normalize_headers(client_request)
    
    # Buffer the request
    normalized_request = buffer_request(client_request)
    
    # Set explicit HTTP version for backend
    normalized_request.protocol = "HTTP/1.1"
    
    # Forward to backend
    backend_response = forward_to_backend(normalized_request)
    
    # Return response to client
    return backend_response
\`\`\`

Specific configuration recommendations for different proxy servers:

1. Nginx:
\`\`\`nginx
proxy_http_version 1.1;
proxy_set_header Connection "";
proxy_set_header Transfer-Encoding "";
proxy_set_header Content-Length $content_length;
proxy_request_buffering on;
\`\`\`

2. Apache:
\`\`\`apache
RequestHeader unset Transfer-Encoding
RequestHeader unset Content-Length
SetEnv force-proxy-request-1.1
ProxyTimeout 60
\`\`\`

3. HAProxy:
\`\`\`
option http-buffer-request
http-request deny if { req.hdr_cnt(content-length) gt 1 }
http-request deny if { req.hdr_cnt(transfer-encoding) gt 1 }
http-request deny if { req.hdr(transfer-encoding) -i -m found } { req.hdr(content-length) -i -m found }
\`\`\`

4. Caddy:
\`\`\`
reverse_proxy {
    header_up Transfer-Encoding ""
    header_up Content-Length {http.request.body.length}
    transport http {
        versions 1.1
    }
}
\`\`\`

Best practices for any proxy configuration:
1. Always normalize or explicitly set Transfer-Encoding and Content-Length headers
2. Reject requests with both headers or with malformed values
3. Buffer complete requests before forwarding them
4. Use a consistent HTTP version (preferably HTTP/1.1) between proxy and backend
5. Set appropriate timeouts for request processing
6. Keep all proxy servers updated to the latest versions
7. Consider implementing a Web Application Firewall (WAF) for additional protection`;
  }
}

/**
 * Get header parsing remediation
 */
function getHeaderParsingRemediation(filePath: string): string {
  if (/\.(js|ts)$/i.test(filePath)) {
    // Node.js
    return `Implement proper HTTP header validation to prevent request smuggling:

\`\`\`javascript
// Express.js middleware for header validation
const helmet = require('helmet');
const express = require('express');
const app = express();

// Use Helmet for general header security
app.use(helmet());

// Custom middleware for header validation
function validateHeaders(req, res, next) {
  // Track headers in a case-insensitive way
  const headerMap = new Map();
  
  // Check for duplicate headers
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i].toLowerCase();
    
    if (headerMap.has(name)) {
      return res.status(400).send(\`Duplicate header detected: \${name}\`);
    }
    
    headerMap.set(name, req.rawHeaders[i + 1]);
  }
  
  // Check for Transfer-Encoding and Content-Length conflicts
  const hasTransferEncoding = headerMap.has('transfer-encoding');
  const hasContentLength = headerMap.has('content-length');
  
  if (hasTransferEncoding && hasContentLength) {
    return res.status(400).send('Invalid request: Both Transfer-Encoding and Content-Length present');
  }
  
  // Validate Content-Length if present
  if (hasContentLength) {
    const contentLength = headerMap.get('content-length');
    const length = parseInt(contentLength, 10);
    
    if (isNaN(length) || length < 0 || length.toString() !== contentLength) {
      return res.status(400).send('Invalid Content-Length header');
    }
  }
  
  // Validate Transfer-Encoding if present
  if (hasTransferEncoding) {
    const transferEncoding = headerMap.get('transfer-encoding').toLowerCase();
    
    // Most servers only support 'chunked' encoding
    const encodings = transferEncoding.split(',').map(e => e.trim());
    
    // Check for unsupported encodings
    for (const encoding of encodings) {
      if (encoding !== 'chunked') {
        return res.status(400).send(\`Unsupported Transfer-Encoding: \${encoding}\`);
      }
    }
    
    // If 'chunked' is present, it should be the last encoding
    if (encodings.length > 1 && encodings[encodings.length - 1] !== 'chunked') {
      return res.status(400).send('Invalid chunked Transfer-Encoding: chunked must be the final encoding');
    }
  }
  
  // Validate Host header
  if (!headerMap.has('host')) {
    return res.status(400).send('Missing Host header');
  }
  
  // Check for suspicious header patterns
  const suspiciousHeaders = [
    'proxy-',      // Proxy headers that might be misinterpreted
    'forwarded',   // Forwarding headers that might be abused
    'x-forwarded'  // X-Forwarded headers that might be abused
  ];
  
  for (const [header, value] of headerMap.entries()) {
    for (const pattern of suspiciousHeaders) {
      if (header.startsWith(pattern)) {
        // Log the suspicious header but don't necessarily block it
        console.warn(\`Suspicious header detected: \${header}=\${value}\`);
        break;
      }
    }
  }
  
  // Continue to the next middleware
  next();
}

// Apply the middleware
app.use(validateHeaders);

// Configure Express JSON parser with validation
app.use(express.json({
  limit: '1mb',  // Limit payload size
  verify: (req, res, buf, encoding) => {
    // Additional validation for JSON bodies
    if (req.headers['content-type'] !== 'application/json') {
      throw new Error('Invalid content type for JSON parser');
    }
    
    // Verify Content-Length matches actual body length
    const contentLength = req.headers['content-length'];
    if (contentLength && parseInt(contentLength, 10) !== Buffer.byteLength(buf)) {
      throw new Error('Content-Length mismatch');
    }
  }
}));

// Error handler for body parser errors
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).send('Invalid JSON payload');
  }
  
  if (err.message.includes('Content-Length') || err.message.includes('content type')) {
    return res.status(400).send(err.message);
  }
  
  next(err);
});

// Server initialization with proper error handling
const http = require('http');
const server = http.createServer(app);

server.on('clientError', (err, socket) => {
  if (err.code === 'HPE_HEADER_OVERFLOW' || 
      err.code === 'HPE_INVALID_CONTENT_LENGTH' ||
      err.code === 'HPE_INVALID_TRANSFER_ENCODING') {
    socket.end('HTTP/1.1 400 Bad Request\\r\\n\\r\\n');
  } else {
    socket.end('HTTP/1.1 400 Bad Request\\r\\n\\r\\n');
  }
  
  // Log the error for monitoring
  console.error('HTTP parsing error:', err.code, err.message);
});

server.listen(3000);
\`\`\`

Best practices for HTTP header validation:
1. Use security middleware like Helmet to set secure defaults
2. Implement custom middleware to detect and reject problematic headers
3. Check for conflicting or duplicate headers
4. Validate Content-Length and Transfer-Encoding headers
5. Configure body parsers with appropriate size limits and validation
6. Handle HTTP parsing errors gracefully
7. Set up proper error logging for potential attack detection
8. Keep Node.js and all dependencies updated for the latest security patches`;
  } else if (/\.py$/i.test(filePath)) {
    // Python
    return `Implement proper HTTP header validation to prevent request smuggling:

\`\`\`python
# Flask middleware for header validation
from flask import Flask, request, abort
import re

app = Flask(__name__)

@app.before_request
def validate_headers():
    """Validate HTTP headers to prevent request smuggling."""
    # Check for Transfer-Encoding and Content-Length conflicts
    has_transfer_encoding = 'Transfer-Encoding' in request.headers
    has_content_length = 'Content-Length' in request.headers
    
    if has_transfer_encoding and has_content_length:
        abort(400, 'Invalid request: Both Transfer-Encoding and Content-Length present')
    
    # Check for duplicate headers
    # Flask/Werkzeug normalizes headers, but we can check the raw environ
    header_counts = {}
    for key in request.environ:
        if key.startswith('HTTP_'):
            header_name = key[5:].replace('_', '-').lower()
            header_counts[header_name] = header_counts.get(header_name, 0) + 1
    
    for header, count in header_counts.items():
        if count > 1:
            abort(400, f'Duplicate header detected: {header}')
    
    # Validate Content-Length if present
    if has_content_length:
        content_length = request.headers.get('Content-Length')
        try:
            length = int(content_length)
            if length < 0 or str(length) != content_length:
                abort(400, 'Invalid Content-Length header')
        except ValueError:
            abort(400, 'Content-Length must be a valid integer')
    
    # Validate Transfer-Encoding if present
    if has_transfer_encoding:
        transfer_encoding = request.headers.get('Transfer-Encoding').lower()
        encodings = [enc.strip() for enc in transfer_encoding.split(',')]
        
        # Check for unsupported encodings
        for encoding in encodings:
            if encoding != 'chunked':
                abort(400, f'Unsupported Transfer-Encoding: {encoding}')
        
        # If 'chunked' is present, it should be the last encoding
        if 'chunked' in encodings and encodings[-1] != 'chunked':
            abort(400, 'Invalid chunked Transfer-Encoding: chunked must be the final encoding')
    
    # Validate Host header
    if 'Host' not in request.headers:
        abort(400, 'Missing Host header')
    
    # Check for suspicious header patterns
    suspicious_headers = ['proxy-', 'forwarded', 'x-forwarded']
    for header, value in request.headers.items():
        header_lower = header.lower()
        for pattern in suspicious_headers:
            if header_lower.startswith(pattern):
                # Log suspicious header but don't necessarily block it
                app.logger.warning(f'Suspicious header detected: {header}={value}')
                break

# Django middleware for header validation
# middleware.py
import logging
from django.http import HttpResponseBadRequest

logger = logging.getLogger(__name__)

class HeaderValidationMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Check for Transfer-Encoding and Content-Length conflicts
        has_transfer_encoding = 'HTTP_TRANSFER_ENCODING' in request.META
        has_content_length = 'CONTENT_LENGTH' in request.META
        
        if has_transfer_encoding and has_content_length:
            return HttpResponseBadRequest('Invalid request: Both Transfer-Encoding and Content-Length present')
        
        # Check for duplicate headers (Django already normalizes most headers)
        header_counts = {}
        for key in request.META:
            if key.startswith('HTTP_'):
                header_name = key[5:].replace('_', '-').lower()
                header_counts[header_name] = header_counts.get(header_name, 0) + 1
        
        for header, count in header_counts.items():
            if count > 1:
                return HttpResponseBadRequest(f'Duplicate header detected: {header}')
        
        # Validate Content-Length if present
        if has_content_length:
            content_length = request.META.get('CONTENT_LENGTH')
            if content_length:
                try:
                    length = int(content_length)
                    if length < 0 or str(length) != content_length:
                        return HttpResponseBadRequest('Invalid Content-Length header')
                except ValueError:
                    return HttpResponseBadRequest('Content-Length must be a valid integer')
        
        # Process the request
        response = self.get_response(request)
        return response

# In settings.py
MIDDLEWARE = [
    # ... other middleware
    'path.to.middleware.HeaderValidationMiddleware',
    # ... other middleware
]
\`\`\`

Best practices for HTTP header validation in Python:
1. Implement middleware to validate all incoming request headers
2. Check for conflicting headers (e.g., Transfer-Encoding and Content-Length)
3. Validate that Content-Length and Transfer-Encoding headers contain valid values
4. Be aware that WSGI servers might already normalize some headers
5. Consider using security libraries like secure.py or Django's security middleware
6. Keep your web framework and server software updated
7. Set appropriate request size limits in your web server configuration
8. Log suspicious header patterns for monitoring and intrusion detection`;
  } else {
    // Generic
    return `Implement proper HTTP header validation to prevent request smuggling:

\`\`\`
// Pseudocode for header validation

function validateHttpHeaders(request):
    // Get all headers in case-insensitive way
    headers = request.getAllHeaders()
    
    // Track headers to detect duplicates
    headerCounts = new Map()
    for each headerName in headers.keys():
        lowerName = headerName.toLowerCase()
        headerCounts[lowerName] = (headerCounts[lowerName] || 0) + 1
    
    // Check for duplicate headers
    for each headerName, count in headerCounts:
        if count > 1:
            return error(400, "Duplicate header detected: " + headerName)
    
    // Check for Transfer-Encoding and Content-Length conflicts
    hasTransferEncoding = headers.containsKey("transfer-encoding")
    hasContentLength = headers.containsKey("content-length")
    
    if hasTransferEncoding and hasContentLength:
        return error(400, "Invalid request: Both Transfer-Encoding and Content-Length present")
    
    // Validate Content-Length if present
    if hasContentLength:
        contentLength = headers.get("content-length")
        
        if !isValidInteger(contentLength) or parseInt(contentLength) < 0:
            return error(400, "Invalid Content-Length header")
    
    // Validate Transfer-Encoding if present
    if hasTransferEncoding:
        transferEncoding = headers.get("transfer-encoding").toLowerCase()
        encodings = split(transferEncoding, ",").map(trim)
        
        // Check for unsupported encodings
        for each encoding in encodings:
            if encoding != "chunked":
                return error(400, "Unsupported Transfer-Encoding: " + encoding)
        
        // If 'chunked' is present, it should be the last encoding
        if contains(encodings, "chunked") and getLast(encodings) != "chunked":
            return error(400, "Invalid chunked Transfer-Encoding: chunked must be the final encoding")
    
    // Validate Host header
    if !headers.containsKey("host"):
        return error(400, "Missing Host header")
    
    // Check for suspicious header patterns
    suspiciousPatterns = ["proxy-", "forwarded", "x-forwarded"]
    
    for each headerName, value in headers:
        lowerName = headerName.toLowerCase()
        
        for each pattern in suspiciousPatterns:
            if lowerName.startsWith(pattern):
                // Log suspicious header
                log.warning("Suspicious header detected: " + headerName + "=" + value)
                break
    
    // Continue processing the request
    return processRequest(request)
\`\`\`

Web server configuration for header security:

1. Nginx:
\`\`\`nginx
# Limit buffer sizes
client_body_buffer_size 1k;
client_header_buffer_size 1k;
client_max_body_size 10m;
large_client_header_buffers 2 1k;

# HTTP parsing settings
ignore_invalid_headers on;
underscores_in_headers off;

# Security headers
add_header X-Content-Type-Options nosniff;
add_header X-XSS-Protection "1; mode=block";
add_header X-Frame-Options SAMEORIGIN;
\`\`\`

2. Apache:
\`\`\`apache
# Limit request size and fields
LimitRequestBody 10485760
LimitRequestFields 40
LimitRequestFieldSize 8190
LimitRequestLine 8190

# Security headers
Header always set X-Content-Type-Options "nosniff"
Header always set X-XSS-Protection "1; mode=block"
Header always set X-Frame-Options "SAMEORIGIN"
\`\`\`

General best practices for HTTP header validation:
1. Check for and reject duplicate headers
2. Validate Content-Length is a valid non-negative integer
3. Only accept 'chunked' as a valid Transfer-Encoding value
4. Reject requests with both Content-Length and Transfer-Encoding headers
5. Require Host header for all requests
6. Set appropriate limits on header sizes and counts
7. Be cautious with forwarded headers (X-Forwarded-For, etc.)
8. Log suspicious header patterns for monitoring
9. Keep your web server and frameworks updated
10. Consider using a Web Application Firewall (WAF) with header validation rules`;
  }
}

/**
 * Get HTTP/2 remediation
 */
function getHttp2Remediation(filePath: string): string {
  if (/\.(js|ts)$/i.test(filePath)) {
    // Node.js
    return `Secure HTTP/2 implementation to prevent request smuggling:

\`\`\`javascript
// Secure HTTP/2 server implementation
const http2 = require('http2');
const fs = require('fs');
const express = require('express');

// Create Express app
const app = express();

// Middleware for HTTP/2 security
app.use((req, res, next) => {
  // Check which protocol version was used
  const httpVersion = req.httpVersion;
  
  // Log protocol version for monitoring
  console.log(\`Request using HTTP/\${httpVersion}\`);
  
  // Validate headers for HTTP/2 requests
  if (httpVersion === '2.0') {
    // In HTTP/2, there should be no Transfer-Encoding header
    if (req.headers['transfer-encoding']) {
      return res.status(400).send('Transfer-Encoding header not allowed in HTTP/2');
    }
    
    // Check for pseudo-headers tampering
    const suspiciousPseudoHeaders = Object.keys(req.headers).filter(h => h.startsWith(':') && 
      ![':method', ':path', ':scheme', ':authority'].includes(h));
      
    if (suspiciousPseudoHeaders.length > 0) {
      console.warn('Suspicious pseudo-headers detected:', suspiciousPseudoHeaders);
      return res.status(400).send('Invalid HTTP/2 pseudo-headers');
    }
  }
  
  next();
});

// App routes
app.get('/', (req, res) => {
  res.send('Hello HTTP/2 World!');
});

// Create SSL certificates for HTTPS
const options = {
  key: fs.readFileSync('server.key'),
  cert: fs.readFileSync('server.cert'),
  allowHTTP1: false // Disable HTTP/1 support for strict HTTP/2-only mode
};

// Create HTTP/2 server with secure configuration
const server = http2.createSecureServer(options);

// Handle protocol errors
server.on('error', (err) => {
  console.error('Server error:', err);
});

// Handle stream errors
server.on('stream', (stream, headers) => {
  stream.on('error', (err) => {
    console.error('Stream error:', err);
    stream.respond({ ':status': 400 });
    stream.end('Invalid request');
  });
});

// Mount Express app
server.on('stream', (stream, headers) => {
  // Create compatibility layer for Express
  const req = new http2.Http2ServerRequest(stream, headers);
  const res = new http2.Http2ServerResponse(stream);
  
  app(req, res);
});

// Start server
server.listen(3000, () => {
  console.log('HTTP/2 server listening on port 3000');
});

// Alternative: HTTP/2 with HTTP/1 fallback but with stronger validation
const mixedServer = http2.createSecureServer({
  ...options,
  allowHTTP1: true // Allow HTTP/1.1 fallback
});

// Add additional handler for HTTP/1.1 connections
mixedServer.on('request', (req, res) => {
  // Extra validation for HTTP/1.1 requests
  if (req.httpVersion === '1.1') {
    // Check for Transfer-Encoding and Content-Length conflicts
    if (req.headers['transfer-encoding'] && req.headers['content-length']) {
      res.writeHead(400);
      return res.end('Invalid request: Both Transfer-Encoding and Content-Length present');
    }
    
    // Process the request normally
    app(req, res);
  }
});

// Handle HTTP/2 streams
mixedServer.on('stream', (stream, headers) => {
  // Create compatibility layer for Express
  const req = new http2.Http2ServerRequest(stream, headers);
  const res = new http2.Http2ServerResponse(stream);
  
  app(req, res);
});

// Secure HTTP/2 client implementation
function secureHttp2Request(url, options = {}) {
  return new Promise((resolve, reject) => {
    const client = http2.connect(url, {
      // Only allow HTTP/2, no HTTP/1.1 downgrade
      allowHTTP1: false,
      
      // TLS security options
      rejectUnauthorized: true,
      maxSessionMemory: 1, // Limit memory usage
      
      // Additional security options
      ...options
    });
    
    client.on('error', (err) => {
      reject(err);
      client.close();
    });
    
    const req = client.request({
      ':method': 'GET',
      ':path': '/'
    });
    
    req.on('response', (headers) => {
      let data = '';
      
      req.on('data', (chunk) => {
        data += chunk;
      });
      
      req.on('end', () => {
        resolve({ headers, data });
        client.close();
      });
    });
    
    req.on('error', (err) => {
      reject(err);
      client.close();
    });
    
    req.end();
  });
}
\`\`\`

Best practices for secure HTTP/2 implementation:
1. Consider using HTTP/2-only mode (allowHTTP1: false) to prevent protocol confusion
2. If supporting both HTTP/1.1 and HTTP/2, implement strict validation for each
3. For HTTP/2, reject requests with Transfer-Encoding headers
4. Validate HTTP/2 pseudo-headers (:method, :path, etc.)
5. Set appropriate stream and connection limits
6. Implement proper error handling for protocol and stream errors
7. Use TLS 1.2+ with secure cipher suites
8. Keep your Node.js version updated for the latest HTTP/2 security patches
9. Monitor for downgrade attacks and suspicious protocol usage
10. Consider implementing request and header size limits`;
  } else if (/\.py$/i.test(filePath)) {
    // Python
    return `Secure HTTP/2 implementation to prevent request smuggling:

\`\`\`python
# Using Starlette/FastAPI with HTTP/2 support
from fastapi import FastAPI, Request, HTTPException
import uvicorn
import ssl
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create FastAPI application
app = FastAPI()

# Middleware for HTTP/2 security
@app.middleware("http")
async def http2_security_middleware(request: Request, call_next):
    # Check HTTP version
    http_version = request.scope.get("http_version", "1.1")
    logger.info(f"Request using HTTP/{http_version}")
    
    # Validate headers for HTTP/2 requests
    if http_version == "2":
        # In HTTP/2, there should be no Transfer-Encoding header
        if "transfer-encoding" in request.headers:
            logger.warning("Transfer-Encoding header detected in HTTP/2 request")
            raise HTTPException(status_code=400, detail="Transfer-Encoding not allowed in HTTP/2")
        
        # Check for pseudo-headers tampering (done at the server level in HTTP/2)
        headers = dict(request.headers)
        suspicious_headers = [h for h in headers if h.startswith(":") and 
                             h not in [":method", ":path", ":scheme", ":authority"]]
        
        if suspicious_headers:
            logger.warning(f"Suspicious pseudo-headers detected: {suspicious_headers}")
            raise HTTPException(status_code=400, detail="Invalid HTTP/2 pseudo-headers")
    
    # For HTTP/1.1, check for request smuggling indicators
    elif http_version == "1.1":
        headers = dict(request.headers)
        
        # Check for Transfer-Encoding and Content-Length conflicts
        has_transfer_encoding = "transfer-encoding" in headers
        has_content_length = "content-length" in headers
        
        if has_transfer_encoding and has_content_length:
            logger.warning("Both Transfer-Encoding and Content-Length headers detected")
            raise HTTPException(
                status_code=400, 
                detail="Invalid request: Both Transfer-Encoding and Content-Length present"
            )
    
    # Process the request
    response = await call_next(request)
    return response

@app.get("/")
async def root():
    return {"message": "Hello HTTP/2 World!"}

# Configure SSL context for HTTP/2
ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ssl_context.load_cert_chain("server.crt", "server.key")

# Configure proper ALPN (Application-Layer Protocol Negotiation)
# This ensures secure protocol negotiation
ssl_context.set_alpn_protocols(["h2"])

# Configure HTTP/2 limits to prevent attacks
h2_config = uvicorn.Config(
    app=app,
    host="0.0.0.0",
    port=8443,
    ssl_keyfile="server.key",
    ssl_certfile="server.crt",
    http="h2",  # Force HTTP/2 only
    limit_concurrency=100,  # Limit concurrent connections
    limit_max_requests=10000,  # Limit max requests per connection
    timeout_keep_alive=5,  # Short keep-alive timeout
)

# Using Django with HTTP/2 (via Daphne or Hypercorn)
# middleware.py
from django.http import HttpResponseBadRequest

class HTTP2SecurityMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Check HTTP version
        http_version = request.META.get("SERVER_PROTOCOL", "HTTP/1.1")
        
        # For HTTP/2 requests
        if http_version == "HTTP/2.0":
            # Check for Transfer-Encoding header
            if "HTTP_TRANSFER_ENCODING" in request.META:
                return HttpResponseBadRequest("Transfer-Encoding not allowed in HTTP/2")
            
            # Additional HTTP/2 specific checks can be added here
        
        # For HTTP/1.1 requests
        elif http_version == "HTTP/1.1":
            # Check for request smuggling indicators
            has_transfer_encoding = "HTTP_TRANSFER_ENCODING" in request.META
            has_content_length = "CONTENT_LENGTH" in request.META
            
            if has_transfer_encoding and has_content_length:
                return HttpResponseBadRequest(
                    "Invalid request: Both Transfer-Encoding and Content-Length present"
                )
        
        # Process the request
        response = self.get_response(request)
        return response

# In settings.py
MIDDLEWARE = [
    # ... other middleware
    'path.to.middleware.HTTP2SecurityMiddleware',
    # ... other middleware
]
\`\`\`

Best practices for secure HTTP/2 implementation:
1. Use HTTP/2-only mode when possible to prevent protocol confusion
2. If supporting both HTTP/1.1 and HTTP/2, implement protocol-specific validation
3. For HTTP/2, reject requests with Transfer-Encoding headers
4. Set appropriate stream and connection limits
5. Implement proper error handling for protocol-level issues
6. Use TLS 1.2+ with secure cipher suites
7. Configure proper ALPN (Application-Layer Protocol Negotiation)
8. Keep your server and framework updated for the latest HTTP/2 security patches
9. Monitor for protocol downgrade attempts
10. Consider using a reverse proxy like Nginx with HTTP/2 support for additional security`;
  } else {
    // Generic
    return `Secure HTTP/2 implementation to prevent request smuggling:

\`\`\`
// Pseudocode for HTTP/2 security

function setupSecureHttp2Server():
    // Create server with secure configuration
    server = createHttp2Server({
        // Use TLS 1.2+ with secure cipher suites
        tlsVersion: TLS_1_2_OR_HIGHER,
        cipherSuites: SECURE_CIPHERS,
        
        // Disable HTTP/1.1 to prevent protocol confusion
        allowHttp1: false,
        
        // Set reasonable limits
        maxConcurrentStreams: 100,
        initialWindowSize: 65535,
        maxHeaderListSize: 8192,
        maxFrameSize: 16384
    })
    
    // Handle protocol errors
    server.onProtocolError(function(error) {
        logError("Protocol error detected", error)
        // Don't expose error details to clients
        sendResponse(400, "Bad Request")
    })
    
    // Handle streams
    server.onStream(function(stream, headers) {
        // Validate HTTP/2 specific headers
        if (validateHttp2Headers(headers) == false) {
            stream.respond({ status: 400 })
            stream.end("Invalid HTTP/2 headers")
            return
        }
        
        // Process the request
        processRequest(stream, headers)
    })
    
    return server

// Validation for HTTP/2 headers
function validateHttp2Headers(headers):
    // Check for required pseudo-headers
    if (!headers[":method"] || !headers[":path"] || !headers[":scheme"]) {
        return false
    }
    
    // Check for unexpected pseudo-headers
    for (header in headers) {
        if (header.startsWith(":") && 
            ![":method", ":path", ":scheme", ":authority"].includes(header)) {
            return false
        }
    }
    
    // In HTTP/2, Transfer-Encoding is not allowed
    if (headers["transfer-encoding"]) {
        return false
    }
    
    return true

// Pseudocode for supporting both HTTP/1.1 and HTTP/2 securely
function setupMixedServer():
    // Create server with HTTP/1.1 fallback
    server = createServer({
        allowHttp1: true,
        // Other secure settings
    })
    
    // Handle HTTP/2 streams
    server.onStream(function(stream, headers) {
        if (validateHttp2Headers(headers)) {
            processHttp2Request(stream, headers)
        } else {
            stream.respond({ status: 400 })
            stream.end("Invalid HTTP/2 headers")
        }
    })
    
    // Handle HTTP/1.1 requests
    server.onRequest(function(request, response) {
        // Extra validation for HTTP/1.1
        if (validateHttp1Headers(request.headers)) {
            processHttp1Request(request, response)
        } else {
            response.writeHead(400)
            response.end("Invalid HTTP/1.1 headers")
        }
    })
    
    return server

// Validation for HTTP/1.1 headers
function validateHttp1Headers(headers):
    // Check for Transfer-Encoding and Content-Length conflicts
    if (headers["transfer-encoding"] && headers["content-length"]) {
        return false
    }
    
    // Validate Content-Length if present
    if (headers["content-length"]) {
        if (!isValidPositiveInteger(headers["content-length"])) {
            return false
        }
    }
    
    // Validate Transfer-Encoding if present
    if (headers["transfer-encoding"]) {
        encodings = split(headers["transfer-encoding"], ",")
        
        for (encoding in encodings) {
            if (trim(encoding) != "chunked") {
                return false
            }
        }
        
        // If chunked is present, it must be the last encoding
        if (encodings.includes("chunked") && encodings[-1] != "chunked") {
            return false
        }
    }
    
    return true
\`\`\`

Web server configuration for secure HTTP/2:

1. Nginx:
\`\`\`nginx
# Enable HTTP/2
http {
    # Set SSL parameters
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
    
    # Configure HTTP/2
    http2_max_concurrent_streams 128;
    http2_max_field_size 4k;
    http2_max_header_size 16k;
    http2_recv_buffer_size 64k;
    http2_chunk_size 8k;
    
    server {
        listen 443 ssl http2;
        # Server configuration...
        
        # Strip Transfer-Encoding header in HTTP/2
        proxy_set_header Transfer-Encoding "";
    }
}
\`\`\`

2. Apache:
\`\`\`apache
# Enable HTTP/2 module
LoadModule http2_module modules/mod_http2.so

# HTTP/2 configuration
Protocols h2 h2c http/1.1
H2Direct on

# HTTP/2 settings
H2MaxSessionStreams 100
H2WindowSize 65535
H2MaxHeaderListSize 8192
H2MinWorkers 10
H2MaxWorkers 100

# Security settings
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLHonorCipherOrder on
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384

# When proxying, handle headers carefully
<If "%{HTTP2}">
    RequestHeader unset Transfer-Encoding
</If>
\`\`\`

Best practices for secure HTTP/2 implementation:
1. Use HTTP/2-only mode when possible to prevent protocol confusion
2. If supporting both HTTP/1.1 and HTTP/2, implement protocol-specific validation
3. For HTTP/2, reject requests with Transfer-Encoding headers
4. Validate HTTP/2 pseudo-headers (:method, :path, :scheme, :authority)
5. Set appropriate stream, connection, and header limits
6. Use TLS 1.2+ with secure cipher suites
7. Configure proper ALPN (Application-Layer Protocol Negotiation) support
8. Keep servers and libraries updated with the latest security patches
9. Monitor for protocol downgrade attempts or other suspicious behavior
10. Consider implementing protocol-level request sanitization`;
  }
}

// Export the agent
export default HttpRequestSmugglingAgent;