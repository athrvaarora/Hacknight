import { aiAnalyzer } from "../ai-analyzer";
import { AnalysisAgent } from "../github";
import { InsertVulnerability } from "@shared/schema";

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
  name: "HTTP Request Smuggling Agent",
  description: "Detects HTTP request smuggling vulnerabilities using hybrid analysis",
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    // Skip irrelevant files to improve performance
    if (!isRelevantForRequestSmuggling(filePath, content)) {
      console.log(`HTTP Request Smuggling Agent: Skipping ${filePath} - not relevant`);
      return [];
    }
    
    console.log(`HTTP Request Smuggling Agent: Analyzing ${filePath}`);
    
    const vulnerabilities: InsertVulnerability[] = [];
    const lines = content.split('\n');
    
    // Perform pattern-based detection
    const patternDetectedIssues = [
      ...detectContentLengthIssues(lines, filePath),
      ...detectTransferEncodingIssues(lines, filePath),
      ...detectProxyConfigurations(lines, filePath),
      ...detectHeaderParsingIssues(lines, filePath),
      ...detectHttp2Vulnerabilities(lines, filePath)
    ];
    
    vulnerabilities.push(...patternDetectedIssues);
    
    // Enhance with AI analysis if pattern detection found potential issues
    if (patternDetectedIssues.length > 0) {
      try {
        const aiAnalysisResult = await aiAnalyzer.analyzeCodeForVulnerability(
          content,
          filePath,
          "http-request-smuggling",
          "Code has potential HTTP request smuggling vulnerabilities in header handling or request parsing"
        );
        
        // If AI analysis confirms with high confidence, add additional context
        if (aiAnalysisResult.isVulnerable && aiAnalysisResult.confidence > 0.7) {
          // Find pattern-detected vulnerabilities and enhance them with AI insights
          for (const vuln of vulnerabilities) {
            const lineStart = vuln.lineStart;
            
            // Check if AI detected this same area
            if (aiAnalysisResult.vulnerableLines?.some(line => 
                Math.abs(line - lineStart) < 5)) {
              
              // Enhance the vulnerability description with AI insights
              vuln.description = `${vuln.description}\n\nAI Analysis: ${aiAnalysisResult.explanation}`;
              
              // Add AI-suggested remediation if available
              if (aiAnalysisResult.remediation) {
                vuln.remediation = `${vuln.remediation}\n\nAI-suggested fix:\n${aiAnalysisResult.remediation}`;
              }
            }
          }
        }
        
        // If AI detection found issues pattern matching missed
        if (aiAnalysisResult.isVulnerable && 
            aiAnalysisResult.vulnerableLines && 
            aiAnalysisResult.vulnerableLines.length > 0 &&
            !patternDetectedIssues.some(v => 
              aiAnalysisResult.vulnerableLines?.some(line => 
                Math.abs(line - v.lineStart) < 5))) {
          
          // Extract code for the vulnerable lines
          const startLine = Math.max(0, Math.min(...aiAnalysisResult.vulnerableLines) - 2);
          const endLine = Math.min(lines.length - 1, Math.max(...aiAnalysisResult.vulnerableLines) + 2);
          const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
          
          // Create a new vulnerability entry
          vulnerabilities.push({
            repositoryId: 0, // Will be filled by the calling function
            type: "http-request-smuggling",
            severity: "critical",
            path: filePath,
            lineStart: startLine + 1,
            lineEnd: endLine + 1,
            vulnerableCode,
            description: `AI-detected HTTP request smuggling vulnerability: ${aiAnalysisResult.explanation}`,
            remediation: aiAnalysisResult.remediation || getGenericRequestSmugglingRemediation(),
            references: "https://portswigger.net/web-security/request-smuggling",
            status: "open"
          });
        }
      } catch (error) {
        console.error("Error during AI analysis:", error);
        // Continue with pattern-based results if AI analysis fails
      }
    }
    
    console.log(`HTTP Request Smuggling Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for HTTP request smuggling analysis
 */
function isRelevantForRequestSmuggling(filePath: string, content: string): boolean {
  // File extensions relevant to HTTP handling and proxies
  const relevantExtensions = ['.js', '.ts', '.jsx', '.tsx', '.php', '.rb', '.py', '.java', '.go', '.cs', '.conf', '.cfg', '.vcl'];
  
  // Check file extension
  const fileExtension = '.' + filePath.split('.').pop()?.toLowerCase();
  if (!relevantExtensions.includes(fileExtension) && !isProxyConfigFile(filePath)) {
    return false;
  }
  
  // Check content for HTTP headers and request handling
  const hasHttpHeaderKeywords = /content-length|transfer-encoding|chunked|te:|http[\/\s]1\.1|http[\/\s]2|headers|header|request|response|parseRequest|parseHeaders/i.test(content);
  
  // Check for proxy keywords
  const hasProxyKeywords = /proxy|nginx|apache|varnish|haproxy|traefik|envoy|caddy|cloudflare|akamai|fastly|load.?balanc/i.test(content);
  
  // Check for HTTP parsing or web framework keywords
  const hasParsingKeywords = /parse(?:Request|Headers)|bodyParser|express|koa|hapi|fastify|http\.createServer|net\.createServer|socket/i.test(content);
  
  return hasHttpHeaderKeywords || hasProxyKeywords || hasParsingKeywords;
}

/**
 * Detect Content-Length issues that could lead to request smuggling
 */
function detectContentLengthIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential Content-Length issues
  const patterns = [
    {
      regex: /content-length.*(?:body|payload|request).*length.*!=|!==|>|</i,
      severity: "critical",
      description: "Content-Length validation discrepancy can lead to request smuggling",
      context: 5
    },
    {
      regex: /parseInt\s*\(\s*(?:req|request)\.headers(?:\[["']|\.)(content-length|["']content-length["'])(?:\]|)/i,
      severity: "moderate",
      description: "Potential Content-Length parsing without validation",
      context: 4
    },
    {
      regex: /content-length.*(?:headers|body).*\+/i,
      severity: "critical",
      description: "Content-Length manipulation vulnerability",
      context: 4
    },
    {
      regex: /(?:if|while).*content-length.*transfer-encoding/i,
      severity: "critical",
      description: "Content-Length and Transfer-Encoding conflict handling may be vulnerable",
      context: 6 
    }
  ];
  
  // Check each line for patterns
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of patterns) {
      if (pattern.regex.test(lines[i])) {
        // Get surrounding context
        const startLine = Math.max(0, i - pattern.context);
        const endLine = Math.min(lines.length - 1, i + pattern.context);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "http-request-smuggling",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. HTTP Request Smuggling vulnerabilities occur when inconsistent handling of Content-Length and Transfer-Encoding headers creates parsing discrepancies between front-end and back-end servers.`,
          remediation: getContentLengthRemediation(filePath),
          references: "https://portswigger.net/web-security/request-smuggling/finding",
          status: "open"
        });
        
        // Skip a few lines to avoid duplicate findings
        i += pattern.context;
        break;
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
  
  // Patterns for detecting potential Transfer-Encoding issues
  const patterns = [
    {
      regex: /transfer-encoding.*chunked.*(?!remove|delete)/i,
      severity: "moderate",
      description: "Handling of chunked Transfer-Encoding without normalization",
      context: 4
    },
    {
      regex: /headers\.(?:get|has)\(["']transfer-encoding["']\)/i,
      severity: "moderate",
      description: "Transfer-Encoding header check without normalization or case-insensitive handling",
      context: 5
    },
    {
      regex: /transfer-encoding.*(?:\+|concat|append|splice)/i,
      severity: "critical", 
      description: "Transfer-Encoding header manipulation",
      context: 4
    },
    {
      regex: /chunked.*encoding.*(?:parse|extract|decode)/i,
      severity: "moderate",
      description: "Custom chunked encoding parsing that might be inconsistent",
      context: 5
    },
    {
      regex: /(?:transfer|content).*encoding.*(?:multiple|duplicate)/i,
      severity: "moderate",
      description: "Handling of multiple or duplicate encoding headers",
      context: 5
    }
  ];
  
  // Check each line for patterns
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of patterns) {
      if (pattern.regex.test(lines[i])) {
        // Get surrounding context
        const startLine = Math.max(0, i - pattern.context);
        const endLine = Math.min(lines.length - 1, i + pattern.context);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "http-request-smuggling",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. Inconsistent Transfer-Encoding header handling between servers can lead to HTTP Request Smuggling attacks.`,
          remediation: getTransferEncodingRemediation(filePath),
          references: "https://portswigger.net/web-security/request-smuggling/lab-confirm-te-cl-vulnerability",
          status: "open"
        });
        
        // Skip a few lines to avoid duplicate findings
        i += pattern.context;
        break;
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect problematic proxy configurations
 */
function detectProxyConfigurations(lines: string[], filePath: string): InsertVulnerability[] {
  // Only continue if this is a proxy configuration file
  if (!isProxyConfigFile(filePath)) {
    return [];
  }
  
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potentially vulnerable proxy configurations
  const patterns = [
    {
      regex: /proxy_pass|ProxyPass|reverse.proxy/i,
      checkPattern: /(http_1_0|http10|keepalive_timeout.*0|set.*Transfer-Encoding.*chunked)/i,
      severity: "moderate",
      description: "Proxy configuration may cause HTTP protocol version downgrade",
      context: 6
    },
    {
      regex: /server\s+{/i,
      checkPattern: /(client_body_buffer_size|client_max_body_size)/i,
      checkNegative: true,
      severity: "moderate",
      description: "Proxy configuration missing body size limits",
      context: 10 
    },
    {
      regex: /http\s+{/i,
      checkPattern: /underscores_in_headers\s+on/i,
      severity: "low",
      description: "Proxy configuration allowing underscore in headers may cause inconsistent header parsing",
      context: 10
    },
    {
      regex: /proxy_set_header|ProxySetHeader/i,
      checkPattern: /(Transfer-Encoding|Content-Length)/i,
      severity: "moderate",
      description: "Proxy configuration modifying critical request headers",
      context: 5
    }
  ];
  
  // Check each line for patterns
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of patterns) {
      if (pattern.regex.test(lines[i])) {
        // Get surrounding context
        const startLine = Math.max(0, i - pattern.context);
        const endLine = Math.min(lines.length - 1, i + pattern.context);
        const contextCode = lines.slice(startLine, endLine + 1).join('\n');
        
        // For patterns with a check pattern, verify it
        if ('checkPattern' in pattern) {
          const hasMatch = pattern.checkPattern.test(contextCode);
          
          // Skip if the pattern requirements aren't met
          if (('checkNegative' in pattern && pattern.checkNegative && hasMatch) || 
              (!('checkNegative' in pattern) && !hasMatch)) {
            continue;
          }
        }
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "http-request-smuggling",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode: contextCode,
          description: `${pattern.description}. Improper proxy configurations can create disparities in HTTP request parsing, enabling request smuggling.`,
          remediation: getProxyConfigRemediation(filePath),
          references: "https://www.acunetix.com/blog/articles/http-request-smuggling-undermines-web-security/",
          status: "open"
        });
        
        // Skip a few lines to avoid duplicate findings
        i += pattern.context;
        break;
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
  
  // Patterns for detecting potential header parsing issues
  const patterns = [
    {
      regex: /headers\.(?:get|has)\(.*\).*(?:!=|!==|===|==).*null/i,
      severity: "moderate",
      description: "HTTP header check may not handle malformed headers correctly",
      context: 4
    },
    {
      regex: /headers\[['"](content-length|transfer-encoding)['"]\](?!\s*=\s*undefined)/i,
      severity: "moderate",
      description: "Direct HTTP header access without validation",
      context: 4
    },
    {
      regex: /headers?.*\.(replace|toLowerCase|toUpperCase|trim|split)/i,
      severity: "moderate",
      description: "HTTP header manipulation that may be inconsistent with other servers",
      context: 4
    },
    {
      regex: /parseHeaders|parseRequest|parse_headers|parse_request/i,
      severity: "moderate",
      description: "Custom HTTP header parsing implementation may be inconsistent",
      context: 5
    },
    {
      regex: /\\r\\n|\\n|\\r.*headers/i,
      severity: "critical",
      description: "Manual header line handling may be vulnerable to CRLF injection",
      context: 5
    },
    {
      regex: /Content-Length.*\\0|Transfer-Encoding.*\\0|\\u0000.*header/i,
      severity: "critical",
      description: "Null byte in header handling - high risk of parser confusion",
      context: 4
    }
  ];
  
  // Check each line for patterns
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of patterns) {
      if (pattern.regex.test(lines[i])) {
        // Get surrounding context
        const startLine = Math.max(0, i - pattern.context);
        const endLine = Math.min(lines.length - 1, i + pattern.context);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "http-request-smuggling",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. Inconsistent header parsing between servers enables HTTP Request Smuggling attacks.`,
          remediation: getHeaderParsingRemediation(filePath),
          references: "https://portswigger.net/web-security/request-smuggling/advanced",
          status: "open"
        });
        
        // Skip a few lines to avoid duplicate findings
        i += pattern.context;
        break;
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
  
  // Patterns for detecting potential HTTP/2 vulnerabilities
  const patterns = [
    {
      regex: /http2|h2c|alpn|:authority:/i,
      severity: "moderate",
      description: "HTTP/2 implementation that may be vulnerable to request smuggling",
      context: 5
    },
    {
      regex: /downgrade.*http\/1|http\/1.*upgrade|upgrade.*http\/2/i,
      severity: "moderate",
      description: "HTTP protocol version downgrade/upgrade handling may be vulnerable",
      context: 5
    },
    {
      regex: /:method:|:path:|:scheme:|:authority:/i,
      severity: "moderate",
      description: "HTTP/2 pseudo-header handling may be inconsistent",
      context: 4
    },
    {
      regex: /headers\[':authority'\]|headers\[':method'\]|headers\[':path'\]/i,
      severity: "moderate",
      description: "Direct access to HTTP/2 pseudo-headers without validation",
      context: 4
    }
  ];
  
  // Check each line for patterns
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of patterns) {
      if (pattern.regex.test(lines[i])) {
        // Get surrounding context
        const startLine = Math.max(0, i - pattern.context);
        const endLine = Math.min(lines.length - 1, i + pattern.context);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "http-request-smuggling",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. HTTP/2 to HTTP/1.1 conversion can introduce request smuggling vulnerabilities.`,
          remediation: getHttp2Remediation(filePath),
          references: "https://portswigger.net/research/http2",
          status: "open"
        });
        
        // Skip a few lines to avoid duplicate findings
        i += pattern.context;
        break;
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Check if file is a proxy configuration file
 */
function isProxyConfigFile(filePath: string): boolean {
  const proxyConfigPatterns = [
    /nginx\.conf$/i,
    /nginx.*\.conf$/i,
    /httpd\.conf$/i,
    /apache.*\.conf$/i,
    /\.htaccess$/i,
    /varnish.*\.vcl$/i,
    /haproxy.*\.cfg$/i,
    /traefik.*\.toml$/i,
    /envoy.*\.yaml$/i,
    /caddy.*\.json$/i
  ];
  
  return proxyConfigPatterns.some(pattern => pattern.test(filePath));
}

/**
 * Get Content-Length remediation
 */
function getContentLengthRemediation(filePath: string): string {
  const fileExt = filePath.split('.').pop()?.toLowerCase();
  
  // For JavaScript/TypeScript
  if (fileExt === 'js' || fileExt === 'ts') {
    return `Implement strict validation of Content-Length and Transfer-Encoding headers to prevent request smuggling:

\`\`\`javascript
// Check for conflicting headers
function validateRequestHeaders(req, res, next) {
  const contentLength = req.headers['content-length'];
  const transferEncoding = req.headers['transfer-encoding'];
  
  // Reject requests with both Content-Length and Transfer-Encoding
  if (contentLength && transferEncoding) {
    return res.status(400).send('Invalid headers: Both Content-Length and Transfer-Encoding present');
  }
  
  // Ensure Content-Length is a valid number if present
  if (contentLength) {
    const parsedLength = parseInt(contentLength, 10);
    if (isNaN(parsedLength) || parsedLength.toString() !== contentLength) {
      return res.status(400).send('Invalid Content-Length header');
    }
  }
  
  // For Transfer-Encoding, only accept 'chunked' value
  if (transferEncoding && !transferEncoding.toLowerCase().includes('chunked')) {
    return res.status(400).send('Invalid Transfer-Encoding header');
  }
  
  next();
}

// Add middleware to your Express app
app.use(validateRequestHeaders);
\`\`\``;
  }
  
  // For proxy configurations
  if (isProxyConfigFile(filePath)) {
    if (filePath.includes('nginx')) {
      return `Configure Nginx to strictly validate Content-Length and reject ambiguous requests:

\`\`\`nginx
# In http or server section
client_max_body_size 10m;
client_body_buffer_size 128k;

# Reject requests with both Content-Length and Transfer-Encoding headers
map $http_content_length $te_cl_conflict {
    "~.+" $http_transfer_encoding;
    default "";
}

# Return 400 Bad Request if both headers exist
if ($te_cl_conflict) {
    return 400;
}
\`\`\``;
    }
  }
  
  // Generic remediation
  return `To fix Content-Length related request smuggling vulnerabilities:

1. Reject requests with both Content-Length and Transfer-Encoding headers
2. Ensure Content-Length values are valid positive integers
3. Normalize headers by converting to lowercase before processing
4. For multi-server setups, ensure all servers use the same parsing rules
5. Consider implementing a dedicated web application firewall or request validation middleware`;
}

/**
 * Get Transfer-Encoding remediation
 */
function getTransferEncodingRemediation(filePath: string): string {
  const fileExt = filePath.split('.').pop()?.toLowerCase();
  
  // For JavaScript/TypeScript
  if (fileExt === 'js' || fileExt === 'ts') {
    return `Implement strict validation of Transfer-Encoding headers:

\`\`\`javascript
// Middleware to validate Transfer-Encoding headers
function validateTransferEncoding(req, res, next) {
  const transferEncoding = req.headers['transfer-encoding'];
  
  // If Transfer-Encoding is present
  if (transferEncoding) {
    // Normalize to lowercase
    const normalizedTE = Array.isArray(transferEncoding) 
      ? transferEncoding.map(te => te.toLowerCase())
      : transferEncoding.toLowerCase();
    
    // Only allow 'chunked' as the transfer encoding
    if (Array.isArray(normalizedTE)) {
      if (normalizedTE.some(te => te !== 'chunked')) {
        return res.status(400).send('Invalid Transfer-Encoding header');
      }
    } else if (normalizedTE !== 'chunked') {
      return res.status(400).send('Invalid Transfer-Encoding header');
    }
    
    // Remove Content-Length if Transfer-Encoding is present
    delete req.headers['content-length'];
  }
  
  next();
}

// Use the middleware
app.use(validateTransferEncoding);
\`\`\``;
  }
  
  // For proxy configurations
  if (isProxyConfigFile(filePath)) {
    if (filePath.includes('nginx')) {
      return `Configure Nginx to normalize Transfer-Encoding headers:

\`\`\`nginx
# In server section
# Strip potentially problematic Transfer-Encoding headers
proxy_set_header Transfer-Encoding "";

# Or alternatively, handle chunked encoding properly
chunked_transfer_encoding on;

# Ensure consistent size limits
client_body_buffer_size 128k;
client_max_body_size 10m;
\`\`\``;
    }
  }
  
  // Generic remediation
  return `To fix Transfer-Encoding related request smuggling vulnerabilities:

1. Normalize or standardize Transfer-Encoding headers across all servers
2. Reject requests with invalid or multiple Transfer-Encoding values
3. Either only accept 'chunked' encoding or strip Transfer-Encoding headers entirely
4. Consider using a reverse proxy that properly validates and normalizes headers
5. In multi-server setups, ensure consistent handling of Transfer-Encoding headers`;
}

/**
 * Get proxy configuration remediation
 */
function getProxyConfigRemediation(filePath: string): string {
  if (filePath.includes('nginx')) {
    return `Secure your Nginx proxy configuration to prevent request smuggling:

\`\`\`nginx
http {
    # Set reasonable buffer sizes
    client_body_buffer_size 128k;
    client_max_body_size 10m;
    large_client_header_buffers 4 16k;
    
    # Disable underscores in headers for consistent parsing
    underscores_in_headers off;
    
    # Use HTTP/1.1 for proxy connections
    proxy_http_version 1.1;
    
    # Clear potentially dangerous headers
    proxy_set_header Transfer-Encoding "";
    
    server {
        # Other configuration...
        
        # Ensure keepalive and HTTP version settings are consistent
        keepalive_timeout 65;
        http2 on; # If using HTTP/2
        
        location / {
            # Do not forward Content-Length if Transfer-Encoding is present
            proxy_pass http://backend;
        }
    }
}
\`\`\``;
  }
  
  if (filePath.includes('apache')) {
    return `Secure your Apache proxy configuration:

\`\`\`apache
# In your VirtualHost config
<VirtualHost *:80>
    # Set appropriate timeouts
    TimeOut 60
    
    # Use HTTP/1.1 for proxy
    ProxyHTMLInterp On
    
    # Set reasonable buffer size
    LimitRequestFieldSize 8190
    LimitRequestFields 100
    
    # Remove problematic headers
    RequestHeader unset Transfer-Encoding
    
    # ProxyPass settings
    ProxyPass / http://backend/
    ProxyPassReverse / http://backend/
</VirtualHost>
\`\`\``;
  }
  
  return `To fix proxy configuration issues that may lead to request smuggling:

1. Standardize HTTP version between frontend and backend servers
2. Set appropriate buffer size limits
3. Configure consistent header handling
4. Remove or normalize problematic headers like Transfer-Encoding
5. Add validation for request size and header count
6. Use consistent keepalive timeout settings
7. Consider using a dedicated web application firewall`;
}

/**
 * Get header parsing remediation
 */
function getHeaderParsingRemediation(filePath: string): string {
  const fileExt = filePath.split('.').pop()?.toLowerCase();
  
  // For JavaScript/TypeScript
  if (fileExt === 'js' || fileExt === 'ts') {
    return `Implement strict header parsing and validation:

\`\`\`javascript
// Middleware to validate and normalize HTTP headers
function validateHeaders(req, res, next) {
  // Get all headers (normalize to lowercase)
  const headers = req.headers;
  
  // Check for null bytes in headers (potential parser confusion)
  for (const [key, value] of Object.entries(headers)) {
    if (
      (typeof key === 'string' && key.includes('\\u0000')) ||
      (typeof value === 'string' && value.includes('\\u0000'))
    ) {
      return res.status(400).send('Invalid header: contains null bytes');
    }
  }
  
  // Check for duplicate headers
  const headerNames = Object.keys(headers).map(h => h.toLowerCase());
  const duplicates = headerNames.filter((h, i) => headerNames.indexOf(h) !== i);
  if (duplicates.length > 0) {
    return res.status(400).send('Invalid headers: duplicate header fields');
  }
  
  // Validate critical headers
  const contentLength = headers['content-length'];
  if (contentLength) {
    const parsedLength = parseInt(contentLength, 10);
    if (isNaN(parsedLength) || parsedLength.toString() !== contentLength) {
      return res.status(400).send('Invalid Content-Length header');
    }
  }
  
  next();
}

// Use middleware
app.use(validateHeaders);
\`\`\``;
  }
  
  // Generic remediation
  return `To fix header parsing issues:

1. Normalize header names to lowercase before processing
2. Validate header values for format and content
3. Reject requests with duplicate header fields
4. Check for and reject null bytes (\\u0000) in headers
5. Use standard libraries for header parsing instead of custom code
6. Ensure consistent header parsing between all servers
7. Handle CRLF (\\r\\n) sequences properly to prevent injection
8. Consider using a dedicated header validation library or middleware`;
}

/**
 * Get HTTP/2 remediation
 */
function getHttp2Remediation(filePath: string): string {
  const fileExt = filePath.split('.').pop()?.toLowerCase();
  
  // For JavaScript/TypeScript
  if (fileExt === 'js' || fileExt === 'ts') {
    return `Secure HTTP/2 implementation and protocol downgrade handling:

\`\`\`javascript
// For Node.js HTTP/2 servers
const http2 = require('http2');

const server = http2.createSecureServer({
  key: fs.readFileSync('key.pem'),
  cert: fs.readFileSync('cert.pem'),
  
  // Set strict settings for HTTP/2
  settings: {
    enableConnectProtocol: false,
    maxHeaderListSize: 16384
  },
  
  // Validate headers on connection
  onStream: (stream, headers) => {
    // Validate pseudo-headers
    if (!headers[':method'] || !headers[':path'] || !headers[':scheme']) {
      stream.respond({ ':status': 400 });
      stream.end('Invalid HTTP/2 request');
      return;
    }
    
    // Process the request...
  }
});

server.listen(443);
\`\`\``;
  }
  
  // For Nginx configuration
  if (filePath.includes('nginx')) {
    return `Secure HTTP/2 configuration in Nginx:

\`\`\`nginx
http {
    # Enable HTTP/2
    http2 on;
    
    # Set appropriate buffer sizes
    client_body_buffer_size 128k;
    client_max_body_size 10m;
    large_client_header_buffers 4 16k;
    http2_max_field_size 16k;
    http2_max_header_size 32k;
    
    # Disable potentially problematic features
    http2_push off;
    
    server {
        # Other configuration...
        
        # Set appropriate timeouts
        keepalive_timeout 65;
        http2_idle_timeout 3m;
    }
}
\`\`\``;
  }
  
  // Generic remediation
  return `To fix HTTP/2 related request smuggling vulnerabilities:

1. Ensure correct handling of HTTP/2 pseudo-headers (:method, :path, etc.)
2. Validate HTTP/2 frames and headers strictly
3. Set appropriate limits for header sizes
4. Properly handle protocol upgrades and downgrades
5. Use consistent settings across all servers in your infrastructure
6. Consider using the same server software for front and backend
7. Keep your HTTP/2 implementation up to date
8. Test for request smuggling vulnerabilities using tools like h2cSmuggler`;
}

/**
 * Get generic request smuggling remediation
 */
function getGenericRequestSmugglingRemediation(): string {
  return `To protect against HTTP Request Smuggling:

1. Standardize HTTP parsing across all servers:
   - Use the same software for front and back-end servers when possible
   - Configure consistent header handling

2. Implement strict header validation:
   - Reject requests with both Content-Length and Transfer-Encoding headers
   - Validate Content-Length is a valid positive integer
   - Only accept 'chunked' as a valid Transfer-Encoding value

3. Set appropriate timeouts and buffer sizes:
   - Configure reasonable connection timeouts
   - Set appropriate buffer sizes for headers and request bodies

4. Update to the latest versions of web servers:
   - Older server versions may have known parsing inconsistencies
   - Latest versions typically include fixes for request smuggling

5. Add a web application firewall:
   - Configure WAF rules to detect and block smuggling attempts
   - Regularly update WAF rules

6. Consider using HTTP/2 end-to-end:
   - HTTP/2 has a more robust framing mechanism
   - Avoid HTTP/2 to HTTP/1.1 conversions when possible`;
}

// Export the agent for use in other modules
export default HttpRequestSmugglingAgent;