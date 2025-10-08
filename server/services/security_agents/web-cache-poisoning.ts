import { aiAnalyzer } from "../ai-analyzer";
import { AnalysisAgent } from "../github";
import { InsertVulnerability } from "@shared/schema";

/**
 * Web Cache Poisoning Agent
 * Enterprise-grade detection for Web Cache Poisoning vulnerabilities
 * 
 * Web Cache Poisoning allows attackers to manipulate web caches to serve malicious content
 * to users. This agent uses a hybrid approach combining pattern matching and AI analysis
 * to detect various types of web cache poisoning vulnerabilities:
 * 
 * - Unkeyed input in cached responses
 * - Cache key manipulation vulnerabilities
 * - Cache header injection
 * - Caching of sensitive user-specific content
 * - Improper cache control directives
 * - Cache implementation inconsistencies
 */
export const WebCachePoisoningAgent: AnalysisAgent = {
  name: "Web Cache Poisoning Agent",
  description: "Detects various web cache poisoning vulnerabilities using hybrid AI and pattern-based analysis",
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    // Skip irrelevant files to improve performance
    if (!isRelevantForCachePoisoning(filePath, content)) {
      console.log(`Web Cache Poisoning Agent: Skipping ${filePath} - not relevant`);
      return [];
    }
    
    console.log(`Web Cache Poisoning Agent: Analyzing ${filePath}`);
    
    const vulnerabilities: InsertVulnerability[] = [];
    const lines = content.split('\n');
    
    // Perform pattern-based detection
    const patternDetectedIssues = [
      ...detectUnkeyedInputs(lines, filePath),
      ...detectCacheHeaderIssues(lines, filePath),
      ...detectCacheKeyManipulation(lines, filePath),
      ...detectCacheControlIssues(lines, filePath),
      ...detectUserSpecificCaching(lines, filePath)
    ];
    
    vulnerabilities.push(...patternDetectedIssues);
    
    // Enhance with AI analysis if pattern detection found potential issues
    if (patternDetectedIssues.length > 0) {
      try {
        const aiAnalysisResult = await aiAnalyzer.analyzeCodeForVulnerability(
          content,
          filePath,
          "web-cache-poisoning",
          "Code has potential cache poisoning issues through unkeyed inputs or header manipulation"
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
            type: "web-cache-poisoning",
            severity: "moderate",
            path: filePath,
            lineStart: startLine + 1,
            lineEnd: endLine + 1,
            vulnerableCode,
            description: `AI-detected web cache poisoning vulnerability: ${aiAnalysisResult.explanation}`,
            remediation: aiAnalysisResult.remediation || getGenericCachePoisoningRemediation(filePath),
            references: "https://portswigger.net/web-security/web-cache-poisoning",
            status: "open"
          });
        }
      } catch (error) {
        console.error("Error during AI analysis:", error);
        // Continue with pattern-based results if AI analysis fails
      }
    }
    
    console.log(`Web Cache Poisoning Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for web cache poisoning analysis
 */
function isRelevantForCachePoisoning(filePath: string, content: string): boolean {
  // Files that typically handle HTTP caching
  const relevantExtensions = ['.js', '.ts', '.jsx', '.tsx', '.php', '.rb', '.py', '.java', '.go', '.cs'];
  const relevantConfigFiles = ['nginx.conf', 'httpd.conf', '.htaccess', 'web.config', 'haproxy.cfg', 'varnish.vcl'];
  
  // Check file extension
  const fileExtension = '.' + filePath.split('.').pop()?.toLowerCase();
  if (!relevantExtensions.includes(fileExtension) && 
      !relevantConfigFiles.some(file => filePath.toLowerCase().includes(file))) {
    return false;
  }
  
  // Check content for cache-related keywords
  const hasCacheKeywords = /cache|Cache|cach[ei]|Cach[ei]|etag|ETag|headers|Headers|if-modified|If-Modified|vary|Vary|cdn|CDN|proxy|Proxy/i.test(content);
  
  // Check for HTTP framework or server related code
  const hasHttpRelatedCode = /http|HTTP|express|Express|request|Request|response|Response|router|Router|app\.|server\.|nginx|apache|varnish|haproxy|cloudflare|akamai/i.test(content);
  
  return hasCacheKeywords && hasHttpRelatedCode;
}

/**
 * Detect unkeyed inputs in cached responses
 */
function detectUnkeyedInputs(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential unkeyed input issues
  const patterns = [
    {
      regex: /cache.*headers(?!.*vary)/i,
      severity: "moderate",
      description: "Potential caching without proper 'Vary' header",
      context: 5
    },
    {
      regex: /\b(?:req|request)\.(?:headers|get\().*(?:x-forwarded-|cf-|origin|host|user-agent|accept|pragma|via).*cache/i,
      severity: "moderate",
      description: "Request headers used in caching logic without proper validation",
      context: 5
    },
    {
      // Look for caching responses with user input
      regex: /cache.*\b(?:req|request)\.(?:query|body|params|cookies)/i,
      severity: "critical",
      description: "User input potentially influencing cached responses",
      context: 5
    },
    {
      // General pattern for detecting cache configurations without proper input validation
      regex: /cache(?!.*(?:vary|origin|key|headers\.only))/i,
      severity: "low",
      description: "Potential caching without proper input validation",
      context: 3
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
        
        // Check if the vulnerability is safe (has proper validation or keying)
        if (hasSafeCaching(vulnerableCode)) {
          continue;
        }
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "web-cache-poisoning",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. Web cache poisoning can occur when the application caches responses based on user input without proper validation or keying.`,
          remediation: getUnkeyedInputRemediation(filePath),
          references: "https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws",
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
 * Detect cache header issues
 */
function detectCacheHeaderIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential cache header issues
  const patterns = [
    {
      regex: /set(?:Header|header).*(?:cache-control|Cache-Control).*(?:public|max-age|s-maxage).*(?:private|sensitive|user|token|session|auth)/i,
      severity: "critical",
      description: "Sensitive content potentially cached with public cache directive",
      context: 3
    },
    {
      regex: /vary\s*:\s*["']?(?:[^"']*)["']?/i,
      missingHeaders: /(?:origin|host|cookie|authorization|x-forwarded-host)/i,
      severity: "moderate",
      description: "Incomplete 'Vary' header - missing security-critical headers",
      context: 3
    },
    {
      regex: /(?:headers|head|setHeader).*(?:cache-control|Cache-Control)(?!.*no-store).*(?:user|auth|token|key|secret|password)/i,
      severity: "critical",
      description: "Sensitive data cached without no-store directive",
      context: 4
    }
  ];
  
  // Check each line for patterns
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of patterns) {
      if (pattern.regex.test(lines[i])) {
        // For Vary header pattern, check if it's missing important headers
        if ('missingHeaders' in pattern && pattern.missingHeaders) {
          const varyMatch = lines[i].match(/vary\s*:\s*["']?([^"']*)["']?/i);
          if (varyMatch && varyMatch[1] && pattern.missingHeaders.test(varyMatch[1])) {
            continue; // Important headers are present, not vulnerable
          }
        }
        
        // Get surrounding context
        const startLine = Math.max(0, i - pattern.context);
        const endLine = Math.min(lines.length - 1, i + pattern.context);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "web-cache-poisoning",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. This can lead to web cache poisoning attacks where cached content is served to unintended recipients.`,
          remediation: getCacheHeaderRemediation(filePath, pattern.description),
          references: "https://portswigger.net/web-security/web-cache-poisoning/exploiting-cache-design",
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
 * Detect cache key manipulation vulnerabilities
 */
function detectCacheKeyManipulation(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential cache key manipulation issues
  const patterns = [
    {
      regex: /(?:cacheKey|cache_key|cache-key).*(?:=|:).*(?:req|request|http).*(?:url|path)/i,
      severity: "moderate",
      description: "Cache key based on URL path without query parameters validation",
      context: 4
    },
    {
      regex: /(?:key|cache[\._]key).*(?:normalize|replace|transform|parse|remove)/i,
      severity: "moderate",
      description: "Cache key normalization that might be bypassed with specific inputs",
      context: 4
    },
    {
      regex: /(?:url|path)\.(?:normalize|replace).*cache/i,
      severity: "moderate",
      description: "URL normalization before caching that might be vulnerable to path traversal",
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
        
        // Check if the cache key manipulation is properly secured
        if (hasSecureCacheKeyHandling(vulnerableCode)) {
          continue;
        }
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "web-cache-poisoning",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. Cache key manipulation can allow attackers to poison cache entries that will be served to other users.`,
          remediation: getCacheKeyManipulationRemediation(filePath),
          references: "https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws",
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
 * Detect cache control issues
 */
function detectCacheControlIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential cache control issues
  const patterns = [
    {
      regex: /(?:cache-control|Cache-Control).*(?:max-age|s-maxage)\s*=\s*\d{7,}/i,
      severity: "moderate",
      description: "Excessively long cache TTL (>1000000 seconds) which can compound cache poisoning impact",
      context: 2
    },
    {
      regex: /(?:cache-control|Cache-Control).*(?:public).*(?:login|authenticate|auth|password|token|session|user|account|profile)/i,
      severity: "critical",
      description: "Authentication or user-specific functionality potentially cached publicly",
      context: 3
    },
    {
      regex: /(?:cache-control|Cache-Control).*(?:private|no-cache).*override.*(?:public)/i,
      severity: "moderate",
      description: "Cache controls potentially being overridden from private to public",
      context: 3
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
          type: "web-cache-poisoning",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. Improper cache control settings can make cache poisoning attacks more severe by extending their impact.`,
          remediation: getCacheControlRemediation(filePath, pattern.description),
          references: "https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Poisoning_Prevention_Cheat_Sheet.html",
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
 * Detect user-specific content being cached
 */
function detectUserSpecificCaching(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential caching of user-specific content
  const patterns = [
    {
      regex: /cache.*(?:\.user|session|authentication|auth_token|identity|req\.user)/i,
      severity: "critical",
      description: "User-specific content potentially being cached",
      context: 4
    },
    {
      regex: /(?:session|authentication|auth_token|identity|req\.user).*cache/i,
      severity: "critical", 
      description: "User authentication information potentially affecting cached content",
      context: 4
    },
    {
      regex: /(?:cache|etag).*(?:generate|create|set|build).*(?:user|account|profile|session)/i,
      severity: "moderate",
      description: "User data potentially incorporated into cache keys or ETags",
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
        
        // Skip if proper cache exclusion for user-specific content is detected
        if (hasProperUserContentCacheExclusion(vulnerableCode)) {
          continue;
        }
        
        vulnerabilities.push({
          repositoryId: 0, // Will be filled by the calling function
          type: "web-cache-poisoning",
          severity: pattern.severity as "critical" | "moderate" | "low",
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          description: `${pattern.description}. Caching user-specific content can lead to information disclosure and session hijacking.`,
          remediation: getUserSpecificCachingRemediation(filePath),
          references: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses",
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
 * Check if code has proper cache exclusion for user-specific content
 */
function hasProperUserContentCacheExclusion(code: string): boolean {
  return /(?:cache-control|Cache-Control).*(?:private|no-store|no-cache)/.test(code) ||
         /\.(?:set|append)(?:Header)?.*(?:cache-control|Cache-Control).*(?:private|no-store|no-cache)/.test(code) ||
         /if\s*\(\s*(?:req\.user|user|authenticated|loggedIn|session).*\)\s*\{.*(?:no-cache|no-store|private)/.test(code);
}

/**
 * Check if code has secure cache key handling
 */
function hasSecureCacheKeyHandling(code: string): boolean {
  return /sanitize.*(?:key|url|path)/.test(code) ||
         /validate.*(?:key|url|path)/.test(code) ||
         /(?:key|url|path).*whitelist/.test(code) ||
         /strict.*(?:key|url|path).*check/.test(code);
}

/**
 * Check if caching implementation is secure
 */
function hasSafeCaching(code: string): boolean {
  return /vary.*(?:origin|host|user-agent|cookie)/.test(code) ||
         /cache.*only.*(?:whitelist|allowlist)/.test(code) ||
         /validate.*(?:headers|input).*before.*cache/.test(code) ||
         /cache.*key.*(?:sanitize|validate|secure)/.test(code);
}

/**
 * Get remediation for unkeyed input issues
 */
function getUnkeyedInputRemediation(filePath: string): string {
  const fileExt = filePath.split('.').pop()?.toLowerCase();
  
  // Node.js/Express remediation
  if (fileExt === 'js' || fileExt === 'ts') {
    return `Add relevant headers to the Vary response header, ensuring that all request headers that might influence the response are included:

\`\`\`javascript
// For Express.js
app.use((req, res, next) => {
  // Add appropriate Vary headers
  res.setHeader('Vary', 'Origin, Cookie, Accept-Encoding, X-Forwarded-Host');
  
  // For sensitive endpoints, disable caching entirely
  if (req.path.includes('/user/') || req.path.includes('/account/')) {
    res.setHeader('Cache-Control', 'no-store, max-age=0');
  }
  next();
});
\`\`\``;
  }
  
  // For Nginx config
  if (filePath.includes('nginx')) {
    return `Add appropriate Vary headers and ensure proper cache key configuration:

\`\`\`nginx
# Add Vary header to responses
add_header Vary "Origin, Host, Cookie, Accept-Encoding";

# Define cache key including relevant headers
proxy_cache_key "$scheme$request_method$host$request_uri$http_cookie";

# Don't cache user-specific content
map $request_uri $no_cache {
    default 0;
    ~*/user/  1;
    ~*/account/ 1;
    ~*/profile/ 1;
}
proxy_cache_bypass $no_cache;
proxy_no_cache $no_cache;
\`\`\``;
  }
  
  // Generic remediation
  return `To fix unkeyed input vulnerabilities:

1. Add appropriate Vary headers to include all request headers that influence the response:
   - Vary: Origin, Host, Cookie, Accept-Encoding, X-Forwarded-Host

2. Properly configure cache keys to include relevant request properties:
   - Include the hostname, path, and relevant headers in the cache key
   - Never cache based solely on URL path

3. For user-specific or sensitive endpoints, disable caching entirely:
   - Set Cache-Control: no-store, max-age=0
   - Or implement cache bypassing logic for authenticated users`;
}

/**
 * Get remediation for cache header issues
 */
function getCacheHeaderRemediation(filePath: string, issue: string): string {
  if (issue.includes("Incomplete 'Vary' header")) {
    return `Ensure the Vary header includes all relevant request headers that should differentiate cached responses:

\`\`\`
// Add comprehensive Vary header
response.setHeader('Vary', 'Origin, Host, Cookie, Authorization, Accept-Encoding, X-Forwarded-Host');
\`\`\`

The Vary header tells caches which request headers to consider when differentiating between cached responses.`;
  }
  
  if (issue.includes("Sensitive data cached")) {
    return `Prevent caching of sensitive information by setting appropriate Cache-Control headers:

\`\`\`
// For sensitive endpoints
response.setHeader('Cache-Control', 'no-store, no-cache, max-age=0, must-revalidate, private');
response.setHeader('Pragma', 'no-cache');
response.setHeader('Expires', '0');
\`\`\`

For sensitive operations that deal with authentication, personal information, or secure data, caching should be completely disabled using no-store directive.`;
  }
  
  // Generic cache header remediation
  return `Implement proper cache headers to prevent cache poisoning:

1. Use appropriate Cache-Control directives:
   - For public content: Cache-Control: public, max-age=<appropriate time>
   - For user-specific content: Cache-Control: private, max-age=<short time>
   - For sensitive content: Cache-Control: no-store, no-cache, must-revalidate

2. Set comprehensive Vary headers:
   - Vary: Origin, Host, Cookie, Authorization, Accept-Encoding

3. For sensitive operations:
   - Also set Pragma: no-cache
   - Set Expires: 0 or a date in the past`;
}

/**
 * Get remediation for cache key manipulation
 */
function getCacheKeyManipulationRemediation(filePath: string): string {
  return `To prevent cache key manipulation:

1. Normalize cache keys consistently:
\`\`\`javascript
// Example for URL normalization
const normalizedUrl = new URL(url);
normalizedUrl.search = ''; // Remove query parameters from cache key
const cacheKey = normalizedUrl.pathname.replace(/\/{2,}/g, '/').toLowerCase();
\`\`\`

2. Implement strict validation for cache keys:
\`\`\`javascript
// Validate cache keys against a whitelist of allowed patterns
const isValidCacheKey = (key) => {
  return /^[a-z0-9\\-_\\/\\.]+$/i.test(key) && !key.includes('../');
};

if (!isValidCacheKey(cacheKey)) {
  // Do not use this key for caching
  return bypassCache();
}
\`\`\`

3. Include relevant request headers in the cache key calculation:
\`\`\`javascript
const generateCacheKey = (req) => {
  return crypto.createHash('sha256').update(
    \`\${req.method}|\${req.hostname}|\${req.path}|\${req.get('origin') || ''}|\${req.get('host') || ''}\`
  ).digest('hex');
};
\`\`\``;
}

/**
 * Get remediation for cache control issues
 */
function getCacheControlRemediation(filePath: string, issue: string): string {
  if (issue.includes("Excessively long cache TTL")) {
    return `Reduce cache TTL to a reasonable value:

\`\`\`
// Instead of extremely long TTL
Cache-Control: max-age=31536000 (1 year)

// Use more reasonable TTL
Cache-Control: max-age=86400 (1 day)
\`\`\`

For most web content, a max-age between 1 hour and 1 day is sufficient. Review your caching strategy to balance performance with security.`;
  }
  
  if (issue.includes("Authentication or user-specific functionality")) {
    return `Never cache authentication or user-specific functionality:

\`\`\`
// For authentication endpoints
app.post('/login', (req, res) => {
  // Authentication logic...
  
  // Prevent caching
  res.setHeader('Cache-Control', 'no-store, no-cache, max-age=0, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  
  // Response...
});
\`\`\`

All authentication, session management, and user-specific functionality should use no-store directive to prevent caching.`;
  }
  
  // Generic cache control remediation
  return `Implement proper cache controls:

1. Set appropriate max-age values:
   - Static content: Cache-Control: public, max-age=86400 (1 day)
   - Semi-dynamic content: Cache-Control: public, max-age=3600 (1 hour)
   - User-aware content: Cache-Control: private, max-age=1800 (30 minutes)
   - Sensitive content: Cache-Control: no-store, no-cache, max-age=0

2. Ensure cache settings are consistent:
   - Avoid conflicting cache directives
   - Don't override security-focused cache settings

3. Monitor and test cache behavior:
   - Regularly validate that sensitive content isn't being cached
   - Check that cache poisoning mitigations are working as expected`;
}

/**
 * Get remediation for user-specific caching
 */
function getUserSpecificCachingRemediation(filePath: string): string {
  return `To prevent caching of user-specific content:

1. Add middleware to detect authenticated requests and disable caching:
\`\`\`javascript
// Express.js middleware example
app.use((req, res, next) => {
  if (req.user || req.session.userId) {
    // User is authenticated, disable caching
    res.setHeader('Cache-Control', 'no-store, private, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
  }
  next();
});
\`\`\`

2. For user profile or account endpoints, explicitly disable caching:
\`\`\`javascript
router.get('/user/profile', (req, res) => {
  // Always disable caching for this endpoint
  res.setHeader('Cache-Control', 'no-store, private, max-age=0');
  
  // Return user profile data
  // ...
});
\`\`\`

3. Implement cache segmentation for user-specific data:
\`\`\`javascript
// If caching is absolutely necessary for performance reasons
const userSpecificCacheKey = \`user_\${userId}_\${resourceId}\`;
cache.set(userSpecificCacheKey, data, { private: true, ttl: 300 }); // Short TTL
\`\`\`

Never cache authentication tokens, session identifiers, or sensitive user information. When in doubt, use no-store directive for user-specific endpoints.`;
}

/**
 * Get generic cache poisoning remediation
 */
function getGenericCachePoisoningRemediation(filePath: string): string {
  return `To prevent web cache poisoning vulnerabilities:

1. Add a comprehensive Vary header:
\`\`\`
Vary: Origin, Host, Cookie, Accept-Encoding, X-Forwarded-Host
\`\`\`

2. Implement proper cache key generation:
\`\`\`javascript
// Include relevant components in cache key
const cacheKey = \`\${req.protocol}:\${req.hostname}:\${req.path}:\${req.get('host')}:\${req.get('x-forwarded-host') || ''}\`;
\`\`\`

3. Set appropriate Cache-Control headers:
\`\`\`
// For public content
Cache-Control: public, max-age=3600, s-maxage=3600

// For user-specific content
Cache-Control: private, max-age=0, no-cache

// For sensitive content
Cache-Control: no-store, no-cache, max-age=0, must-revalidate
\`\`\`

4. Validate and sanitize all inputs that affect response generation:
\`\`\`javascript
// Validate headers before use
const host = validateHostHeader(req.get('host'));
const origin = validateOriginHeader(req.get('origin'));
\`\`\`

5. Implement strict content inclusion policies:
\`\`\`
Content-Security-Policy: default-src 'self';
X-Content-Type-Options: nosniff;
\`\`\``;
}

// Export the agent for use in other modules
export default WebCachePoisoningAgent;