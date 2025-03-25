import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';

/**
 * APIRateLimitAgent
 * Detects missing API rate limiting protections
 */
export const APIRateLimitAgent: AnalysisAgent = {
  name: "APIRateLimitAgent",
  description: "Detects missing API rate limiting protections",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip non-relevant files
    if (!isRelevantFile(filePath, content)) {
      return vulnerabilities;
    }
    
    const lines = content.split('\n');
    
    // Check for API endpoints without rate limiting
    if (hasApiEndpoints(content) && !hasRateLimiting(content)) {
      // Find a representative line for the vulnerability
      let vulnerableLine = 0;
      const apiEndpointPatterns = [
        /app\.(?:get|post|put|delete|patch)\s*\(/i,
        /router\.(?:get|post|put|delete|patch)\s*\(/i,
        /express\(\)/i,
        /createServer/i,
        /\/api\//i,
        /routes/i,
        /endpoints/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of apiEndpointPatterns) {
          if (pattern.test(lines[i])) {
            vulnerableLine = i;
            break;
          }
        }
        if (vulnerableLine > 0) break;
      }
      
      const startLine = Math.max(0, vulnerableLine - 3);
      const endLine = Math.min(lines.length - 1, vulnerableLine + 3);
      const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
      
      const remediation = `Implement API rate limiting to prevent abuse:

\`\`\`javascript
// Using Express Rate Limit middleware
const rateLimit = require('express-rate-limit');

// Basic rate limiting middleware
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  standardHeaders: true, // Return rate limit info in the 'RateLimit-*' headers
  legacyHeaders: false, // Disable the 'X-RateLimit-*' headers
  message: 'Too many requests from this IP, please try again after 15 minutes'
});

// Apply rate limiting to all API routes
app.use('/api', apiLimiter);

// For critical endpoints (like authentication), use stricter limits
const authLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 5, // limit each IP to 5 login attempts per hour
  message: 'Too many login attempts, please try again after an hour'
});

app.use('/api/login', authLimiter);
app.use('/api/forgot-password', authLimiter);

// With Redis for distributed systems
const Redis = require('ioredis');
const redisClient = new Redis(process.env.REDIS_URL);

const RedisStore = require('rate-limit-redis');
const redisLimiter = rateLimit({
  store: new RedisStore({
    sendCommand: (...args) => redisClient.call(...args)
  }),
  windowMs: 15 * 60 * 1000,
  max: 100
});

app.use('/api', redisLimiter);
\`\`\`

Additional security measures:
1. Implement token bucket algorithms for more sophisticated rate limiting
2. Use client identification beyond IP (API keys, user IDs, etc.)
3. Add monitoring and alerting for rate limit violations
4. Implement progressive delays or backoff strategies
5. Document rate limits clearly in your API documentation`;
      
      vulnerabilities.push({
        repositoryId: 0, // Placeholder, will be set later
        type: "Missing API Rate Limiting",
        severity: "high",
        path: filePath,
        lineStart: startLine + 1,
        lineEnd: endLine + 1,
        vulnerableCode,
        remediation,
        description: "The API does not implement rate limiting, which could allow attackers to abuse the service through excessive requests, potentially leading to denial of service or brute force attacks.",
        references: "OWASP API Security Top 10: API4:2019 - Lack of Resources & Rate Limiting\nCWE-770: Allocation of Resources Without Limits or Throttling\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
        status: "open"
      });
    }
    
    return vulnerabilities;
  }
};

/**
 * Check if this is a relevant file for API rate limiting analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // File path indicators
  const relevantPathPatterns = [
    /routes/i,
    /api/i,
    /controller/i,
    /server/i,
    /app\.(js|ts)$/i,
    /index\.(js|ts)$/i,
    /main\.(js|ts)$/i
  ];
  
  for (const pattern of relevantPathPatterns) {
    if (pattern.test(filePath)) {
      return true;
    }
  }
  
  // Content indicators
  const relevantContentPatterns = [
    /express/i,
    /app\.(?:get|post|put|delete|patch)/i,
    /router\.(?:get|post|put|delete|patch)/i,
    /api/i,
    /endpoint/i,
    /http(?:s)?\.createServer/i
  ];
  
  for (const pattern of relevantContentPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Check if file contains API endpoints
 */
function hasApiEndpoints(content: string): boolean {
  const apiPatterns = [
    /app\.(?:get|post|put|delete|patch)\s*\(/i,
    /router\.(?:get|post|put|delete|patch)\s*\(/i,
    /route\s*\(\s*['"].*['"]\s*,/i,
    /api/i,
    /endpoint/i,
    /controller/i,
    /handler/i
  ];
  
  for (const pattern of apiPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Check if file contains rate limiting code
 */
function hasRateLimiting(content: string): boolean {
  const rateLimitPatterns = [
    /rate\s*limit/i,
    /rateLimit/i,
    /throttle/i,
    /express-rate-limit/i,
    /rate-limit/i,
    /requestsPerSecond/i,
    /windowMs/i,
    /max\s*requests/i,
    /max\s*:/i,
    /limiter/i,
    /throttling/i
  ];
  
  for (const pattern of rateLimitPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}