import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * APIRateLimitAgent
 * Detects missing API rate limiting protections using pattern matching + comprehensive AI analysis
 */
export const APIRateLimitAgent: AnalysisAgent = {
  name: "APIRateLimitAgent",
  description: "Detects missing API rate limiting protections with AI-powered line-by-line analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip non-relevant files
    if (!isRelevantFile(filePath, content)) {
      console.log(`API Rate Limit Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`\n${'='.repeat(80)}`);
    console.log(`🔍 API RATE LIMIT AGENT: COMPREHENSIVE AI ANALYSIS`);
    console.log(`📁 File: ${filePath}`);
    console.log(`${'='.repeat(80)}`);
    
    const lines = content.split('\n');
    
    // PHASE 1: Run comprehensive AI security audit (MAXIMUM STRICTNESS)
    console.log(`\n🤖 [PHASE 1] Running AI-powered comprehensive security audit...`);
    try {
      const aiResults = await aiAnalyzer.comprehensiveSecurityAudit(
        content,
        filePath,
        ['API Rate Limiting', 'DoS Protection', 'Resource Management', 'Throttling']
      );
      
      if (aiResults.vulnerabilities.length > 0) {
        console.log(`🎯 AI Detection: Found ${aiResults.vulnerabilities.length} vulnerabilities`);
        console.log(`📊 Security Score: ${aiResults.securityScore}/100`);
        
        for (const aiVuln of aiResults.vulnerabilities) {
          // Only include rate limiting related vulnerabilities
          if (
            aiVuln.type.toLowerCase().includes('rate') ||
            aiVuln.type.toLowerCase().includes('limit') ||
            aiVuln.type.toLowerCase().includes('dos') ||
            aiVuln.type.toLowerCase().includes('throttl')
          ) {
            console.log(`  ✓ Line ${aiVuln.lineStart}-${aiVuln.lineEnd}: ${aiVuln.type} (${aiVuln.severity}, ${Math.round(aiVuln.confidence * 100)}% confidence)`);
            
            vulnerabilities.push({
              repositoryId: 0,
              type: `Missing API Rate Limiting (AI-Detected: ${aiVuln.type})`,
              severity: aiVuln.severity,
              path: filePath,
              lineStart: aiVuln.lineStart,
              lineEnd: aiVuln.lineEnd,
              vulnerableCode: aiVuln.vulnerableCode,
              remediation: `🤖 AI-Generated Secure Implementation:\n\n${aiVuln.remediation}`,
              description: `🤖 AI COMPREHENSIVE ANALYSIS (Confidence: ${Math.round(aiVuln.confidence * 100)}%)\n\n${aiVuln.description}\n\n📊 Overall Security Score: ${aiResults.securityScore}/100\n\n${aiResults.overallAssessment}`,
              references: "OWASP API Security Top 10: API4:2019 - Lack of Resources & Rate Limiting\nCWE-770: Allocation of Resources Without Limits or Throttling\nMITRE ATT&CK: T1499 - Endpoint Denial of Service\nOWASP: Rate Limiting Best Practices",
              status: "open"
            });
          }
        }
      } else {
        console.log(`✅ AI analysis complete - Security score: ${aiResults.securityScore}/100`);
        console.log(`📝 ${aiResults.overallAssessment}`);
      }
    } catch (aiError) {
      console.warn(`⚠️  AI analysis failed, proceeding with pattern matching:`, aiError);
    }
    
    // PHASE 2: Pattern-based detection (fallback and additional detection)
    console.log(`\n🔎 [PHASE 2] Running pattern-based detection...`);
    
    // Check for API endpoints without rate limiting
    if (hasApiEndpoints(content) && !hasRateLimiting(content)) {
      console.log(`API Rate Limit Agent: Found API endpoints without rate limiting in ${filePath}`);
      
      // Find ALL endpoint definitions (not just the first one)
      const endpointLines: number[] = [];
      const apiEndpointPatterns = [
        /\b(app|router)\.(get|post|put|delete|patch|all)\s*\(\s*['"]/i,
        /\bfastify\.(get|post|put|delete|patch)\s*\(\s*['"]/i,
        /@(Get|Post|Put|Delete|Patch|Controller|RequestMapping)\s*\(/i,
        /@(app|bp|router)\.(route|get|post|put|delete|patch)\s*\(\s*['"]/i,
        /Route::(get|post|put|delete|patch)\s*\(/i,
        /http\.createServer/i,
        /createServer/i
      ];
      
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of apiEndpointPatterns) {
          if (pattern.test(lines[i])) {
            endpointLines.push(i);
            break;
          }
        }
      }
      
      // Use the first endpoint or the file start if no specific endpoint found
      const vulnerableLine = endpointLines.length > 0 ? endpointLines[0] : 0;
      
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
      
      // Create detailed description with endpoint count
      const endpointCount = endpointLines.length;
      const description = `The API does not implement rate limiting. Found ${endpointCount} API endpoint${endpointCount !== 1 ? 's' : ''} without rate limiting protection. This could allow attackers to:
- Launch denial of service attacks through request flooding
- Conduct brute force attacks on authentication endpoints
- Exhaust server resources through excessive requests
- Scrape data at unlimited rates
- Bypass business logic limits

Impact: ${endpointCount} unprotected endpoint${endpointCount !== 1 ? 's' : ''} discovered in this file.`;

      vulnerabilities.push({
        repositoryId: 0, // Placeholder, will be set later
        type: "Missing API Rate Limiting",
        severity: "high",
        path: filePath,
        lineStart: startLine + 1,
        lineEnd: endLine + 1,
        vulnerableCode,
        remediation,
        description,
        references: "OWASP API Security Top 10: API4:2019 - Lack of Resources & Rate Limiting\nCWE-770: Allocation of Resources Without Limits or Throttling\nMITRE ATT&CK: T1499 - Endpoint Denial of Service\nOWASP: Rate Limiting Best Practices",
        status: "open"
      });
    }
    
    // FINAL SUMMARY
    console.log(`\n${'='.repeat(80)}`);
    console.log(`✅ ANALYSIS COMPLETE`);
    console.log(`📊 Total Vulnerabilities Found: ${vulnerabilities.length}`);
    if (vulnerabilities.length > 0) {
      const aiDetected = vulnerabilities.filter(v => v.type.includes('AI-Detected')).length;
      const patternDetected = vulnerabilities.length - aiDetected;
      console.log(`   - AI-Detected: ${aiDetected}`);
      console.log(`   - Pattern-Detected: ${patternDetected}`);
    }
    console.log(`${'='.repeat(80)}\n`);
    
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
    // Express.js route definitions
    /app\.(?:get|post|put|delete|patch|use|all)\s*\(\s*['"]/i,
    /router\.(?:get|post|put|delete|patch|use|all)\s*\(\s*['"]/i,
    
    // Fastify routes
    /fastify\.(?:get|post|put|delete|patch)\s*\(\s*['"]/i,
    
    // Koa routes
    /router\.(?:get|post|put|delete|patch)\s*\(\s*['"]/i,
    
    // NestJS decorators
    /@(?:Get|Post|Put|Delete|Patch|Controller)\s*\(/i,
    
    // Flask/Python routes
    /@app\.route\s*\(/i,
    /@bp\.route\s*\(/i,
    
    // FastAPI routes
    /@router\.(?:get|post|put|delete|patch)\s*\(/i,
    
    // Django views
    /def\s+(?:get|post|put|delete|patch)\s*\(\s*self\s*,\s*request/i,
    
    // HTTP server
    /createServer\s*\(/i,
    /http\.Server/i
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
    /rate[\s-_]*limit/i,              // rate-limit, rateLimit, rate_limit, rate limit
    /express-rate-limit/i,             // express-rate-limit package
    /rate-limit-redis/i,               // redis rate limiting
    /throttle/i,                       // throttling middleware
    /requestsPerSecond/i,              // rate limit config
    /windowMs\s*:/i,                   // express-rate-limit config
    /max\s*:\s*\d+.*window/i,          // rate limit with window
    /max\s*:\s*\d+.*minute/i,          // requests per minute
    /limiter\s*=.*rateLimit/i,         // rate limiter assignment
    /app\.use\(.*limit/i,              // middleware with limit
    /router\.use\(.*limit/i,           // router with limit
    /slowDown/i,                       // express-slow-down
    /RateLimitExceeded/i,              // rate limit errors
    /tooManyRequests/i,                // 429 errors
    /bottleneck/i,                     // bottleneck rate limiter
    /redis.*rate/i                     // redis-based rate limiting
  ];
  
  for (const pattern of rateLimitPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}