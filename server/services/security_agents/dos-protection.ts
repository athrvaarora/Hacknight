import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * DoS Protection Agent
 * Enterprise-grade detection of Denial of Service vulnerabilities with appropriate safeguards
 * 
 * This agent analyzes code for missing DoS protections including:
 * - Rate limiting
 * - Timeouts
 * - Resource constraints
 * - Input validation
 * - Infinite loop patterns
 * - Resource pool exhaustion
 * - Memory leak issues
 * 
 * The agent specifically looks for issues that could be exploited in DoS attacks
 * while applying appropriate detection safeguards.
 */
export const DoSProtectionAgent: AnalysisAgent = {
  name: "DoSProtectionAgent",
  description: "Advanced Denial of Service vulnerability detection with appropriate safeguards",
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that aren't relevant to DoS analysis
    if (!isRelevantForDoSAnalysis(filePath, content)) {
      console.log(`DoS Protection Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`DoS Protection Agent: Analyzing ${filePath}`);
    
    const lines = content.split('\n');
    
    // Analyze code for DoS vulnerabilities
    const dosVulnerabilities = [
      ...await detectMissingRateLimitingWithAI(lines, filePath, content),
      ...await detectResourceExhaustionWithAI(lines, filePath, content),
      ...await detectInfiniteLoopVulnerabilitiesWithAI(lines, filePath, content),
      ...await detectRegexDoSVulnerabilitiesWithAI(lines, filePath, content),
      ...await detectMissingTimeoutsWithAI(lines, filePath, content),
      ...await detectMemoryLeakVulnerabilitiesWithAI(lines, filePath, content),
      ...await detectInputValidationIssuesWithAI(lines, filePath, content)
    ];
    
    // Add repository ID placeholder to be filled later by GitHubAnalyzer
    for (const vuln of dosVulnerabilities) {
      const { repositoryId, ...restVuln } = vuln;
      vulnerabilities.push({
        repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
        ...restVuln
      });
    }
    
    console.log(`DoS Protection Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for DoS analysis
 */
function isRelevantForDoSAnalysis(filePath: string, content: string): boolean {
  // Check file extension first for efficiency
  const isWebFile = /\.(js|ts|jsx|tsx|rb|py|php|java|go|rs|cs|scala)$/i.test(filePath);
  
  if (!isWebFile) {
    return false;
  }
  
  // Check for server-side code patterns
  const serverPatterns = [
    // Server frameworks - NodeJS
    /express|koa|hapi|fastify|nest|restify/i,
    // Server frameworks - Python
    /flask|django|pyramid|fastapi|tornado|bottle/i,
    // Server frameworks - Ruby
    /rails|sinatra|rack|hanami/i,
    // Server frameworks - Java
    /spring|servlet|tomcat|jetty|undertow|jersey|jax-rs/i,
    // Server frameworks - PHP
    /laravel|symfony|cake|zend|lumen|slim|yii|codeigniter/i,
    // Server frameworks - Go
    /gin|echo|mux|beego|revel|fiber|chi/i,
    // Server frameworks - Rust
    /rocket|actix|warp|axum|tide/i,
    // Server frameworks - C#
    /asp\.net|mvc|webapi|controller/i,
    // Server frameworks - Scala
    /play|akka|http4s|finatra|scalatra/i,
    // Generic server indicators
    /listen|server|request|response|route|endpoint|api|app\.get|app\.post|app\.put|app\.delete/i,
    // Resource management
    /pool|connection|thread|worker|stream|buffer|cache|queue|database|db\.|rate|limit/i
  ];
  
  for (const pattern of serverPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Detect missing rate limiting in API endpoints
 * Rate limiting is a critical protection against DoS attacks
 */
/**
 * Detect missing rate limiting with AI analysis
 */
async function detectMissingRateLimitingWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectMissingRateLimiting(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for missing rate limiting in API endpoints that could lead to Denial of Service vulnerabilities'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getRateLimitingRemediation(filePath),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for DoS rate limiting detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of missing rate limiting (fallback method)
 */
function detectMissingRateLimiting(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Define a type for the pattern object
  interface EndpointPattern {
    pattern: RegExp;
    type: string;
  }
  
  // Language-specific patterns for API endpoints
  const endpointPatterns: Record<string, EndpointPattern[]> = {
    js: [
      { pattern: /app\.(get|post|put|delete|patch)\s*\(\s*['"`].+['"`]/, type: 'express' },
      { pattern: /router\.(get|post|put|delete|patch)\s*\(\s*['"`].+['"`]/, type: 'express-router' },
      { pattern: /\@(Get|Post|Put|Delete|Patch)\s*\(\s*['"`].+['"`]/, type: 'nest-decorator' },
      { pattern: /fastify\.(get|post|put|delete|patch)\s*\(\s*['"`].+['"`]/, type: 'fastify' }
    ],
    py: [
      { pattern: /\@app\.(route|get|post|put|delete|patch)\s*\(\s*['"`].+['"`]/, type: 'flask' },
      { pattern: /\@api_view\(\s*\[\s*['"`]GET['"`]\s*,?\s*.*\]\s*\)/, type: 'django-rest' },
      { pattern: /def\s+get\s*\(.*\)\s*:/, type: 'django-view' },
      { pattern: /\@router\.(get|post|put|delete|patch)\s*\(\s*['"`].+['"`]/, type: 'fastapi' }
    ],
    // Add more languages as needed
  };
  
  // Detect language based on file extension
  let languagePatterns: EndpointPattern[] = [];
  if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    languagePatterns = endpointPatterns.js;
  } else if (/\.py$/i.test(filePath)) {
    languagePatterns = endpointPatterns.py;
  }
  
  // Look for rate limiting tools/libraries
  const hasRateLimiting = lines.some(line => 
    /rate\s*limit|ratelimit|throttle|limiter|express-rate-limit|helmet|redis-rate-limiter|bottleneck|limiter\..*\.|throttle\..*\.|RateLimitExceeded/i.test(line)
  );
  
  if (!hasRateLimiting) {
    // Find endpoint definitions without rate limiting
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      
      for (const { pattern } of languagePatterns) {
        if (pattern.test(line)) {
          // Check surrounding context (5 lines before and after) for rate limiting code
          const contextStart = Math.max(0, i - 5);
          const contextEnd = Math.min(lines.length - 1, i + 5);
          const context = lines.slice(contextStart, contextEnd + 1);
          
          // If no rate limiting found in context, report vulnerability
          if (!context.some(contextLine => 
            /rate\s*limit|ratelimit|throttle|limiter|\.limit\(|RateLimit/i.test(contextLine)
          )) {
            const vulnerableCode = context.join('\n');
            const endpoint = line.trim();
            
            vulnerabilities.push({
              repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
              type: "DoS: Missing Rate Limiting",
              severity: "moderate",
              path: filePath,
              lineStart: contextStart + 1,
              lineEnd: contextEnd + 1,
              vulnerableCode,
              remediation: getRateLimitingRemediation(filePath),
              description: `API endpoint "${endpoint}" lacks rate limiting protection. Without rate limiting, attackers can overwhelm your service with a high volume of requests, causing denial of service for legitimate users. Implement rate limiting to restrict the number of requests a client can make in a given time period.`,
              references: "OWASP: Denial of Service Cheat Sheet\nCWE-770: Allocation of Resources Without Limits or Throttling\nMITRE ATT&CK: T1498 - Network Denial of Service",
              status: "open"
            });
            
            break;
          }
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect resource exhaustion issues with AI analysis
 */
async function detectResourceExhaustionWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectResourceExhaustionIssues(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for resource exhaustion vulnerabilities including unbounded data structures, memory allocations, or file operations that could lead to Denial of Service'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getResourceExhaustionRemediation(filePath, vulnerability.description),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for DoS resource exhaustion detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of resource exhaustion issues (fallback method)
 */
function detectResourceExhaustionIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for unbounded resource allocation
  const resourcePatterns = [
    {
      pattern: /\.upload\s*\(/i,
      description: "Unrestricted file upload without size limits",
      checkFunc: (code: string) => !/(maxSize|maxFileSize|fileSize|size\.max|limit.*size)/i.test(code)
    },
    {
      pattern: /new\s+(Array|Map|Set|Object)\s*\(/i,
      description: "Potentially unbounded data structure creation",
      checkFunc: (code: string, line: string) => 
        /\(.*user.*input.*\)|\(.*req\..*\)|\(.*request.*\)/i.test(line) && 
        !/(length|size)(Check|Validation|Limit|Max)/i.test(code)
    },
    {
      pattern: /body-parser|express.json\(\)|express.urlencoded/i,
      description: "JSON/URL parser without request size limits",
      checkFunc: (code: string) => !/limit\s*:|\{.*limit|maxBodyLength|maxContentLength/i.test(code)
    },
    {
      pattern: /createReadStream|createWriteStream|fs\.(read|write)/i,
      description: "Unbounded file operations without proper limitations",
      checkFunc: (code: string) => !/(highWaterMark|bufferSize|chunkSize|maxBuffer)/i.test(code)
    },
    {
      pattern: /(\.query\(|\.exec\(|\.find\()/i,
      description: "Database query without result limiting",
      checkFunc: (code: string) => !/(\.limit\(|rowLimit|maxRows|LIMIT\s+\d+|\.take\()/i.test(code)
    }
  ];
  
  // Check for resource exhaustion vulnerabilities
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of resourcePatterns) {
      if (pattern.test(line)) {
        // Check surrounding context for mitigations
        const contextStart = Math.max(0, i - 5);
        const contextEnd = Math.min(lines.length - 1, i + 5);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode, line)) {
          vulnerabilities.push({
            repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
            type: "DoS: Resource Exhaustion",
            severity: "critical",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getResourceExhaustionRemediation(filePath, description),
            description: `${description}. This code allows unbounded resource allocation, which can be exploited in DoS attacks. Attackers can send requests that consume excessive memory, disk space, or processing time, potentially exhausting system resources and causing service degradation or outages.`,
            references: "OWASP: Denial of Service Cheat Sheet\nCWE-400: Uncontrolled Resource Consumption\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect infinite loop vulnerabilities with AI analysis
 */
async function detectInfiniteLoopVulnerabilitiesWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectInfiniteLoopVulnerabilities(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for infinite loop vulnerabilities that could lead to CPU exhaustion and Denial of Service'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getInfiniteLoopRemediation(filePath),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for infinite loop detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of infinite loop vulnerabilities (fallback method)
 */
function detectInfiniteLoopVulnerabilities(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential infinite loops
  const infiniteLoopPatterns = [
    {
      pattern: /while\s*\(\s*true\s*\)/i,
      description: "Infinite loop with no explicit break condition",
      checkFunc: (code: string) => !/(break|return|throw|process\.exit)/i.test(code)
    },
    {
      pattern: /for\s*\(\s*;{0,1}\s*;\s*\)/i,
      description: "Infinite for loop with no terminating condition",
      checkFunc: (code: string) => !/(break|return|throw|process\.exit)/i.test(code)
    },
    {
      pattern: /while\s*\(\s*[a-zA-Z0-9_]+\s*\)/i,
      description: "While loop with a variable condition but no apparent modification",
      checkFunc: (code: string, varName: string) => {
        const variable = varName.match(/while\s*\(\s*([a-zA-Z0-9_]+)\s*\)/i)?.[1];
        if (!variable) return false;
        const variableChangeRegex = new RegExp(`${variable}\\s*=|${variable}\\+\\+|\\+\\+${variable}|${variable}\\-\\-|\\-\\-${variable}`, 'i');
        return !variableChangeRegex.test(code) && !/(break|return|throw|process\.exit)/i.test(code);
      }
    },
    {
      pattern: /do\s*\{/i,
      description: "Do-while loop with potentially infinite execution",
      checkFunc: (code: string) => {
        const hasWhileCondition = /}\s*while\s*\(/i.test(code);
        if (!hasWhileCondition) return false;
        return !/(break|return|throw|process\.exit)/i.test(code);
      }
    },
    {
      pattern: /recursion|recursive/i,
      description: "Recursive function without clear base case",
      checkFunc: (code: string) => {
        // This is a simplified check - actual recursive analysis would be more complex
        const hasRecursiveCall = /function\s+([a-zA-Z0-9_]+).*\1\s*\(/i.test(code);
        const hasBaseCase = /if\s*\(.*\)\s*\{.*(return|break)/i.test(code);
        return hasRecursiveCall && !hasBaseCase;
      }
    }
  ];
  
  // Check for infinite loop vulnerabilities
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of infiniteLoopPatterns) {
      if (pattern.test(line)) {
        // For loop analysis, we need to look at the loop body
        const contextStart = Math.max(0, i - 2);
        
        // Find the end of the loop block
        let contextEnd = i;
        let openBraces = 0;
        let foundOpenBrace = false;
        
        for (let j = i; j < Math.min(i + 30, lines.length); j++) {
          if (!foundOpenBrace && /\{/.test(lines[j])) {
            foundOpenBrace = true;
          }
          
          if (foundOpenBrace) {
            openBraces += (lines[j].match(/\{/g) || []).length;
            openBraces -= (lines[j].match(/\}/g) || []).length;
            
            if (openBraces <= 0) {
              contextEnd = j;
              break;
            }
          }
          
          // If we don't find matching braces, use a reasonable limit
          if (j === i + 29) {
            contextEnd = j;
          }
        }
        
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode, line)) {
          vulnerabilities.push({
            repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
            type: "DoS: Potential Infinite Loop",
            severity: "critical",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getInfiniteLoopRemediation(filePath),
            description: `${description}. This code could enter an infinite loop, causing CPU exhaustion and service unavailability. Attackers could trigger this condition with carefully crafted inputs, resulting in a denial of service.`,
            references: "OWASP: Denial of Service Cheat Sheet\nCWE-835: Loop with Unreachable Exit Condition ('Infinite Loop')\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect ReDoS (Regular Expression Denial of Service) vulnerabilities with AI analysis
 */
async function detectRegexDoSVulnerabilitiesWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectRegexDoSVulnerabilities(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for Regular Expression Denial of Service (ReDoS) vulnerabilities with catastrophic backtracking that could lead to CPU exhaustion'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getRegexDoSRemediation(filePath),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for ReDoS detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of ReDoS vulnerabilities (fallback method)
 */
function detectRegexDoSVulnerabilities(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting vulnerable regex patterns (catastrophic backtracking)
  const vulnerableRegexPatterns = [
    {
      pattern: /\/(\.\*){2,}\/|\/(\.\+){2,}\/|\/\\w\*(\.\*|\.\+)\\w\*\//,
      description: "Vulnerable regex with nested repetition"
    },
    {
      pattern: /\/\[.\]\*\[.\]\*\//,
      description: "Vulnerable regex with multiple wildcards"
    },
    {
      pattern: /\/\(\.\*\)\?\(\.\*\)\//,
      description: "Vulnerable regex with multiple capturing groups and quantifiers"
    },
    {
      pattern: /\/(\\w\*\|\\d\*\|\\s\*){2,}\//,
      description: "Vulnerable regex with alternation and repetition"
    },
    {
      pattern: /\/\(\.\*\){2,}\//,
      description: "Vulnerable regex with repeated capturing groups"
    },
    {
      pattern: /new\s+RegExp\s*\(\s*(['"`].*\*\*.*['"`]|['"`].*\*\+.*['"`]|['"`].*\+\*.*['"`])/,
      description: "Dynamically created regex with potential exponential backtracking"
    }
  ];
  
  // Check if the file contains regex operations that might be user-controlled
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    // Check for regex declarations or usage
    const hasRegex = /\/[^\/]+\/[gimuy]*|new\s+RegExp|\.match\(|\.test\(|\.replace\(|\.search\(|\.split\(/i.test(line);
    
    if (hasRegex) {
      for (const { pattern, description } of vulnerableRegexPatterns) {
        if (pattern.test(line)) {
          // Check if the regex is used with user input
          const contextStart = Math.max(0, i - 5);
          const contextEnd = Math.min(lines.length - 1, i + 5);
          const context = lines.slice(contextStart, contextEnd + 1);
          const contextCode = context.join('\n');
          
          // Check if there's user input involved
          const hasUserInput = /req\.|request\.|body\.|query\.|params\.|input|user/i.test(contextCode);
          
          if (hasUserInput) {
            vulnerabilities.push({
              repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
              type: "DoS: Regex Denial of Service (ReDoS)",
              severity: "critical",
              path: filePath,
              lineStart: contextStart + 1,
              lineEnd: contextEnd + 1,
              vulnerableCode: contextCode,
              remediation: getRegexDoSRemediation(filePath),
              description: `${description}. This regular expression can cause catastrophic backtracking when processing certain inputs, leading to CPU exhaustion and service unavailability. Attackers can craft inputs that cause exponential evaluation time, resulting in a denial of service attack.`,
              references: "OWASP: Regular Expression Denial of Service - ReDoS\nCWE-1333: Inefficient Regular Expression Complexity\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
              status: "open"
            });
          }
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect missing timeouts in network operations with AI analysis
 */
async function detectMissingTimeoutsWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectMissingTimeouts(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for missing timeout configurations in network/database operations that could lead to connection pool exhaustion and Denial of Service'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getTimeoutRemediation(filePath, vulnerability.description),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for missing timeout detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of missing timeouts in network operations (fallback method)
 */
function detectMissingTimeouts(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for network operations that should have timeouts
  const networkOperationPatterns = [
    {
      pattern: /https?\.get\(|https?\.request\(|axios\.get\(|axios\.post\(|fetch\(|got\(|superagent\.|request\(|\.ajax\(/i,
      description: "HTTP request without timeout",
      checkFunc: (code: string) => !/(timeout|connectionTimeout|connectTimeout|socketTimeout)/i.test(code)
    },
    {
      pattern: /new\s+Socket\(|createConnection\(|connect\(|createServer\(/i,
      description: "Socket connection without timeout",
      checkFunc: (code: string) => !/(timeout|connectionTimeout|connectTimeout|socketTimeout)/i.test(code)
    },
    {
      pattern: /redis\.|createClient\(|mongoDB\.|mongoose\.|sequelize\.|knex\.|pg\.|mysql\.|sqlite3\./i,
      description: "Database connection without timeout",
      checkFunc: (code: string) => !/(timeout|connectionTimeout|connectTimeout|queryTimeout)/i.test(code)
    }
  ];
  
  // Check for missing timeouts in network operations
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of networkOperationPatterns) {
      if (pattern.test(line)) {
        const contextStart = Math.max(0, i - 5);
        const contextEnd = Math.min(lines.length - 1, i + 5);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode)) {
          vulnerabilities.push({
            repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
            type: "DoS: Missing Operation Timeout",
            severity: "moderate",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getTimeoutRemediation(filePath, description),
            description: `${description}. Operations without timeouts can hang indefinitely when services are unresponsive, potentially exhausting connection pools and causing denial of service. An attacker could trigger a slow response from external dependencies to cause connection resource exhaustion.`,
            references: "OWASP: Connection Timeout\nCWE-400: Uncontrolled Resource Consumption\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect memory leak vulnerabilities with AI analysis
 */
async function detectMemoryLeakVulnerabilitiesWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectMemoryLeakVulnerabilities(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for memory leak vulnerabilities related to unbounded caches, event listeners, or timer issues that could lead to memory exhaustion and Denial of Service'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getMemoryLeakRemediation(filePath, vulnerability.description),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for memory leak detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of memory leak vulnerabilities (fallback method)
 */
function detectMemoryLeakVulnerabilities(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting potential memory leaks
  const memoryLeakPatterns = [
    {
      pattern: /cache\.set\(|\.cache\[|cacheStorage|memoryCache|new\s+Map\(|new\s+Set\(/i,
      description: "Unbounded cache growth without eviction policy",
      checkFunc: (code: string) => 
        !/(maxSize|evict|prune|clear|delete|remove|limit|size|ttl|expir|maxAge|cleanup)/i.test(code) &&
        !/cache\.length\s*</.test(code)
    },
    {
      pattern: /on\s*\(|\.addListener\(|addEventListener\(/i,
      description: "Event listener without corresponding removal",
      checkFunc: (code: string) => 
        !/(off\(|removeListener\(|removeEventListener\(|removeAllListeners\(|once\()/i.test(code)
    },
    {
      pattern: /setInterval\(/i,
      description: "Interval timer without cleanup",
      checkFunc: (code: string) => !/(clearInterval\()/i.test(code)
    },
    {
      pattern: /closure|= function\s*\(/i,
      description: "Potential closure-based memory leak",
      checkFunc: (code: string) => {
        // Complex heuristic - look for closures that capture large objects
        return /new\s+(Array|Object|Map|Set)/i.test(code) && 
               !/(null|undefined|delete)/i.test(code);
      }
    }
  ];
  
  // Check for memory leak vulnerabilities
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of memoryLeakPatterns) {
      if (pattern.test(line)) {
        // We need a larger context for memory leak detection
        const contextStart = Math.max(0, i - 10);
        const contextEnd = Math.min(lines.length - 1, i + 10);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode)) {
          vulnerabilities.push({
            repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
            type: "DoS: Memory Leak",
            severity: "moderate",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getMemoryLeakRemediation(filePath, description),
            description: `${description}. This code may cause memory leaks under load, gradually consuming system memory until service becomes unresponsive. Attackers can exploit this by repeatedly triggering the leaking operation, causing eventual out-of-memory errors and application crashes.`,
            references: "OWASP: Denial of Service Prevention Cheat Sheet\nCWE-401: Missing Release of Memory after Effective Lifetime\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Detect missing input validation issues with AI analysis
 */
async function detectInputValidationIssuesWithAI(lines: string[], filePath: string, content: string): Promise<InsertVulnerability[]> {
  const patternVulnerabilities = detectInputValidationIssues(lines, filePath);
  const enhancedVulnerabilities: InsertVulnerability[] = [];
  
  for (const vulnerability of patternVulnerabilities) {
    try {
      // Use AI to analyze and provide remediation
      const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
        vulnerability.vulnerableCode,
        filePath,
        'dos',
        'Analyzing for missing input validation that could lead to processing large or malformed data causing Denial of Service'
      );
      
      if (aiAnalysis.isVulnerable) {
        enhancedVulnerabilities.push({
          ...vulnerability,
          remediation: aiAnalysis.remediation || getInputValidationRemediation(filePath),
          description: aiAnalysis.explanation || vulnerability.description
        });
      }
    } catch (error) {
      console.error("AI analysis failed for input validation detection:", error);
      enhancedVulnerabilities.push(vulnerability);
    }
  }
  
  return enhancedVulnerabilities;
}

/**
 * Pattern-based detection of missing input validation issues (fallback method)
 */
function detectInputValidationIssues(lines: string[], filePath: string): InsertVulnerability[] {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Patterns for detecting missing input validation for user-controlled values
  const inputPatterns = [
    {
      pattern: /req\.body|req\.query|req\.params|request\.get\(|request\.post\(|request\.json\(|req\[['"](.*?)['"]\]|req\.(.*?)(?=\s|=|\))/i,
      description: "User input without proper validation",
      checkFunc: (code: string) => 
        !/(validate|validator|sanitize|check|joi\.|yup\.|z\.|assert|schema|typeof|instanceof|isNaN|isArray|isString|isNumber|parseFloat|parseInt|\\d+)/i.test(code)
    },
    {
      pattern: /JSON\.parse\(/i,
      description: "JSON parsing without schema validation",
      checkFunc: (code: string) => 
        !/(try|catch|schema|validate|validator|joi\.|yup\.|z\.|jsonschema|ajv)/i.test(code)
    },
    {
      pattern: /\.find\(|\.findOne\(|\.findById\(|\.findAll\(|\.where\(/i,
      description: "Database query with unchecked parameters",
      checkFunc: (code: string, line: string) => {
        // Look for user input being directly passed to queries
        return (
          /req\.|request\.|body\.|query\.|params\.|input|user/i.test(code) &&
          !/(validate|validator|sanitize|check|typeof|instanceof|isNaN|isArray|isString|Number|parseInt|parseFloat)/i.test(code)
        );
      }
    }
  ];
  
  // Check for input validation issues
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const { pattern, description, checkFunc } of inputPatterns) {
      if (pattern.test(line)) {
        const contextStart = Math.max(0, i - 5);
        const contextEnd = Math.min(lines.length - 1, i + 5);
        const context = lines.slice(contextStart, contextEnd + 1);
        const contextCode = context.join('\n');
        
        if (checkFunc(contextCode, line)) {
          vulnerabilities.push({
            repositoryId: 0, // Placeholder, will be set by GitHubAnalyzer
            type: "DoS: Missing Input Validation",
            severity: "moderate",
            path: filePath,
            lineStart: contextStart + 1,
            lineEnd: contextEnd + 1,
            vulnerableCode: contextCode,
            remediation: getInputValidationRemediation(filePath),
            description: `${description}. Without proper input validation, attackers can send unexpected data types, extremely large payloads, or maliciously crafted inputs that cause excessive resource consumption during processing, leading to denial of service.`,
            references: "OWASP: Input Validation Cheat Sheet\nCWE-20: Improper Input Validation\nMITRE ATT&CK: T1499 - Endpoint Denial of Service",
            status: "open"
          });
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Get rate limiting remediation based on framework/language
 */
function getRateLimitingRemediation(filePath: string): string {
  // Detect language/framework based on file extension
  if (/\.(js|ts)$/i.test(filePath)) {
    // Node.js
    return `Implement rate limiting to protect against DoS attacks:

\`\`\`javascript
// Express.js rate limiting example
const rateLimit = require('express-rate-limit');

// Basic rate limiting for all routes
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  standardHeaders: true, // Return rate limit info in the 'RateLimit-*' headers
  legacyHeaders: false, // Disable the 'X-RateLimit-*' headers
  // Use a specialized store for distributed environments:
  // store: new RedisStore({ ... })
});

// Apply the rate limiting middleware to API routes
app.use('/api', apiLimiter);

// More restrictive rate limit for authentication endpoints
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // limit each IP to 5 login attempts per windowMs
  message: 'Too many login attempts, please try again after 15 minutes'
});
app.use('/api/auth', authLimiter);

// For specific routes that might be resource-intensive
const searchLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10, // limit each IP to 10 requests per minute
});
app.use('/api/search', searchLimiter);
\`\`\`

Additional DoS protection strategies:
1. Implement global rate limiting at the API gateway or load balancer level
2. Use client IP-based rate limiting combined with token bucket algorithms
3. Add increasing timeouts or exponential backoff for repeated requests
4. Consider more sophisticated rate limiting based on user authentication
5. Monitor traffic patterns and implement automatic blocking for suspicious activity`;
  } else if (/\.py$/i.test(filePath)) {
    // Python
    return `Implement rate limiting to protect against DoS attacks:

\`\`\`python
# Flask rate limiting example
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",  # Use redis:// or memcached:// in production
)

# Rate limit applied to specific endpoint
@app.route("/api/resource")
@limiter.limit("10 per minute")
def get_resource():
    return {"data": "some resource"}

# More restrictive limit for authentication
@app.route("/api/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    # Login logic
    return {"status": "success"}

# Django example using django-ratelimit
from django.http import HttpResponse
from ratelimit.decorators import ratelimit

# Rate limit the view to 5 requests per minute, keyed by IP
@ratelimit(key='ip', rate='5/m', method='ALL', block=True)
def my_view(request):
    return HttpResponse('Hello world')

# Different rates for different methods
@ratelimit(key='ip', rate='5/m', method='GET', block=True)
@ratelimit(key='ip', rate='1/m', method='POST', block=True)
def my_view(request):
    return HttpResponse('Hello world')
\`\`\`

Additional DoS protection strategies:
1. Use a CDN or API gateway with built-in DoS protection
2. Implement token bucket algorithms for more sophisticated rate control
3. Add progressive delays for clients that make too many requests
4. Consider user-based rate limiting for authenticated endpoints
5. Set up monitoring and alerting for traffic spikes that might indicate an attack`;
  } else {
    // Generic
    return `Implement rate limiting to protect against DoS attacks:

\`\`\`
// General rate limiting pseudocode
function isRateLimited(clientId, endpoint) {
  // Get current timestamp
  const now = getCurrentTimestamp();
  
  // Get the time window (e.g., 1 minute, 1 hour)
  const windowMs = getWindowForEndpoint(endpoint);
  
  // Get max requests allowed in the window
  const maxRequests = getMaxRequestsForEndpoint(endpoint);
  
  // Get client's request history
  const clientRequests = getClientRequests(clientId, endpoint, now - windowMs);
  
  // Count requests in the current time window
  if (clientRequests.length >= maxRequests) {
    // Too many requests, client is rate limited
    return true;
  }
  
  // Record this request
  recordRequest(clientId, endpoint, now);
  
  // Client is not rate limited
  return false;
}

// Usage in an API endpoint
function handleRequest(request, response) {
  const clientId = getClientIdentifier(request); // Usually IP address
  
  if (isRateLimited(clientId, request.path)) {
    // Return rate limit exceeded response (HTTP 429)
    response.status = 429;
    response.headers["Retry-After"] = getRetryAfterSeconds();
    response.send("Rate limit exceeded. Please try again later.");
    return;
  }
  
  // Process the request normally
  processRequest(request, response);
}
\`\`\`

Rate limiting implementation options:
1. Use built-in rate limiting middleware for your framework
2. Use a specialized rate limiting library
3. Implement token bucket or leaky bucket algorithms
4. Use Redis or a similar in-memory data store for distributed rate limiting
5. Consider implementing rate limiting at multiple levels (API gateway, web server, application code)

Best practices:
1. Use different limits for different endpoints based on their resource requirements
2. Apply stricter limits to authentication endpoints to prevent brute force attacks
3. Include appropriate headers (Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining)
4. Implement graduated response (warn before blocking)
5. Monitor and adjust rate limits based on actual usage patterns`;
  }
}

/**
 * Get resource exhaustion remediation
 */
function getResourceExhaustionRemediation(filePath: string, issueType: string): string {
  if (issueType.includes("upload")) {
    return `Implement file upload limits to prevent resource exhaustion:

\`\`\`javascript
// Express.js file upload limits example
const express = require('express');
const multer = require('multer');
const app = express();

// Configure multer with size limits
const upload = multer({
  limits: {
    fileSize: 5 * 1024 * 1024, // 5 MB limit
    files: 5 // Maximum 5 files per upload
  },
  // Optional: define storage strategy
  storage: multer.diskStorage({
    destination: function (req, file, cb) {
      cb(null, './uploads');
    },
    filename: function (req, file, cb) {
      cb(null, Date.now() + '-' + file.originalname);
    }
  })
});

// Apply to specific routes
app.post('/upload', upload.single('file'), (req, res) => {
  // File is available as req.file
  res.send('File uploaded successfully');
});

// Error handling for file size limits
app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).send({ error: 'File too large' });
    }
  }
  next(err);
});
\`\`\`

Best practices for file uploads:
1. Always set maximum file size limits
2. Limit the number of files that can be uploaded simultaneously
3. Validate file types and only accept expected formats
4. Scan uploaded files for malware
5. Store files in a separate domain/server if possible
6. Consider asynchronous processing for large files`;
  } else if (issueType.includes("JSON") || issueType.includes("body-parser")) {
    return `Implement request body size limits to prevent resource exhaustion:

\`\`\`javascript
// Express.js body size limits
const express = require('express');
const app = express();

// Limit JSON body size
app.use(express.json({ 
  limit: '1mb' // Limit JSON payloads to 1MB
}));

// Limit URL-encoded body size
app.use(express.urlencoded({ 
  extended: true, 
  limit: '1mb' // Limit form submissions to 1MB
}));

// If using body-parser directly
const bodyParser = require('body-parser');
app.use(bodyParser.json({ 
  limit: '1mb',
  // Additional safeguards
  parameterLimit: 1000, // Limit number of parameters
  strict: true // Strict JSON parsing
}));

// Error handling for payload too large
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') {
    return res.status(413).send({ error: 'Request entity too large' });
  }
  next(err);
});
\`\`\`

Best practices for request bodies:
1. Always set appropriate size limits based on expected payload sizes
2. Add limits to all parsers (JSON, URL-encoded, text, raw)
3. Implement custom error handling for limit exceeded cases
4. Consider different limits for different endpoints based on requirements
5. Validate request body structure and content before processing`;
  } else if (issueType.includes("database")) {
    return `Implement database query limits to prevent resource exhaustion:

\`\`\`javascript
// Limiting database query results
async function getPaginatedResults(page = 1, pageSize = 20) {
  // Validate and sanitize inputs
  const validatedPage = Math.max(1, parseInt(page));
  const validatedPageSize = Math.min(100, Math.max(1, parseInt(pageSize))); // Max 100 items per page
  
  const offset = (validatedPage - 1) * validatedPageSize;
  
  // SQL query with LIMIT and OFFSET
  const query = "SELECT * FROM items WHERE status = 'active' ORDER BY created_at DESC LIMIT ? OFFSET ?";
  const params = [validatedPageSize, offset];
  
  // Execute with timeout for long-running queries
  const results = await Promise.race([
    db.query(query, params),
    new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Query timeout')), 5000)
    )
  ]);
  
  // Get total count for pagination metadata
  const countQuery = "SELECT COUNT(*) as total FROM items WHERE status = 'active'";
  const countResult = await db.query(countQuery);
  
  return {
    items: results,
    pagination: {
      page: validatedPage,
      pageSize: validatedPageSize,
      totalItems: countResult[0].total,
      totalPages: Math.ceil(countResult[0].total / validatedPageSize)
    }
  };
}

// ORM example (Sequelize)
async function getUsers(page = 1, pageSize = 20) {
  // Validate and apply limits
  const validatedPageSize = Math.min(100, Math.max(1, parseInt(pageSize)));
  const validatedPage = Math.max(1, parseInt(page));
  
  const users = await User.findAndCountAll({
    limit: validatedPageSize,
    offset: (validatedPage - 1) * validatedPageSize,
    order: [['createdAt', 'DESC']],
    // Optional timeout
    ...(process.env.NODE_ENV === 'production' ? { timeout: 5000 } : {})
  });
  
  return {
    items: users.rows,
    pagination: {
      page: validatedPage,
      pageSize: validatedPageSize,
      totalItems: users.count,
      totalPages: Math.ceil(users.count / validatedPageSize)
    }
  };
}
\`\`\`

Best practices for database queries:
1. Always implement pagination with reasonable page size limits
2. Set query timeouts to prevent long-running queries
3. Use indexes to optimize query performance
4. Implement caching for frequently accessed data
5. Apply rate limiting to endpoints that trigger database queries
6. Monitor query performance and optimize slow queries`;
  } else {
    return `Implement resource limits to prevent exhaustion attacks:

\`\`\`javascript
// General resource limiting techniques

// 1. Set timeouts for operations
const timeoutPromise = (promise, timeoutMs) => {
  return Promise.race([
    promise,
    new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Operation timed out')), timeoutMs)
    )
  ]);
};

// Example: API call with timeout
async function fetchWithTimeout(url, options = {}, timeoutMs = 5000) {
  return timeoutPromise(fetch(url, options), timeoutMs);
}

// 2. Implement resource pools with limits
const genericPool = require('generic-pool');

const dbConnectionFactory = {
  create: async () => {
    return await createDatabaseConnection();
  },
  destroy: async (client) => {
    await client.close();
  }
};

const dbPool = genericPool.createPool(dbConnectionFactory, {
  max: 10, // Maximum connections in pool
  min: 2, // Minimum connections in pool
  acquireTimeoutMillis: 5000, // Time to wait for resource before timeout
  idleTimeoutMillis: 30000, // Time resource can be idle before being removed
  evictionRunIntervalMillis: 15000 // How often to check for idle resources
});

// Use the pool
async function queryDatabase(query, params) {
  let client;
  try {
    client = await dbPool.acquire();
    return await client.query(query, params);
  } finally {
    if (client) {
      await dbPool.release(client);
    }
  }
}

// 3. Buffer and batch processing for large data sets
async function processBulkData(items) {
  // Split large arrays into chunks
  const chunkSize = 100;
  for (let i = 0; i < items.length; i += chunkSize) {
    const chunk = items.slice(i, i + chunkSize);
    await processChunk(chunk);
    
    // Optional: Add delay between chunks to prevent CPU hogging
    if (i + chunkSize < items.length) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }
}
\`\`\`

General best practices for resource management:
1. Always set explicit limits on resource allocation (memory, CPU, time)
2. Implement timeouts for all operations, especially I/O bound ones
3. Use resource pools with appropriate sizing
4. Process large datasets in chunks or streams
5. Implement circuit breakers for dependencies that might fail
6. Monitor resource usage and implement automatic scaling
7. Use bounded queues for asynchronous processing`;
  }
}

/**
 * Get infinite loop remediation
 */
function getInfiniteLoopRemediation(filePath: string): string {
  return `Prevent infinite loops by implementing proper termination conditions:

\`\`\`javascript
// VULNERABLE CODE: Loop with no clear termination condition
function processData(data) {
  let i = 0;
  while (true) {  // Dangerous infinite loop
    // Process data
    if (someCondition) break;
    i++;
  }
}

// SECURE CODE: Loop with explicit iteration limit
function processData(data) {
  const MAX_ITERATIONS = 10000; // Set a reasonable upper bound
  let i = 0;
  
  while (i < MAX_ITERATIONS) {
    // Process data
    if (someCondition) break;
    i++;
  }
  
  // Log or throw exception if max iterations reached
  if (i >= MAX_ITERATIONS) {
    console.error('Maximum iteration limit reached, possible infinite loop');
    throw new Error('Operation exceeded maximum allowed iterations');
  }
}

// SECURE CODE: Loop with timeout safeguard
async function processDataWithTimeout(data) {
  return Promise.race([
    processData(data),
    new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Operation timed out')), 5000)
    )
  ]);
}

// SECURE CODE: Proper exit condition in recursive function
function recursiveProcess(data, depth = 0) {
  // Base case: explicit termination condition
  if (depth > 100) {
    throw new Error('Maximum recursion depth exceeded');
  }
  
  if (!data || data.length === 0) {
    return; // Base case: termination condition
  }
  
  // Process current element
  processElement(data[0]);
  
  // Recursive call with explicit progress toward termination
  recursiveProcess(data.slice(1), depth + 1);
}
\`\`\`

Best practices for preventing infinite loops:
1. Always include explicit termination conditions in loops
2. Set maximum iteration limits as a failsafe
3. Implement timeouts for loop-heavy operations
4. For recursive functions, ensure a proper base case and progress toward it
5. Use loop invariants to verify progress toward termination
6. Consider using higher-order functions (map, filter, reduce) instead of raw loops
7. Validate user inputs that might influence loop behavior
8. Add logging and alerting for operations that take longer than expected`;
}

/**
 * Get regex DoS remediation
 */
function getRegexDoSRemediation(filePath: string): string {
  return `Prevent Regular Expression Denial of Service (ReDoS) attacks:

\`\`\`javascript
// VULNERABLE REGEX PATTERNS
const vulnerablePattern1 = /^(a+)+$/;  // Nested quantifiers (a+)+
const vulnerablePattern2 = /^([a-zA-Z]+)*$/;  // Group with * quantifier
const vulnerablePattern3 = /^(a|aa)+$/;  // Alternation with quantifier
const vulnerablePattern4 = /^(.*a){2,}$/;  // Repeated capturing group with wildcard

// SECURE ALTERNATIVES
// 1. Avoid nested quantifiers and backtracking
const safePattern1 = /^[a]+$/;  // Instead of (a+)+

// 2. Set explicit limits on repetition
const safePattern2 = /^([a-zA-Z]{1,1000})$/;  // Instead of ([a-zA-Z]+)*

// 3. Use non-backtracking alternatives when possible
const safePattern3 = /^[a]{1,1000}$/;  // Instead of (a|aa)+

// 4. Use validation instead of complex regex
function validateInput(input) {
  if (input.length > 1000) {  // Set a reasonable limit
    return false;
  }
  
  // Perform simpler validations
  return /^[a-zA-Z]+$/.test(input);
}

// 5. Implement timeout for regex operations
function safeRegexTest(pattern, input, timeoutMs = 1000) {
  // Create a worker to execute the regex in isolation
  const worker = new Worker(\`
    self.onmessage = function(e) {
      const result = e.data.pattern.test(e.data.input);
      self.postMessage(result);
    }
  \`);
  
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      worker.terminate();
      reject(new Error('Regex execution timed out'));
    }, timeoutMs);
    
    worker.onmessage = (e) => {
      clearTimeout(timeout);
      resolve(e.data);
      worker.terminate();
    };
    
    worker.postMessage({ pattern, input });
  });
}

// Usage
try {
  const isValid = await safeRegexTest(/^(a+)+$/, userInput, 500);
  // Process result
} catch (error) {
  // Handle timeout or other errors
  console.error('Regex validation error:', error);
  return res.status(400).send('Invalid input');
}
\`\`\`

Best practices for preventing ReDoS:
1. Avoid vulnerable regex patterns:
   - Nested quantifiers (e.g., (a+)+)
   - Overlapping sub-expressions with quantifiers (e.g., (a|aa)+)
   - Multiple capturing groups with quantifiers (e.g., (.*a){2,})
   - Greedy quantifiers with alternation (e.g., (a|b|c)*D)

2. Use safer regex alternatives:
   - Replace .* with more specific character classes
   - Add explicit bounds to quantifiers (e.g., {0,100} instead of *)
   - Use atomic groups or possessive quantifiers when available
   - Consider using a regex validator tool to identify vulnerable patterns

3. Implement safeguards:
   - Set timeouts for regex operations
   - Limit input length before applying regex
   - Consider using regex engines with guaranteed runtime performance
   - Break complex patterns into simpler ones
   - Validate input with simple checks before applying complex regex`;
}

/**
 * Get timeout remediation
 */
function getTimeoutRemediation(filePath: string, issueType: string): string {
  if (issueType.includes("HTTP")) {
    return `Implement timeouts for HTTP requests to prevent resource exhaustion:

\`\`\`javascript
// Node.js HTTP request with timeout
const https = require('https');

function fetchWithTimeout(url, options = {}, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, options, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        resolve({ statusCode: res.statusCode, data });
      });
    });
    
    // Set timeout
    req.setTimeout(timeoutMs, () => {
      req.abort();
      reject(new Error(\`Request timeout after \${timeoutMs}ms\`));
    });
    
    req.on('error', (err) => {
      reject(err);
    });
    
    req.end();
  });
}

// Axios with timeout
const axios = require('axios');

async function fetchDataWithAxios(url) {
  try {
    const response = await axios.get(url, {
      timeout: 5000, // 5 seconds
      // Optional: retry config
      maxRedirects: 5,
      maxContentLength: 2000000, // 2MB max response size
      validateStatus: function (status) {
        return status >= 200 && status < 500; // Only reject if not 2xx or 4xx
      }
    });
    return response.data;
  } catch (error) {
    if (error.code === 'ECONNABORTED') {
      console.error('Request timed out');
      // Handle timeout specifically
    }
    throw error;
  }
}

// Fetch API with timeout (browser or Node.js with node-fetch)
async function fetchWithAbortController(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  
  try {
    const response = await fetch(url, {
      signal: controller.signal
    });
    clearTimeout(timeoutId);
    return await response.json();
  } catch (error) {
    clearTimeout(timeoutId);
    if (error.name === 'AbortError') {
      throw new Error(\`Request timed out after \${timeoutMs}ms\`);
    }
    throw error;
  }
}
\`\`\`

Best practices for HTTP request timeouts:
1. Always set explicit timeouts for all external HTTP requests
2. Use different timeout values for different types of requests:
   - Shorter timeouts for user-facing requests (1-5 seconds)
   - Longer timeouts for expected long-running operations
3. Implement retry logic with exponential backoff for transient failures
4. Consider circuit breakers for dependencies that become unresponsive
5. Log timeout occurrences and monitor their frequency
6. Set both connection and response timeouts
7. Have fallback mechanisms when critical services timeout`;
  } else if (issueType.includes("Socket")) {
    return `Implement timeouts for socket connections to prevent resource exhaustion:

\`\`\`javascript
// Node.js socket connection with timeout
const net = require('net');

// Create a socket with timeout
const socket = new net.Socket();

// Set connection timeout
socket.setTimeout(5000); // 5 seconds

// Handle timeout event
socket.on('timeout', () => {
  console.error('Socket connection timed out');
  socket.end();
});

// Connect with error handling
socket.connect(port, host, () => {
  console.log('Connected to server');
});

socket.on('error', (err) => {
  console.error('Socket error:', err);
});

// WebSocket with timeout
const WebSocket = require('ws');

function createWebSocketWithTimeout(url, options = {}, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, options);
    
    // Set connection timeout
    const connectionTimeout = setTimeout(() => {
      if (ws.readyState !== WebSocket.OPEN) {
        ws.terminate();
        reject(new Error(\`WebSocket connection timed out after \${timeoutMs}ms\`));
      }
    }, timeoutMs);
    
    ws.on('open', () => {
      clearTimeout(connectionTimeout);
      
      // Set idle timeout
      ws.pingInterval = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.ping();
        }
      }, 30000);
      
      // Set pong timeout
      ws.on('pong', () => {
        // Reset last pong time
        ws.lastPong = Date.now();
      });
      
      resolve(ws);
    });
    
    ws.on('error', (err) => {
      clearTimeout(connectionTimeout);
      reject(err);
    });
    
    // Periodically check for stale connections
    const heartbeatInterval = setInterval(() => {
      if (ws.lastPong && Date.now() - ws.lastPong > 60000) {
        // No pong received for 60 seconds
        clearInterval(heartbeatInterval);
        clearInterval(ws.pingInterval);
        ws.terminate();
      }
    }, 30000);
    
    ws.on('close', () => {
      clearInterval(heartbeatInterval);
      clearInterval(ws.pingInterval);
    });
  });
}
\`\`\`

Best practices for socket timeouts:
1. Set both connection and idle timeouts
2. Implement heartbeat mechanisms (ping/pong) for long-lived connections
3. Close connections that become unresponsive
4. Limit the maximum number of concurrent connections
5. Implement graceful connection termination
6. Monitor connection states and durations
7. Consider using connection pools with automatic recycling`;
  } else if (issueType.includes("Database")) {
    return `Implement timeouts for database operations to prevent resource exhaustion:

\`\`\`javascript
// Node.js with MySQL connection timeout
const mysql = require('mysql2/promise');

async function createDatabaseConnectionWithTimeout() {
  const connection = await mysql.createConnection({
    host: 'localhost',
    user: 'user',
    password: 'password',
    database: 'mydb',
    // Connection timeouts
    connectTimeout: 10000, // 10 seconds connection timeout
    socketTimeout: 60000,  // 60 seconds socket timeout
    // Query timeout is handled at the query level
  });
  
  return connection;
}

async function queryWithTimeout(connection, sql, params, timeoutMs = 5000) {
  // Create a promise that will be rejected after the timeout
  const timeoutPromise = new Promise((_, reject) => {
    setTimeout(() => reject(new Error('Query timeout')), timeoutMs);
  });
  
  // Race the query against the timeout
  return Promise.race([
    connection.query(sql, params),
    timeoutPromise
  ]);
}

// MongoDB with timeout
const { MongoClient } = require('mongodb');

async function connectToMongoWithTimeout() {
  const client = new MongoClient('mongodb://localhost:27017', {
    connectTimeoutMS: 10000, // 10 seconds connection timeout
    socketTimeoutMS: 60000,  // 60 seconds socket timeout
    serverSelectionTimeoutMS: 5000, // 5 seconds server selection timeout
    maxIdleTimeMS: 30000, // 30 seconds before idle connection is closed
  });
  
  await client.connect();
  return client;
}

async function findWithTimeout(collection, query, options = {}, timeoutMs = 5000) {
  // Set maxTimeMS to limit execution time on the server
  options.maxTimeMS = timeoutMs;
  
  try {
    return await collection.find(query, options).toArray();
  } catch (error) {
    if (error.codeName === 'MaxTimeMSExpired') {
      throw new Error('Query execution time exceeded the limit');
    }
    throw error;
  }
}

// Sequelize ORM with query timeout
const { Sequelize } = require('sequelize');

const sequelize = new Sequelize('database', 'username', 'password', {
  dialect: 'mysql',
  host: 'localhost',
  // Connection pool configuration
  pool: {
    max: 5, // Maximum number of connections
    min: 0, // Minimum number of connections
    acquire: 30000, // Maximum time (ms) to get a connection
    idle: 10000 // Maximum time (ms) a connection can be idle
  },
  // Query options
  dialectOptions: {
    connectTimeout: 10000, // 10 seconds connection timeout
  }
});

async function findUsersWithTimeout(criteria, timeoutMs = 5000) {
  try {
    return await User.findAll({
      where: criteria,
      // Set query timeout
      ...(process.env.NODE_ENV === 'production' ? { lock: { timeout: timeoutMs } } : {})
    });
  } catch (error) {
    // Handle timeout errors
    if (error.name === 'SequelizeConnectionAcquireTimeoutError' || 
        error.name === 'SequelizeConnectionTimedOutError') {
      throw new Error('Database query timed out');
    }
    throw error;
  }
}
\`\`\`

Best practices for database timeouts:
1. Set appropriate timeouts for different operations:
   - Connection establishment (shorter, e.g., 5-10 seconds)
   - Query execution (based on expected complexity, e.g., 5-30 seconds)
   - Socket/idle timeouts (longer for connection pools, e.g., 30-60 seconds)
2. Use connection pooling with appropriate sizing
3. Implement circuit breakers for database connections
4. Set statement timeouts at the database level where supported
5. Always handle timeout errors gracefully
6. Monitor query execution times and optimize slow queries
7. Use transaction timeouts for long-running transactions
8. Consider read replicas for complex reporting queries`;
  } else {
    return `Implement timeouts for operations to prevent resource exhaustion:

\`\`\`javascript
// General timeout pattern for promises
function withTimeout(promise, timeoutMs, errorMessage = 'Operation timed out') {
  let timeoutId;
  
  const timeoutPromise = new Promise((_, reject) => {
    timeoutId = setTimeout(() => {
      reject(new Error(errorMessage));
    }, timeoutMs);
  });
  
  return Promise.race([
    promise,
    timeoutPromise
  ]).finally(() => {
    clearTimeout(timeoutId);
  });
}

// Usage examples

// API calls with timeout
async function fetchData(url) {
  return withTimeout(
    fetch(url).then(res => res.json()),
    5000,
    \`API call to \${url} timed out\`
  );
}

// Database queries with timeout
async function queryDatabase(query, params) {
  return withTimeout(
    db.query(query, params),
    10000,
    'Database query timed out'
  );
}

// Complex computations with timeout
async function performComplexCalculation(data) {
  return withTimeout(
    new Promise(resolve => {
      // Simulate complex calculation
      const result = doExpensiveOperation(data);
      resolve(result);
    }),
    15000,
    'Calculation timed out'
  );
}

// Implementing timeouts for callback-based APIs
function callbackWithTimeout(fn, args, timeoutMs, callback) {
  let timeoutId;
  let completed = false;
  
  // Set timeout
  timeoutId = setTimeout(() => {
    if (!completed) {
      completed = true;
      callback(new Error('Operation timed out'));
    }
  }, timeoutMs);
  
  // Wrap the original callback
  const wrappedCallback = (...callbackArgs) => {
    if (!completed) {
      completed = true;
      clearTimeout(timeoutId);
      callback(null, ...callbackArgs);
    }
  };
  
  // Call the function with the wrapped callback
  fn(...args, wrappedCallback);
}

// Example usage
callbackWithTimeout(
  fs.readFile,
  ['large-file.txt', 'utf8'],
  5000,
  (err, data) => {
    if (err) {
      if (err.message === 'Operation timed out') {
        console.error('File reading timed out');
      } else {
        console.error('Error reading file:', err);
      }
      return;
    }
    console.log('File data:', data);
  }
);
\`\`\`

Best practices for implementing timeouts:
1. Set appropriate timeout values based on:
   - Operation type (I/O, CPU-bound, network)
   - Acceptable user wait time
   - System resource considerations
2. Use different timeout strategies for different contexts:
   - Promise race for async operations
   - AbortController for fetch API
   - Callback wrapping for legacy APIs
   - Specialized timeouts for specific libraries (database, HTTP)
3. Always clean up resources after timeouts:
   - Clear timers
   - Close connections
   - Release locks or semaphores
4. Provide descriptive timeout error messages
5. Consider graduated timeout strategies:
   - Short timeouts for user-facing operations
   - Longer timeouts for background tasks
   - Adjustable timeouts based on system load
6. Monitor timeout occurrences and adjust values based on performance data`;
  }
}

/**
 * Get memory leak remediation
 */
function getMemoryLeakRemediation(filePath: string, issueType: string): string {
  if (issueType.includes("cache")) {
    return `Implement bounded cache with eviction policies to prevent memory leaks:

\`\`\`javascript
// Simple LRU (Least Recently Used) cache implementation
class LRUCache {
  constructor(maxSize = 100) {
    this.maxSize = maxSize;
    this.cache = new Map();
  }
  
  // Get an item from the cache
  get(key) {
    if (!this.cache.has(key)) return undefined;
    
    // Get the value
    const value = this.cache.get(key);
    
    // Refresh the item's position (LRU principle)
    this.cache.delete(key);
    this.cache.set(key, value);
    
    return value;
  }
  
  // Add an item to the cache
  set(key, value) {
    // Remove the oldest item if we're at capacity
    if (this.cache.size >= this.maxSize) {
      const oldestKey = this.cache.keys().next().value;
      this.cache.delete(oldestKey);
    }
    
    // Add the new item
    this.cache.set(key, value);
    return this;
  }
  
  // Remove an item from the cache
  delete(key) {
    return this.cache.delete(key);
  }
  
  // Clear the entire cache
  clear() {
    this.cache.clear();
  }
  
  // Get the current size
  get size() {
    return this.cache.size;
  }
}

// Usage
const pageCache = new LRUCache(1000); // Cache limited to 1000 items

// Store a value
pageCache.set('home', { content: '...' });

// Retrieve a value
const homePage = pageCache.get('home');

// With TTL (time to live) expiration
class TTLCache {
  constructor(maxSize = 100, defaultTTL = 60000) { // Default TTL: 1 minute
    this.maxSize = maxSize;
    this.defaultTTL = defaultTTL;
    this.cache = new Map();
    this.expirations = new Map();
    
    // Periodically clean up expired items
    this.cleanupInterval = setInterval(() => this.removeExpired(), 
      Math.min(30000, defaultTTL)); // Clean up at least every 30 seconds
  }
  
  get(key) {
    // Check if item exists and is not expired
    if (!this.cache.has(key)) return undefined;
    
    const expiration = this.expirations.get(key) || 0;
    if (expiration < Date.now()) {
      // Item has expired
      this.delete(key);
      return undefined;
    }
    
    return this.cache.get(key);
  }
  
  set(key, value, ttl = this.defaultTTL) {
    // If we're at capacity and this is a new key, remove the oldest one
    if (!this.cache.has(key) && this.cache.size >= this.maxSize) {
      const oldestKey = this.cache.keys().next().value;
      this.delete(oldestKey);
    }
    
    // Set the value and its expiration
    const expiration = Date.now() + ttl;
    this.cache.set(key, value);
    this.expirations.set(key, expiration);
    
    return this;
  }
  
  delete(key) {
    this.expirations.delete(key);
    return this.cache.delete(key);
  }
  
  // Remove all expired items
  removeExpired() {
    const now = Date.now();
    for (const [key, expiration] of this.expirations.entries()) {
      if (expiration < now) {
        this.delete(key);
      }
    }
  }
  
  clear() {
    this.cache.clear();
    this.expirations.clear();
  }
  
  // Clean up resources when no longer needed
  destroy() {
    clearInterval(this.cleanupInterval);
    this.clear();
  }
}

// For larger applications, consider using a robust library
// const LRUCache = require('lru-cache');
// 
// const cache = new LRUCache({
//   max: 500, // Maximum items
//   maxSize: 5000000, // Maximum size in arbitrary units
//   sizeCalculation: (value, key) => {
//     // Calculate size of item (e.g., JSON.stringify(value).length)
//     return 1;
//   },
//   ttl: 1000 * 60 * 5, // Time to live: 5 minutes
//   updateAgeOnGet: true, // Reset age when accessed
//   dispose: (value, key) => {
//     // Optional cleanup when items are removed
//   }
// });
\`\`\`

Best practices for caching and preventing memory leaks:
1. Always use bounded caches with:
   - Maximum size limits
   - Eviction policies (LRU, FIFO, TTL)
   - Memory-based size constraints when appropriate
2. Implement proper cleanup:
   - Clear intervals and timeouts when components unmount
   - Release resources when cache entries are removed
   - Set reasonable TTL (time to live) for cached items
3. Consider cache hierarchies for performance:
   - Small, in-memory caches for hot items
   - Larger, shared caches (Redis, Memcached) for distributed systems
4. Monitor cache metrics:
   - Hit/miss ratios
   - Eviction rates
   - Memory consumption
5. Use weak references for caching objects that have external lifecycle management
6. Implement size awareness based on actual memory consumption
7. Consider using established caching libraries like lru-cache, node-cache, or quick-lru`;
  } else if (issueType.includes("listener")) {
    return `Prevent event listener memory leaks by properly removing listeners:

\`\`\`javascript
// VULNERABLE PATTERN - Event listeners without cleanup
function setupListeners() {
  document.addEventListener('click', handleClick);
  window.addEventListener('resize', handleResize);
  element.addEventListener('mousemove', handleMouseMove);
  
  // These listeners are never removed, causing memory leaks
}

// SECURE PATTERN - Event listeners with proper cleanup
class ComponentWithEvents {
  constructor(element) {
    this.element = element;
    
    // Bind methods to preserve 'this' context
    this.handleClick = this.handleClick.bind(this);
    this.handleResize = this.handleResize.bind(this);
    this.handleMouseMove = this.handleMouseMove.bind(this);
    
    // Add listeners
    this.addEventListeners();
  }
  
  addEventListeners() {
    document.addEventListener('click', this.handleClick);
    window.addEventListener('resize', this.handleResize);
    this.element.addEventListener('mousemove', this.handleMouseMove);
  }
  
  // Important: remove all listeners when component is destroyed
  destroy() {
    document.removeEventListener('click', this.handleClick);
    window.addEventListener('resize', this.handleResize);
    this.element.removeEventListener('mousemove', this.handleMouseMove);
  }
  
  handleClick(event) {
    // Handle click event
  }
  
  handleResize(event) {
    // Handle resize event
  }
  
  handleMouseMove(event) {
    // Handle mouse move event
  }
}

// Usage
const component = new ComponentWithEvents(document.getElementById('my-element'));

// When no longer needed:
component.destroy();

// For single-use event listeners, use { once: true } option
element.addEventListener('click', handleOnce, { once: true });

// For Node.js event emitters, track and clean up listeners
function setupEmitterWithCleanup(emitter) {
  // Store all listeners we add for later removal
  const listeners = [];
  
  function addTrackedListener(event, listener) {
    emitter.on(event, listener);
    listeners.push({ event, listener });
  }
  
  function removeAllListeners() {
    listeners.forEach(({ event, listener }) => {
      emitter.removeListener(event, listener);
    });
    listeners.length = 0; // Clear the array
  }
  
  // Add listeners
  addTrackedListener('data', handleData);
  addTrackedListener('error', handleError);
  addTrackedListener('end', handleEnd);
  
  // Return cleanup function
  return removeAllListeners;
}

// Usage
const cleanup = setupEmitterWithCleanup(myEmitter);

// When done
cleanup();

// Alternatively, use the 'once' method for single-use handlers
emitter.once('event', () => {
  console.log('Called only once, then automatically removed');
});
\`\`\`

Best practices for event listener management:
1. Always remove event listeners when they're no longer needed
2. Use the same function reference when adding and removing listeners
3. For single-use listeners, use the { once: true } option or .once() method
4. Implement a cleanup/destroy method for components with listeners
5. In frameworks:
   - React: Clean up in the useEffect return function or componentWillUnmount
   - Vue: Clean up in the beforeUnmount or destroyed lifecycle hook
   - Angular: Use the OnDestroy interface and ngOnDestroy method
6. Debug memory leaks with:
   - Chrome DevTools Memory panel heap snapshots
   - Node.js --inspect and --expose-gc flags
   - Memory profiling tools specific to your environment
7. Consider using weak event listeners or weak references when appropriate
8. Limit the number of listeners on a single event to avoid performance issues`;
  } else if (issueType.includes("Interval")) {
    return `Prevent timer memory leaks by properly clearing intervals:

\`\`\`javascript
// VULNERABLE PATTERN - Interval without cleanup
function startPolling() {
  // This interval will continue running even if the component is destroyed
  setInterval(() => {
    fetchData();
  }, 5000);
}

// SECURE PATTERN - Interval with proper cleanup
class DataPoller {
  constructor(url, interval = 5000) {
    this.url = url;
    this.interval = interval;
    this.intervalId = null;
  }
  
  start() {
    // Store the interval ID for later cleanup
    this.intervalId = setInterval(() => {
      this.fetchData();
    }, this.interval);
    
    return this; // For chaining
  }
  
  stop() {
    if (this.intervalId !== null) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
    
    return this; // For chaining
  }
  
  async fetchData() {
    try {
      const response = await fetch(this.url);
      const data = await response.json();
      // Process data...
    } catch (error) {
      console.error('Error fetching data:', error);
    }
  }
}

// Usage
const poller = new DataPoller('/api/data');
poller.start();

// When no longer needed
poller.stop();

// For React components
function PollingComponent({ url }) {
  useEffect(() => {
    // Start polling when component mounts
    const intervalId = setInterval(() => {
      fetchData(url);
    }, 5000);
    
    // Clean up when component unmounts
    return () => {
      clearInterval(intervalId);
    };
  }, [url]); // Re-run effect if URL changes
  
  return <div>Data is being polled</div>;
}

// For one-time delays that should be cancelable
function delayedOperation() {
  const timeoutId = setTimeout(() => {
    performOperation();
  }, 1000);
  
  // Provide a way to cancel
  return {
    cancel: () => clearTimeout(timeoutId)
  };
}

// Usage
const operation = delayedOperation();

// If needed, cancel the operation
operation.cancel();
\`\`\`

Best practices for timer management:
1. Always store timer IDs when creating intervals or timeouts
2. Clear all timers when they're no longer needed (component unmount, etc.)
3. In class components, clear timers in cleanup methods:
   - Store timer IDs as class properties
   - Clear them in appropriate lifecycle methods (componentWillUnmount, etc.)
4. In functional components with hooks, clear timers in effect cleanup functions
5. Consider implementing a timer registry for complex applications:

Example timer registry implementation:
const timerRegistryExample = `
class TimerRegistry {
  private timers: Set<NodeJS.Timeout>;
  
  constructor() {
    this.timers = new Set();
  }
  
  setTimeout(callback: () => void, delay: number): NodeJS.Timeout {
    const id = setTimeout(() => {
      this.timers.delete(id);
      callback();
    }, delay);
    this.timers.add(id);
    return id;
  }
  
  setInterval(callback: () => void, delay: number): NodeJS.Timeout {
    const id = setInterval(callback, delay);
    this.timers.add(id);
    return id;
  }
  
  clearTimer(id: NodeJS.Timeout): void {
    clearTimeout(id);
    clearInterval(id);
    this.timers.delete(id);
  }
  
  clearAll(): void {
    this.timers.forEach(id => {
      clearTimeout(id);
      clearInterval(id);
    });
    this.timers.clear();
  }
}
`;
6. For long-running apps, consider using timer libraries with additional features:
   - Debouncing and throttling
   - Pause and resume functionality
   - Dynamic interval adjustment`;
  } else {
    return `Prevent memory leaks with proper resource management:

\`\`\`javascript
// VULNERABLE PATTERN - Resource leaked in error case
function processData(data) {
  const resource = acquireExpensiveResource();
  
  // If an error occurs here, the resource is never released
  const result = resource.processData(data);
  
  resource.release();
  return result;
}

// SECURE PATTERN - Resource cleanup with try/finally
function processData(data) {
  const resource = acquireExpensiveResource();
  
  try {
    return resource.processData(data);
  } finally {
    // This ensures the resource is always released, even if an error occurs
    resource.release();
  }
}

// SECURE PATTERN - Auto-closing resources (similar to try-with-resources)
async function processDataWithAutoClose() {
  // Using a disposable pattern
  await using(acquireDisposableResource(), async (resource) => {
    return await resource.processData(data);
  });
}

// Helper function for disposable resources
async function using(resource, callback) {
  try {
    return await callback(resource);
  } finally {
    if (resource && typeof resource.dispose === 'function') {
      await resource.dispose();
    }
  }
}

// For streams and other resources that need explicit cleanup
function processStream(inputStream, outputStream) {
  return new Promise((resolve, reject) => {
    let cleaned = false;
    
    function cleanup() {
      if (!cleaned) {
        cleaned = true;
        inputStream.destroy();
        outputStream.end();
      }
    }
    
    inputStream
      .on('error', (err) => {
        cleanup();
        reject(err);
      })
      .pipe(outputStream)
      .on('error', (err) => {
        cleanup();
        reject(err);
      })
      .on('finish', () => {
        cleanup();
        resolve();
      });
  });
}

// For closures that capture large objects
function createProcessorWithoutLeak() {
  // Read data once and process it
  const largeData = readLargeData();
  const processedSummary = summarizeData(largeData);
  
  // Only capture the summary, not the large data
  return () => {
    return processedSummary;
  };
}

// VULNERABLE: This closure captures the large data
function createLeakyProcessor() {
  const largeData = readLargeData();
  
  // Captures reference to large data
  return () => {
    return processWith(largeData);
  };
}
\`\`\`

General best practices for preventing memory leaks:
1. Implement appropriate cleanup for all resources:
   - Event listeners (removeEventListener)
   - Timers (clearTimeout, clearInterval)
   - Streams (close, destroy)
   - Database connections (close)
   - File handles (close)
   - WebSockets (close)
   - Workers (terminate)

2. Use patterns that ensure cleanup:
   - try/finally blocks to guarantee cleanup
   - Disposable patterns with explicit dispose/close methods
   - Resource management wrappers
   - Reference counting for shared resources

3. Avoid common leak patterns:
   - Circular references between objects
   - Closures that unintentionally capture large objects
   - Event listeners without corresponding removal
   - Growing collections without bounds
   - Object caches without size limits or expiration

4. Use proper data structures:
   - WeakMap and WeakSet for references that shouldn't prevent garbage collection
   - Bounded collections with eviction policies
   - Specialized data structures for specific use cases

5. Implement monitoring and detection:
   - Memory usage tracking
   - Leak detection tools
   - Periodic garbage collection analysis
   - Performance benchmarks for memory consumption`;
  }
}

/**
 * Get input validation remediation
 */
function getInputValidationRemediation(filePath: string): string {
  if (/\.(js|ts)$/i.test(filePath)) {
    // Node.js
    return `Implement robust input validation to prevent DoS attacks:

\`\`\`javascript
// Express.js input validation example with Joi
const express = require('express');
const Joi = require('joi');
const app = express();

app.use(express.json({
  limit: '1mb' // Limit request body size
}));

// Define validation schema
const userSchema = Joi.object({
  username: Joi.string().alphanum().min(3).max(30).required(),
  email: Joi.string().email().required(),
  age: Joi.number().integer().min(18).max(120),
  interests: Joi.array().items(Joi.string()).max(10) // Limit array size
});

// Middleware for validation
function validateRequest(schema) {
  return (req, res, next) => {
    const { error } = schema.validate(req.body);
    
    if (error) {
      // Validation failed
      return res.status(400).json({
        error: error.details[0].message
      });
    }
    
    // Validation passed
    next();
  };
}

// Apply validation to route
app.post('/users', validateRequest(userSchema), (req, res) => {
  // The request is validated at this point
  const user = req.body;
  // Process user...
  res.status(201).json({ id: 1, ...user });
});

// JSON Schema validation with Ajv
const Ajv = require('ajv');
const ajv = new Ajv({ allErrors: true });

const productSchema = {
  type: 'object',
  properties: {
    name: { type: 'string', minLength: 1, maxLength: 100 },
    price: { type: 'number', minimum: 0, maximum: 1000000 },
    tags: { 
      type: 'array', 
      items: { type: 'string' },
      maxItems: 20
    }
  },
  required: ['name', 'price'],
  additionalProperties: false // Reject additional properties
};

const validateProduct = ajv.compile(productSchema);

app.post('/products', (req, res) => {
  const product = req.body;
  const valid = validateProduct(product);
  
  if (!valid) {
    return res.status(400).json({
      errors: validateProduct.errors
    });
  }
  
  // Process valid product
  res.status(201).json({ id: 1, ...product });
});

// Type validation with Zod
const { z } = require('zod');

const querySchema = z.object({
  // Limit string length to prevent excessive processing
  query: z.string().min(1).max(100),
  // Limit page size to prevent excessive database queries
  limit: z.number().int().min(1).max(100).default(20),
  // Ensure page is a positive integer
  page: z.number().int().min(1).default(1),
  // Only allow specific sort fields
  sortBy: z.enum(['name', 'date', 'price']).default('date'),
  // Only allow specific sort directions
  sortDir: z.enum(['asc', 'desc']).default('desc')
});

app.get('/search', (req, res) => {
  try {
    // Parse and validate query parameters
    const params = querySchema.parse({
      query: req.query.q,
      limit: req.query.limit ? parseInt(req.query.limit) : undefined,
      page: req.query.page ? parseInt(req.query.page) : undefined,
      sortBy: req.query.sortBy,
      sortDir: req.query.sortDir
    });
    
    // Process search with validated parameters
    res.json({ results: [], params });
  } catch (error) {
    res.status(400).json({
      error: 'Invalid search parameters',
      details: error.errors
    });
  }
});
\`\`\`

Best practices for input validation:
1. Validate all input data:
   - Request parameters
   - Query strings
   - Headers
   - Request bodies
   - File uploads
2. Apply strict validation rules:
   - Type checking (string, number, boolean, etc.)
   - Value ranges for numbers
   - String length limits
   - Regular expression patterns for structured data
   - Enum values for fixed choices
3. Limit collection sizes:
   - Array length constraints
   - Object property limits
   - Map/Set size restrictions
4. Implement depth limits for nested structures
5. Use well-tested validation libraries:
   - Joi
   - Zod
   - Yup
   - Ajv (JSON Schema)
   - class-validator (TypeScript)
6. Validate at multiple levels:
   - API endpoints
   - Service layer
   - Database layer
7. Implement custom validators for complex business rules
8. Add timeouts for validation of complex inputs`;
  } else if (/\.py$/i.test(filePath)) {
    // Python
    return `Implement robust input validation to prevent DoS attacks:

\`\`\`python
# Flask input validation example with Pydantic
from flask import Flask, request, jsonify
from pydantic import BaseModel, Field, validator, constr
from typing import List, Optional
import time

app = Flask(__name__)

# Define validation model
class UserCreate(BaseModel):
    # Constrained string with length limits
    username: constr(min_length=3, max_length=30, regex=r'^[a-zA-Z0-9]+$')
    # Email with validation
    email: str
    # Age with range validation
    age: Optional[int] = Field(None, ge=18, le=120)
    # Array with max items
    interests: Optional[List[str]] = Field(None, max_items=10)
    
    # Custom validator
    @validator('email')
    def validate_email(cls, v):
        if '@' not in v:
            raise ValueError('Invalid email address')
        return v

@app.route('/users', methods=['POST'])
def create_user():
    start_time = time.time()
    
    # Set timeout for very large requests
    if request.content_length and request.content_length > 1_000_000:  # 1MB
        return jsonify({"error": "Request too large"}), 413
    
    # Stop processing if taking too long
    if time.time() - start_time > 3:  # 3 seconds timeout
        return jsonify({"error": "Request timeout"}), 408
    
    try:
        # Get JSON data with size limit
        data = request.get_json()
        
        # Validate with Pydantic
        user = UserCreate(**data)
        
        # Process valid user data
        # ...
        
        return jsonify({"id": 1, **user.dict()}), 201
    
    except ValueError as e:
        # Validation error
        return jsonify({"error": str(e)}), 400
    
    except Exception as e:
        # Other errors
        return jsonify({"error": "Internal server error"}), 500

# Django Rest Framework example
from rest_framework import serializers
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status

class ProductSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=100)
    price = serializers.DecimalField(
        max_digits=10, 
        decimal_places=2,
        min_value=0, 
        max_value=1000000
    )
    tags = serializers.ListField(
        child=serializers.CharField(max_length=50),
        max_length=20  # Maximum 20 tags
    )

class ProductView(APIView):
    def post(self, request):
        serializer = ProductSerializer(data=request.data)
        
        if serializer.is_valid():
            # Process valid data
            # ...
            return Response(serializer.data, status=status.HTTP_201_CREATED)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

# FastAPI example (built-in Pydantic integration)
from fastapi import FastAPI, Query, Path, Body
from pydantic import BaseModel, constr, conint

app = FastAPI()

class SearchParams(BaseModel):
    query: constr(min_length=1, max_length=100)
    limit: conint(ge=1, le=100) = 20
    page: conint(ge=1) = 1
    sort_by: str = "date"
    sort_dir: str = "desc"

@app.get("/search")
async def search(params: SearchParams):
    # All parameters automatically validated
    # ...
    return {"results": [], "params": params.dict()}
\`\`\`

Best practices for input validation:
1. Use type annotations and validation libraries:
   - Pydantic for data validation
   - Marshmallow for serialization/deserialization
   - Django Rest Framework serializers
   - Schema libraries like jsonschema
2. Apply constraints to all input data:
   - String length limits
   - Numeric ranges
   - Regex patterns for structured data
   - Enum constraints for limited choices
3. Implement timeouts for validation of complex inputs
4. Limit collection sizes:
   - Maximum items in lists
   - Maximum keys in dictionaries
   - Maximum depth of nested structures
5. Add request size limits in your web framework
6. Perform content-type verification
7. Apply rate limiting alongside validation
8. Log validation failures to detect potential attacks`;
  } else {
    // Generic language
    return `Implement robust input validation to prevent DoS attacks:

\`\`\`
// Generic input validation approach (pseudocode)

// 1. Define explicit validation rules
const validationRules = {
  // For strings: type, min/max length, pattern
  username: { type: 'string', minLength: 3, maxLength: 30, pattern: '^[a-zA-Z0-9]+$' },
  
  // For numbers: type, min/max value
  age: { type: 'number', min: 18, max: 120 },
  
  // For arrays: type, min/max items, item validation
  tags: { type: 'array', maxItems: 20, itemType: 'string', itemMaxLength: 50 },
  
  // For objects: required fields, allowed fields
  user: { 
    type: 'object', 
    required: ['username', 'email'], 
    allowedFields: ['username', 'email', 'age', 'tags'] 
  }
};

// 2. Implement validation functions
function validateInput(input, rules) {
  // Check type first
  if (typeof input !== rules.type) {
    return { valid: false, error: \`Expected type \${rules.type}, got \${typeof input}\` };
  }
  
  // String validation
  if (rules.type === 'string') {
    if (rules.minLength && input.length < rules.minLength) {
      return { valid: false, error: \`String too short, minimum \${rules.minLength} characters\` };
    }
    if (rules.maxLength && input.length > rules.maxLength) {
      return { valid: false, error: \`String too long, maximum \${rules.maxLength} characters\` };
    }
    if (rules.pattern && !new RegExp(rules.pattern).test(input)) {
      return { valid: false, error: \`String does not match required pattern\` };
    }
  }
  
  // Number validation
  if (rules.type === 'number') {
    if (rules.min !== undefined && input < rules.min) {
      return { valid: false, error: \`Number too small, minimum \${rules.min}\` };
    }
    if (rules.max !== undefined && input > rules.max) {
      return { valid: false, error: \`Number too large, maximum \${rules.max}\` };
    }
  }
  
  // Array validation
  if (rules.type === 'array') {
    if (!Array.isArray(input)) {
      return { valid: false, error: 'Expected an array' };
    }
    if (rules.maxItems && input.length > rules.maxItems) {
      return { valid: false, error: \`Array too large, maximum \${rules.maxItems} items\` };
    }
    
    // Validate each item
    if (rules.itemType) {
      for (let i = 0; i < input.length; i++) {
        const itemValidation = validateInput(input[i], { type: rules.itemType });
        if (!itemValidation.valid) {
          return { valid: false, error: \`Invalid item at index \${i}: \${itemValidation.error}\` };
        }
      }
    }
  }
  
  // Object validation
  if (rules.type === 'object') {
    // Check required fields
    if (rules.required) {
      for (const field of rules.required) {
        if (!(field in input)) {
          return { valid: false, error: \`Missing required field: \${field}\` };
        }
      }
    }
    
    // Check for disallowed fields
    if (rules.allowedFields) {
      for (const field in input) {
        if (!rules.allowedFields.includes(field)) {
          return { valid: false, error: \`Unknown field: \${field}\` };
        }
      }
    }
  }
  
  return { valid: true };
}

// 3. Apply validation in request handler
function handleRequest(request) {
  // Set timeout for validation
  const timeout = setTimeout(() => {
    return sendResponse(408, { error: 'Request validation timed out' });
  }, 5000);
  
  try {
    // Validate request data
    const validation = validateInput(request.body, validationRules.user);
    
    if (!validation.valid) {
      clearTimeout(timeout);
      return sendResponse(400, { error: validation.error });
    }
    
    // Proceed with valid input
    clearTimeout(timeout);
    processValidInput(request.body);
    return sendResponse(200, { success: true });
  } catch (error) {
    clearTimeout(timeout);
    return sendResponse(500, { error: 'Validation error' });
  }
}
\`\`\`

Universal best practices for input validation:
1. Validate all input sources:
   - Request parameters
   - Query strings
   - Request bodies
   - Headers
   - Cookies
   - File uploads
2. Apply the principle of strict validation:
   - Whitelist allowed values rather than blacklisting bad values
   - Validate both type and content
   - Reject unexpected fields/properties
3. Implement defense-in-depth:
   - Multiple validation layers (client-side, API, business logic)
   - Different validation techniques for different threats
4. Apply strict limits:
   - String length constraints
   - Numeric range validation
   - Collection size limits (arrays, maps, sets)
   - Nested object depth limits
5. Set timeouts for validation of complex inputs
6. Always handle validation errors gracefully
7. Log validation failures to detect potential attacks
8. Apply rate limiting alongside validation
9. Use parameterized queries for database operations
10. Implement content type verification`;
  }
}

// Export the new agent
export default DoSProtectionAgent;