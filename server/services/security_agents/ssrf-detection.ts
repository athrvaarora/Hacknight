import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * SsrfDetectionAgent
 * Specialized agent for detecting Server-Side Request Forgery (SSRF) vulnerabilities
 */
export const SsrfDetectionAgent: AnalysisAgent = {
  name: "SsrfDetectionAgent",
  description: "Detects Server-Side Request Forgery (SSRF) vulnerabilities with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip non-relevant files
    if (!isRelevantForSsrf(filePath, content)) {
      console.log(`SSRF Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`SSRF Agent: Analyzing ${filePath}`);
    
    const lines = content.split('\n');
    
    // Detect SSRF patterns
    for (let i = 0; i < lines.length; i++) {
      const { isVulnerable, patternName, context } = checkForSsrf(lines[i], i, lines, filePath);
      
      if (isVulnerable) {
        const startLine = Math.max(0, i - 3);
        const endLine = Math.min(lines.length - 1, i + 3);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        console.log(`SSRF Agent: Found ${patternName} SSRF pattern at line ${i + 1} in ${filePath}`);
        
        // Default vulnerability that will be reported
        const defaultVulnerability = {
          repositoryId: 0, // Placeholder, will be set later
          type: "Server-Side Request Forgery (SSRF)",
          severity: "critical" as const,
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          remediation: getSsrfRemediation(patternName, filePath),
          description: `Server-Side Request Forgery (SSRF) vulnerability detected in ${patternName}. The application makes HTTP requests to an address specified in user-controlled input without proper validation, potentially allowing attackers to access internal services, scan internal networks, or perform denial of service attacks.`,
          references: "OWASP: Server-Side Request Forgery\nCWE-918: Server-Side Request Forgery (SSRF)\nMITRE ATT&CK: T1090 - Proxy\nMITRE ATT&CK: T1595 - Active Scanning",
          status: "open" as const
        };
        
        // Try AI enhancement
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'ssrf',
            `Analyzing for SSRF vulnerability in ${patternName} where user input may control HTTP request destinations`
          );
          
          // Use AI analysis to enhance the vulnerability report if available
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `SSRF vulnerability detected in ${patternName}. ${aiAnalysis.explanation}`;
          }
        } catch (error) {
          console.error(`SSRF Agent: AI analysis failed for ${filePath}:`, error);
        }
        
        // Always report the vulnerability if pattern matches
        vulnerabilities.push(defaultVulnerability);
      }
    }
    
    console.log(`SSRF Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for SSRF analysis
 */
function isRelevantForSsrf(filePath: string, content: string): boolean {
  // File extensions relevant for server-side code
  const serverExtensions = [
    '.js', '.ts', '.jsx', '.tsx', '.php', '.rb', '.py', 
    '.java', '.go', '.cs', '.aspx', '.jsp', '.cfm'
  ];
  
  const fileExt = filePath.substring(filePath.lastIndexOf('.')).toLowerCase();
  if (!serverExtensions.includes(fileExt)) {
    return false;
  }
  
  // Keywords that indicate HTTP requests might be made
  const httpKeywords = [
    'http', 'fetch', 'request', 'curl', 'wget', 'url', 
    'axios', 'superagent', 'got', 'needle', 'urllib', 
    'httplib', 'httpclient', 'restclient', 'webclient'
  ];
  
  for (const keyword of httpKeywords) {
    if (content.toLowerCase().includes(keyword)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Check if a line contains SSRF vulnerability
 */
function checkForSsrf(line: string, lineIndex: number, allLines: string[], filePath: string): {
  isVulnerable: boolean;
  patternName: string;
  context: string;
} {
  // JavaScript/TypeScript patterns
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    // Fetch API
    if (/fetch\s*\(\s*(["'\`].*["'\`]|\${|\w+\s*[\+:\[])/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "JavaScript Fetch API", context: "fetch" };
      }
    }
    
    // Node.js http/https module
    if (/https?\.(?:get|request)\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Node.js HTTP/HTTPS module", context: "http.request" };
      }
    }
    
    // Axios
    if (/axios\.(?:get|post|put|delete|request)\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Axios HTTP client", context: "axios" };
      }
    }
    
    // Request
    if (/request\s*\(/i.test(line) && !line.includes("require")) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Request library", context: "request" };
      }
    }
    
    // Got
    if (/got\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Got HTTP client", context: "got" };
      }
    }
    
    // Superagent
    if (/superagent\.(?:get|post|put|delete)\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Superagent HTTP client", context: "superagent" };
      }
    }
  }
  
  // Python patterns
  if (/\.py$/.test(filePath)) {
    // Requests library
    if (/requests\.(?:get|post|put|delete|request)\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Python Requests library", context: "requests" };
      }
    }
    
    // urllib/urllib2/urllib3
    if (/urllib[23]?\.(?:urlopen|Request|build_opener)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Python urllib library", context: "urllib" };
      }
    }
    
    // http.client
    if (/http\.client\.(?:HTTPConnection|HTTPSConnection)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Python http.client", context: "http.client" };
      }
    }
    
    // aiohttp
    if (/aiohttp\.ClientSession\(\)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Python aiohttp library", context: "aiohttp" };
      }
    }
  }
  
  // PHP patterns
  if (/\.php$/.test(filePath)) {
    // curl
    if (/curl_init\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "PHP cURL", context: "curl" };
      }
    }
    
    // file_get_contents with http
    if (/file_get_contents\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "PHP file_get_contents", context: "file_get_contents" };
      }
    }
    
    // fopen with http
    if (/fopen\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "PHP fopen", context: "fopen" };
      }
    }
    
    // Guzzle
    if (/GuzzleHttp\\Client/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "PHP Guzzle HTTP client", context: "guzzle" };
      }
    }
  }
  
  // Ruby patterns
  if (/\.rb$/.test(filePath)) {
    // Net::HTTP
    if (/Net::HTTP\./i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Ruby Net::HTTP", context: "Net::HTTP" };
      }
    }
    
    // open-uri
    if (/open\s*\(\s*(?:URI|URI\.parse|URI\.join)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Ruby open-uri", context: "open-uri" };
      }
    }
    
    // HTTParty
    if (/HTTParty\.(?:get|post|put|delete)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Ruby HTTParty", context: "HTTParty" };
      }
    }
    
    // Faraday
    if (/Faraday\.(?:new|get|post|put|delete)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Ruby Faraday", context: "Faraday" };
      }
    }
  }
  
  // Java patterns
  if (/\.java$/.test(filePath)) {
    // Java URL/URLConnection
    if (/new\s+URL\s*\(/i.test(line) || /\.openConnection\s*\(/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Java URL/URLConnection", context: "URL" };
      }
    }
    
    // HttpClient
    if (/HttpClient\.(?:execute|doExecute)/i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Java HttpClient", context: "HttpClient" };
      }
    }
    
    // OkHttp
    if (/OkHttpClient|okhttp3\./i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Java OkHttp", context: "OkHttp" };
      }
    }
    
    // Spring RestTemplate
    if (/RestTemplate\./i.test(line)) {
      const contextLines = getContextLines(allLines, lineIndex, 5);
      if (hasUserInput(contextLines.join('\n')) && !hasSsrfProtection(contextLines.join('\n'))) {
        return { isVulnerable: true, patternName: "Spring RestTemplate", context: "RestTemplate" };
      }
    }
  }
  
  return { isVulnerable: false, patternName: "", context: "" };
}

/**
 * Get context lines around a specific line
 */
function getContextLines(lines: string[], lineIndex: number, contextSize: number): string[] {
  const startLine = Math.max(0, lineIndex - contextSize);
  const endLine = Math.min(lines.length - 1, lineIndex + contextSize);
  return lines.slice(startLine, endLine + 1);
}

/**
 * Check if code contains user input
 */
function hasUserInput(code: string): boolean {
  const userInputPatterns = [
    /req\.(?:body|query|params|headers)/i,
    /request\.(?:body|query|params|headers)/i,
    /\$_(?:GET|POST|REQUEST|COOKIE)/i,
    /params\[/i,
    /user.*input/i,
    /getParameter/i,
    /parsed.*url/i,
    /url\.parse/i,
    /\${/i,
    /new\s+URL\s*\(/i
  ];
  
  for (const pattern of userInputPatterns) {
    if (pattern.test(code)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Check if SSRF protection is implemented
 */
function hasSsrfProtection(code: string): boolean {
  const protectionPatterns = [
    /validat(?:e|ion)/i,
    /sanitiz(?:e|ation)/i,
    /whitelist(?:ed)?/i,
    /allowlist(?:ed)?/i,
    /blocklist(?:ed)?/i,
    /denylist(?:ed)?/i,
    /isInternal/i,
    /isLocalhost/i,
    /checkUrl/i,
    /validateUrl/i,
    /url\.parse\s*\(\s*.*\s*\)\s*\.\s*hostname/i,
    /instanceof\s+URL/i,
    /new\s+URL\s*\(/i,
    /(?:127\.0\.0\.1|localhost|0\.0\.0\.0|::1|intranet|internal|corp|local)/i,
    /private\s+range/i,
    /DNS\s+rebind/i,
    /proxy\s+whitelist/i
  ];
  
  for (const pattern of protectionPatterns) {
    if (pattern.test(code)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Get SSRF remediation based on the technology
 */
function getSsrfRemediation(patternName: string, filePath: string): string {
  // Default remediation in case none of the conditions match
  let remediation = "Prevent Server-Side Request Forgery (SSRF):\n\n" +
    "1. Validate all URLs before making requests\n" +
    "2. Use allowlists for trusted domains\n" +
    "3. Reject requests to private IP ranges\n" +
    "4. Set request timeouts to limit impact\n" +
    "5. Consider using resource identifiers instead of direct URLs";
  
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return "Prevent Server-Side Request Forgery (SSRF) in JavaScript/TypeScript:\n\n" +
      "1. Use URL validation with the built-in URL class\n" +
      "2. Check protocols (only allow http: and https:)\n" +
      "3. Implement a whitelist of allowed domains\n" +
      "4. Block requests to private IP ranges (10.x.x.x, 172.16-31.x.x, 192.168.x.x, etc.)\n" +
      "5. Consider using a URL proxy approach where users select from predefined resources\n" +
      "6. Set low timeouts for HTTP requests to limit SSRF impact";
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return "Prevent Server-Side Request Forgery (SSRF) in Python:\n\n" +
      "1. Use urllib.parse.urlparse to properly parse and validate URLs\n" +
      "2. Check schemes (only allow http: and https:)\n" +
      "3. Implement a whitelist of allowed domains\n" +
      "4. Use ipaddress module to check for private/reserved IP addresses\n" +
      "5. Consider using a resource identifier approach with predefined URL mapping\n" +
      "6. Set timeouts in requests.get() to limit request duration";
  }
  
  // PHP remediation
  if (/\.php$/.test(filePath)) {
    return "Prevent Server-Side Request Forgery (SSRF) in PHP:\n\n" +
      "1. Use parse_url() to properly parse and validate URLs\n" +
      "2. Check schemes and only allow http/https protocols\n" +
      "3. Implement a whitelist of allowed domains\n" +
      "4. Use filter_var() with FILTER_FLAG_NO_PRIV_RANGE and FILTER_FLAG_NO_RES_RANGE flags\n" +
      "5. Prefer cURL over file_get_contents for better control\n" +
      "6. Set timeout limits using stream_context_create()";
  }
  
  // Ruby remediation
  if (/\.rb$/.test(filePath)) {
    return "Prevent Server-Side Request Forgery (SSRF) in Ruby:\n\n" +
      "1. Use URI.parse for proper URL validation\n" +
      "2. Implement an allowlist approach for domains\n" + 
      "3. Use IPAddr to check for private/reserved IPs\n" +
      "4. Consider using Net::HTTP with timeouts instead of open-uri\n" +
      "5. Implement a resource ID to URL mapping approach\n" +
      "6. Use rescue blocks to handle URI parsing and DNS resolution errors";
  }
  
  // Java remediation
  if (/\.java$/.test(filePath)) {
    return "Prevent Server-Side Request Forgery (SSRF) in Java:\n\n" +
      "1. Use URL class to parse and validate URLs\n" +
      "2. Implement hostname validation against an allowlist\n" +
      "3. Use InetAddress methods to check for private IP ranges\n" +
      "4. Set explicit connection and read timeouts (connection.setConnectTimeout())\n" +
      "5. Consider implementing a URL proxy pattern with predefined resources\n" +
      "6. Use a deny-by-default approach for network connections";
  }
  
  // Generic remediation for other languages
  return "Prevent Server-Side Request Forgery (SSRF) vulnerabilities:\n\n" +
    "1. URL Validation\n" +
    "   - Validate URL scheme (only allow http/https)\n" +
    "   - Check hostname against an allowlist of trusted domains\n" +
    "   - Validate the port (if specified)\n" +
    "   - Reject private/internal IP ranges\n\n" +
    "2. Use Pre-defined URL Mapping\n" +
    "   - Instead of accepting URLs directly, use resource identifiers\n" +
    "   - Map these identifiers to actual URLs on the server side\n" +
    "   - Only allow requests to predefined destinations\n" +
    "   - Example: const url = urlMap[resourceId] // where resourceId is from user input\n\n" +
    "3. Implement Network-Level Controls\n" +
    "   - Use an outbound proxy for all HTTP requests\n" +
    "   - Implement firewall rules to block internal addresses\n" +
    "   - Create separate network segments for sensitive services\n\n" +
    "4. Apply Request Limitations\n" +
    "   - Set short timeouts for all HTTP requests\n" +
    "   - Limit response size\n" +
    "   - Disable HTTP redirects or limit redirect chains";
}