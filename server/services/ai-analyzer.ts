import axios from 'axios';

/**
 * AI-powered code analysis service
 * Supports both OpenAI and Claude (Anthropic) APIs
 * Claude is recommended for better rate limits!
 */
export class AIAnalyzer {
  /**
   * Get API configuration (read at runtime)
   */
  private getApiConfig(): { provider: 'openai' | 'claude', apiKey: string } | null {
    // Prefer Claude if available (better rate limits!)
    const claudeKey = process.env.ANTHROPIC_API_KEY || process.env.CLAUDE_API_KEY;
    if (claudeKey) {
      return { provider: 'claude', apiKey: claudeKey };
    }

    // Fallback to OpenAI
    const openaiKey = process.env.OPENAI_API_KEY;
    if (openaiKey) {
      return { provider: 'openai', apiKey: openaiKey };
    }

    return null;
  }
  
  /**
   * Analyze code for specific security vulnerability
   * 
   * @param code The source code to analyze
   * @param filePath The file path to provide context
   * @param vulnerabilityType The type of vulnerability to look for
   * @param context Additional context about the codebase
   * @returns Analysis results including vulnerability details if found
   */
  async analyzeCodeForVulnerability(
    code: string,
    filePath: string,
    vulnerabilityType: string,
    context?: string
  ): Promise<{
    isVulnerable: boolean;
    confidence: number;
    explanation: string;
    vulnerableLines?: number[];
    remediation?: string;
  }> {
    try {
      // Get API configuration
      const config = this.getApiConfig();
      if (!config) {
        throw new Error("No AI API key is configured");
      }
      
      // Create a prompt for the AI to analyze the code
      const prompt = this.createAnalysisPrompt(code, filePath, vulnerabilityType, context);
      
      // Call appropriate AI API based on provider
      let result;
      if (config.provider === 'claude') {
        // Call Claude API
        const response = await axios.post(
          'https://api.anthropic.com/v1/messages',
          {
            model: "claude-3-5-sonnet-20241022",
            max_tokens: 2000,
            temperature: 0.2,
            system: "You are a security expert analyzing code for vulnerabilities. Provide concise, accurate assessments focusing only on real security issues with high confidence. Format your response as JSON with the following structure: {\"isVulnerable\": boolean, \"confidence\": number between 0-1, \"explanation\": string, \"vulnerableLines\": array of line numbers, \"remediation\": string with code example}.",
            messages: [
              { role: "user", content: prompt }
            ]
          },
          {
            headers: {
              'x-api-key': config.apiKey,
              'anthropic-version': '2023-06-01',
              'Content-Type': 'application/json'
            }
          }
        );
        
        let content = response.data.content[0]?.text || "{}";
        // Extract JSON from markdown if needed
        if (content.includes('```json')) {
          const match = content.match(/```json\s*\n([\s\S]*?)\n```/);
          if (match) content = match[1];
        } else if (content.includes('```')) {
          const match = content.match(/```\s*\n([\s\S]*?)\n```/);
          if (match) content = match[1];
        }
        result = JSON.parse(content);
      } else {
        // Call OpenAI API
        const response = await axios.post(
          'https://api.openai.com/v1/chat/completions',
          {
            model: "gpt-4o",
            messages: [
              { 
                role: "system", 
                content: "You are a security expert analyzing code for vulnerabilities. Provide concise, accurate assessments focusing only on real security issues with high confidence. Format your response as JSON with the following structure: {\"isVulnerable\": boolean, \"confidence\": number between 0-1, \"explanation\": string, \"vulnerableLines\": array of line numbers, \"remediation\": string with code example}."
              },
              { role: "user", content: prompt }
            ],
            response_format: { type: "json_object" },
            temperature: 0.2,
          },
          {
            headers: {
              'Authorization': `Bearer ${config.apiKey}`,
              'Content-Type': 'application/json'
            }
          }
        );
        
        const content = response.data.choices[0]?.message?.content || "{}";
        result = JSON.parse(content);
      }
      
      return {
        isVulnerable: result.isVulnerable || false,
        confidence: result.confidence || 0,
        explanation: result.explanation || "No detailed explanation provided",
        vulnerableLines: result.vulnerableLines || [],
        remediation: result.remediation || ""
      };
    } catch (error) {
      console.error("Error calling OpenAI API:", error);
      
      // Return a default response if AI analysis fails
      return {
        isVulnerable: false,
        confidence: 0,
        explanation: "AI analysis failed, falling back to pattern matching only."
      };
    }
  }
  
  /**
   * Create a detailed prompt for the AI to analyze code for vulnerabilities
   */
  private createAnalysisPrompt(
    code: string,
    filePath: string,
    vulnerabilityType: string,
    context?: string
  ): string {
    let fileExtension = filePath.split('.').pop() || '';
    let language = '';
    
    switch (fileExtension) {
      case 'js':
        language = 'JavaScript';
        break;
      case 'ts':
        language = 'TypeScript';
        break;
      case 'py':
        language = 'Python';
        break;
      case 'php':
        language = 'PHP';
        break;
      case 'java':
        language = 'Java';
        break;
      case 'rb':
        language = 'Ruby';
        break;
      case 'go':
        language = 'Go';
        break;
      default:
        language = 'Unknown';
    }
    
    // Create detailed vulnerability description based on type
    let vulnerabilityDescription = '';
    switch (vulnerabilityType) {
      case 'sql-injection':
        vulnerabilityDescription = 'SQL Injection occurs when user-supplied data is not properly sanitized and is directly used in SQL queries, allowing attackers to manipulate the query structure.';
        break;
      case 'xss':
        vulnerabilityDescription = 'Cross-Site Scripting (XSS) occurs when user input is directly rendered in HTML without proper escaping, allowing attackers to inject and execute malicious scripts.';
        break;
      case 'web-cache-poisoning':
        vulnerabilityDescription = 'Web Cache Poisoning occurs when an attacker manipulates cache behavior to serve malicious content to users. Look for unkeyed inputs in cached responses, HTTP header handling issues, cache key manipulation, or inappropriate caching of user-specific content.';
        break;
      case 'http-request-smuggling':
        vulnerabilityDescription = 'HTTP Request Smuggling occurs when front-end and back-end servers interpret HTTP requests differently, allowing attackers to "smuggle" requests. Look for inconsistent Content-Length and Transfer-Encoding headers handling, weak header parsing, or incorrect HTTP processing.';
        break;
      case 'dos':
        vulnerabilityDescription = 'Denial of Service vulnerabilities allow attackers to render a system unusable. Look for missing rate limiting, resource exhaustion issues, infinite loops, ReDoS vulnerabilities, missing timeouts, memory leaks, or insufficient input validation.';
        break;
      default:
        vulnerabilityDescription = `${vulnerabilityType} vulnerabilities could allow attackers to compromise security.`;
    }
    
    return `Analyze the following ${language} code for ${vulnerabilityType} vulnerabilities:

File: ${filePath}

${context ? `Additional context: ${context}\n\n` : ''}

${vulnerabilityDescription}

CODE TO ANALYZE:
\`\`\`${language.toLowerCase()}
${code}
\`\`\`

Analyze this code thoroughly for ${vulnerabilityType} vulnerabilities. 
If you identify vulnerabilities:
1. Specify which lines contain the vulnerability
2. Explain specifically why the code is vulnerable with details about the vulnerability
3. Provide a specific remediation solution for THIS exact code - don't use generic snippets. 
   Rewrite the vulnerable parts with secure code, keeping the same variable names and logic structure where possible.
   Focus on making minimal necessary changes to fix the vulnerability.
4. Assign a confidence score (0.0-1.0) based on certainty

If no vulnerabilities are found, explain why the code appears secure.
Only report actual vulnerabilities, not stylistic issues or non-security bugs.
Response must be valid JSON.`;
  }

  /**
   * COMPREHENSIVE AI ANALYSIS - Line-by-line strict security audit
   * This performs the most thorough analysis possible, examining every line for vulnerabilities
   * 
   * @param code The complete source code to analyze
   * @param filePath The file path for context
   * @param vulnerabilityTypes Array of vulnerability types to check for
   * @returns Detailed analysis with all found vulnerabilities
   */
  async comprehensiveSecurityAudit(
    code: string,
    filePath: string,
    vulnerabilityTypes: string[]
  ): Promise<{
    vulnerabilities: Array<{
      type: string;
      severity: 'critical' | 'high' | 'moderate' | 'low';
      lineStart: number;
      lineEnd: number;
      description: string;
      vulnerableCode: string;
      remediation: string;
      confidence: number;
    }>;
    securityScore: number;
    overallAssessment: string;
  }> {
    try {
      const config = this.getApiConfig();
      if (!config) {
        console.warn("No AI API key configured - skipping AI analysis");
        return {
          vulnerabilities: [],
          securityScore: 0,
          overallAssessment: "AI analysis unavailable - API key not configured"
        };
      }

      console.log(`🤖 Using ${config.provider.toUpperCase()} API for analysis`);

      // Create ultra-strict analysis prompt
      const prompt = this.createComprehensiveAuditPrompt(code, filePath, vulnerabilityTypes);

      // Retry with exponential backoff for rate limits
      const maxRetries = 3;
      let lastError: any;

      for (let attempt = 0; attempt < maxRetries; attempt++) {
        try {
          // Add delay between attempts (exponential backoff)
          if (attempt > 0) {
            const delayMs = Math.pow(2, attempt) * 1000; // 2s, 4s, 8s
            console.log(`⏳ Rate limit hit, waiting ${delayMs/1000}s before retry ${attempt + 1}/${maxRetries}...`);
            await new Promise(resolve => setTimeout(resolve, delayMs));
          }

          let result;
          if (config.provider === 'claude') {
            result = await this.callClaudeAPI(config.apiKey, prompt);
          } else {
            result = await this.callOpenAIAPI(config.apiKey, prompt);
          }

          return {
            vulnerabilities: result.vulnerabilities || [],
            securityScore: result.securityScore || 0,
            overallAssessment: result.overallAssessment || "Analysis completed"
          };
        } catch (error: any) {
          lastError = error;
          
          // If it's a rate limit error (429), retry
          if (error.response?.status === 429) {
            console.warn(`⚠️  ${config.provider.toUpperCase()} rate limit hit (attempt ${attempt + 1}/${maxRetries})`);
            if (attempt < maxRetries - 1) {
              continue; // Retry
            }
          } else {
            // For non-rate-limit errors, don't retry
            throw error;
          }
        }
      }

      // If all retries failed
      throw lastError;
    } catch (error: any) {
      const errorMsg = error.response?.status === 429 
        ? "AI rate limit exceeded - too many requests"
        : error.message || "Unknown error";
      console.error(`Error in comprehensive AI analysis: ${errorMsg}`);
      return {
        vulnerabilities: [],
        securityScore: 0,
        overallAssessment: `AI analysis failed: ${errorMsg}`
      };
    }
  }

  /**
   * Call Claude API (Anthropic)
   */
  private async callClaudeAPI(apiKey: string, prompt: string): Promise<any> {
    const systemPrompt = `You are an elite security auditor conducting a COMPREHENSIVE security review. 
Your task is to analyze EVERY SINGLE LINE of code with extreme thoroughness and find ALL potential vulnerabilities, no matter how subtle.

STRICTNESS LEVEL: MAXIMUM
- Examine every function, variable, and code path
- Look for both obvious and subtle vulnerabilities
- Consider edge cases and attack vectors
- Don't skip anything - analyze line by line
- Be highly sensitive to security issues
- Report even minor security concerns

Format your response as JSON with this EXACT structure:
{
  "vulnerabilities": [
    {
      "type": "string (vulnerability type)",
      "severity": "critical|high|moderate|low",
      "lineStart": number,
      "lineEnd": number,
      "description": "detailed explanation of the vulnerability",
      "vulnerableCode": "the actual vulnerable code snippet",
      "remediation": "specific secure code to replace it with",
      "confidence": number (0.0-1.0)
    }
  ],
  "securityScore": number (0-100, where 100 is perfectly secure),
  "overallAssessment": "comprehensive summary of all findings"
}`;

    const response = await axios.post(
      'https://api.anthropic.com/v1/messages',
      {
        model: "claude-3-5-sonnet-20241022", // Latest Claude model
        max_tokens: 4000,
        temperature: 0.1,
        system: systemPrompt,
        messages: [
          {
            role: "user",
            content: prompt
          }
        ]
      },
      {
        headers: {
          'x-api-key': apiKey,
          'anthropic-version': '2023-06-01',
          'Content-Type': 'application/json'
        },
        timeout: 60000
      }
    );

    const content = response.data.content[0]?.text || "{}";
    
    // Extract JSON from potential markdown code blocks
    let jsonText = content;
    if (content.includes('```json')) {
      const match = content.match(/```json\s*\n([\s\S]*?)\n```/);
      if (match) {
        jsonText = match[1];
      }
    } else if (content.includes('```')) {
      const match = content.match(/```\s*\n([\s\S]*?)\n```/);
      if (match) {
        jsonText = match[1];
      }
    }

    return JSON.parse(jsonText);
  }

  /**
   * Call OpenAI API
   */
  private async callOpenAIAPI(apiKey: string, prompt: string): Promise<any> {
    const systemPrompt = `You are an elite security auditor conducting a COMPREHENSIVE security review. 
Your task is to analyze EVERY SINGLE LINE of code with extreme thoroughness and find ALL potential vulnerabilities, no matter how subtle.

STRICTNESS LEVEL: MAXIMUM
- Examine every function, variable, and code path
- Look for both obvious and subtle vulnerabilities
- Consider edge cases and attack vectors
- Don't skip anything - analyze line by line
- Be highly sensitive to security issues
- Report even minor security concerns

Format your response as JSON with this EXACT structure:
{
  "vulnerabilities": [
    {
      "type": "string (vulnerability type)",
      "severity": "critical|high|moderate|low",
      "lineStart": number,
      "lineEnd": number,
      "description": "detailed explanation of the vulnerability",
      "vulnerableCode": "the actual vulnerable code snippet",
      "remediation": "specific secure code to replace it with",
      "confidence": number (0.0-1.0)
    }
  ],
  "securityScore": number (0-100, where 100 is perfectly secure),
  "overallAssessment": "comprehensive summary of all findings"
}`;

    const response = await axios.post(
      'https://api.openai.com/v1/chat/completions',
      {
        model: "gpt-4o",
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: prompt }
        ],
        response_format: { type: "json_object" },
        temperature: 0.1,
        max_tokens: 4000,
      },
      {
        headers: {
          'Authorization': `Bearer ${apiKey}`,
          'Content-Type': 'application/json'
        },
        timeout: 60000
      }
    );

    const content = response.data.choices[0]?.message?.content || "{}";
    return JSON.parse(content);
  }

  /**
   * Create ultra-strict comprehensive audit prompt
   */
  private createComprehensiveAuditPrompt(
    code: string,
    filePath: string,
    vulnerabilityTypes: string[]
  ): string {
    const fileExtension = filePath.split('.').pop() || '';
    const languageMap: Record<string, string> = {
      'js': 'JavaScript',
      'ts': 'TypeScript',
      'jsx': 'React/JSX',
      'tsx': 'React/TypeScript',
      'py': 'Python',
      'php': 'PHP',
      'java': 'Java',
      'rb': 'Ruby',
      'go': 'Go',
      'rs': 'Rust',
      'cs': 'C#',
      'cpp': 'C++',
      'c': 'C'
    };
    const language = languageMap[fileExtension] || 'Unknown';

    // Add line numbers to code for precise reporting
    const numberedCode = code.split('\n').map((line, idx) => `${idx + 1}|${line}`).join('\n');

    const vulnerabilityDescriptions = {
      'SQL Injection': 'Unsanitized user input in database queries',
      'XSS': 'Unescaped user input rendered in HTML/DOM',
      'CSRF': 'Missing anti-CSRF tokens on state-changing operations',
      'Command Injection': 'Unsanitized user input in system commands',
      'Path Traversal': 'Unsanitized file paths allowing directory traversal',
      'API Rate Limiting': 'Missing rate limits on API endpoints',
      'Authentication': 'Weak authentication, missing auth checks, insecure sessions',
      'Authorization': 'Missing access controls, privilege escalation',
      'Cryptography': 'Weak algorithms, hardcoded secrets, insecure random',
      'DoS': 'Resource exhaustion, infinite loops, regex DoS',
      'Injection': 'LDAP, NoSQL, XXE, Template injection',
      'Information Disclosure': 'Sensitive data exposure, verbose errors',
      'Insecure Deserialization': 'Unsafe deserialization of untrusted data',
      'SSRF': 'Server-side request forgery via user-controlled URLs'
    };

    return `🔍 COMPREHENSIVE SECURITY AUDIT - MAXIMUM STRICTNESS MODE

📁 File: ${filePath}
💻 Language: ${language}
🎯 Vulnerability Types to Check: ${vulnerabilityTypes.join(', ')}

⚠️ ANALYSIS REQUIREMENTS:
1. Examine EVERY SINGLE LINE (lines are numbered for your reference)
2. Find ALL vulnerabilities - obvious and subtle
3. Check for these vulnerability categories:
${Object.entries(vulnerabilityDescriptions).map(([type, desc]) => `   • ${type}: ${desc}`).join('\n')}

4. For EACH vulnerability found, provide:
   - Exact line numbers (lineStart and lineEnd)
   - Vulnerability type and severity
   - Detailed description explaining WHY it's vulnerable
   - The actual vulnerable code snippet
   - Specific remediation code (not generic examples)
   - Confidence score

5. Consider these attack vectors:
   - User input from req.params, req.query, req.body, req.headers
   - Database queries with string concatenation
   - File operations with user-controlled paths
   - System commands with user input
   - HTML rendering with unescaped data
   - Missing input validation
   - Missing rate limiting
   - Missing authentication/authorization
   - Hardcoded secrets or credentials
   - Weak cryptography
   - Insecure configurations
   - Missing error handling
   - Information leakage

6. Calculate a security score (0-100):
   - 100 = Perfect security (no vulnerabilities)
   - 80-99 = Good (minor issues only)
   - 60-79 = Moderate (some important issues)
   - 40-59 = Poor (multiple serious issues)
   - 0-39 = Critical (severe vulnerabilities)

📄 CODE TO AUDIT (with line numbers):
\`\`\`${language.toLowerCase()}
${numberedCode}
\`\`\`

🚨 CRITICAL INSTRUCTIONS:
- Be EXTREMELY thorough - examine every line
- Report ALL security issues, even minor ones
- Don't skip functions or assume code is safe
- Look for both direct vulnerabilities and logic flaws
- Consider real-world attack scenarios
- Provide actionable, specific remediations
- Use the EXACT line numbers from the numbered code above

Return ONLY valid JSON with the specified structure.`;
  }
}

export const aiAnalyzer = new AIAnalyzer();