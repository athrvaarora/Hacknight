import axios from 'axios';

/**
 * AI-powered code analysis service
 * Provides contextual code analysis using OpenAI API
 */
export class AIAnalyzer {
  private apiKey: string | undefined;
  
  constructor() {
    this.apiKey = process.env.OPENAI_API_KEY;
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
      // Verify API key is available
      if (!this.apiKey) {
        throw new Error("OpenAI API key is not configured");
      }
      
      // Create a prompt for the AI to analyze the code
      const prompt = this.createAnalysisPrompt(code, filePath, vulnerabilityType, context);
      
      // Call OpenAI API using axios
      const response = await axios.post(
        'https://api.openai.com/v1/chat/completions',
        {
          model: "gpt-4o", // the newest OpenAI model is "gpt-4o" which was released May 13, 2024. do not change this unless explicitly requested by the user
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
            'Authorization': `Bearer ${this.apiKey}`,
            'Content-Type': 'application/json'
          }
        }
      );
      
      // Parse the response from axios format
      const responseData = response.data;
      const content = responseData.choices[0]?.message?.content || "{}";
      const result = JSON.parse(content);
      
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
}

export const aiAnalyzer = new AIAnalyzer();