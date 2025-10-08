import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * HostHeaderInjectionAgent
 * Detects Host Header Injection vulnerabilities with AI-enhanced analysis
 */
export const HostHeaderInjectionAgent: AnalysisAgent = {
  name: "HostHeaderInjectionAgent",
  description: "Detects Host Header Injection vulnerabilities with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    console.log(`Host Header Injection Agent: Analyzing ${filePath}`);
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
            
            console.log(`Host Header Injection Agent: Found potential vulnerability at line ${i + 1} in ${filePath}`);
            
            // Default vulnerability that will be reported
            const defaultVulnerability = {
              repositoryId: 0, // Placeholder, will be set later
              type: "Host Header Injection",
              severity: "critical" as const,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "Host Header Injection vulnerability detected. The application uses the Host header from user requests in a security-sensitive context without proper validation.",
              references: "OWASP: Host Header Injection\nCWE-644: Improper Neutralization of HTTP Headers for Scripting Syntax",
              status: "open" as const
            };
            
            // Try AI enhancement
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'host-header-injection',
                'Analyzing for Host Header Injection vulnerabilities'
              );
              
              // Use AI analysis to enhance the vulnerability report if available
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `Host Header Injection vulnerability detected. ${aiAnalysis.explanation}`;
              }
            } catch (error) {
              console.error(`Host Header Injection Agent: AI analysis failed for ${filePath}:`, error);
            }
            
            // Always report the vulnerability if pattern matches
            vulnerabilities.push(defaultVulnerability);
            
            break;
          }
        }
      }
    }
    
    console.log(`Host Header Injection Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};