import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * DnsSecurityAgent
 * Detects DNS security issues in the code with AI-enhanced analysis
 */
export const DnsSecurityAgent: AnalysisAgent = {
  name: "DnsSecurityAgent",
  description: "Detects DNS security issues in the code with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    console.log(`DNS Security Agent: Analyzing ${filePath}`);
    const lines = content.split('\n');
    const patterns = [
      /dns\.lookup\s*\(/i,
      /dns\.resolve\s*\(/i,
      /dns\.resolve[46]\s*\(/i,
      /dns\.resolveAny\s*\(/i,
      /dns\.resolveMx\s*\(/i,
      /dns\.resolveTxt\s*\(/i,
      /dns\.resolveNs\s*\(/i,
      /dns\.resolveSrv\s*\(/i,
      /dns\.getServers\s*\(/i,
      /dns\.setServers\s*\(/i,
      /require\s*\(['"]dns['"]\)/i
    ];
    
    for (let i = 0; i < lines.length; i++) {
      for (const pattern of patterns) {
        if (pattern.test(lines[i])) {
          // Check for unsafe DNS usage
          const hasDynamicInput = (
            lines[i].includes('${') || 
            (i > 0 && lines[i-1].includes('var') && lines[i].includes(lines[i-1].split(' ')[1])) ||
            content.includes('req.params') || 
            content.includes('req.query') || 
            content.includes('req.body')
          );
          
          const hasValidation = (
            content.includes('.validate') || 
            content.includes('schema') || 
            content.includes('isValidHostname')
          );
          
          if (hasDynamicInput && !hasValidation) {
            const startLine = Math.max(0, i - 2);
            const endLine = Math.min(lines.length - 1, i + 2);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            const remediation = `Implement DNS security controls:
\`\`\`javascript
// Instead of directly using user input for DNS lookups:
app.get('/lookup', (req, res) => {
  const hostname = req.query.hostname;
  dns.lookup(hostname, (err, address) => {
    // This is vulnerable to DNS rebinding attacks
  });
});

// Implement validation and sanitization:
app.get('/lookup', (req, res) => {
  const hostname = req.query.hostname;
  
  // Validate hostname format
  const hostnameRegex = /^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$/;
  if (!hostnameRegex.test(hostname)) {
    return res.status(400).send('Invalid hostname format');
  }
  
  // Check against whitelist of allowed domains (if applicable)
  const allowedDomains = ['example.com', 'api.example.com'];
  const isDomainAllowed = allowedDomains.some(domain => 
    hostname === domain || hostname.endsWith('.' + domain)
  );
  
  if (!isDomainAllowed) {
    return res.status(403).send('Domain not allowed');
  }
  
  // Apply rate limiting to prevent DNS-based DoS
  // ... rate limiting code ...
  
  // Now perform the DNS lookup
  dns.lookup(hostname, (err, address) => {
    if (err) return res.status(500).send('Lookup failed');
    res.json({ hostname, address });
  });
});
\`\`\`

Additional recommendations:
- Consider using a DNS lookup proxy service instead of direct lookups
- Implement caching of DNS results to reduce lookup frequency
- Use DNS-over-HTTPS where appropriate for privacy
- Monitor for DNS tunneling attacks`;
            
            console.log(`DNS Security Agent: Found potential vulnerability at line ${i + 1} in ${filePath}`);
            
            // Default vulnerability that will be reported
            const defaultVulnerability = {
              repositoryId: 0, // Placeholder, will be set later
              type: "DNS Security Issue",
              severity: "moderate" as const,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "DNS security vulnerability detected. The application performs DNS lookups using untrusted input without proper validation, which could lead to DNS rebinding attacks or server-side request forgery.",
              references: "OWASP: Server-Side Request Forgery Prevention\nCWE-20: Improper Input Validation\nMITRE ATT&CK: T1071.004 - Application Layer Protocol: DNS",
              status: "open" as const
            };
            
            // Try AI enhancement
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'dns-security',
                'Analyzing for DNS security vulnerabilities where untrusted input affects DNS lookups'
              );
              
              // Use AI analysis to enhance the vulnerability report if available
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `DNS security vulnerability detected. ${aiAnalysis.explanation}`;
              }
            } catch (error) {
              console.error(`DNS Security Agent: AI analysis failed for ${filePath}:`, error);
            }
            
            // Always report the vulnerability if pattern matches
            vulnerabilities.push(defaultVulnerability);
            
            break;
          }
        }
      }
    }
    
    console.log(`DNS Security Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};