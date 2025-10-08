import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * SubdomainTakeoverAgent
 * Detects potential subdomain takeover vulnerabilities with AI-enhanced analysis
 */
export const SubdomainTakeoverAgent: AnalysisAgent = {
  name: "SubdomainTakeoverAgent",
  description: "Detects potential subdomain takeover vulnerabilities with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Only analyze specific config files that might contain domain info
    if (
      !filePath.includes('config') && 
      !filePath.endsWith('.json') && 
      !filePath.endsWith('.yaml') && 
      !filePath.endsWith('.yml') && 
      !filePath.endsWith('.tf') && 
      !filePath.endsWith('.env') &&
      !filePath.includes('dns') &&
      !filePath.includes('domain')
    ) {
      console.log(`Subdomain Takeover Agent: Skipping ${filePath} - not a config file`);
      return vulnerabilities;
    }
    
    console.log(`Subdomain Takeover Agent: Analyzing ${filePath}`);
    
    const lines = content.split('\n');
    const patterns = [
      /cname/i,
      /domain/i,
      /subdomain/i,
      /aws.*s3\..*\.amazonaws\.com/i,
      /amazonaws\.com/i,
      /\.cloudfront\.net/i,
      /\.azurewebsites\.net/i,
      /\.cloudapp\.net/i,
      /\.herokuapp\.com/i,
      /\.appspot\.com/i,
      /\.firebaseapp\.com/i,
      /\.netlify\.app/i,
      /\.github\.io/i,
      /\.gitlab\.io/i,
      /\.vercel\.app/i,
      /dns.*record/i
    ];
    
    for (let i = 0; i < lines.length; i++) {
      for (const pattern of patterns) {
        if (pattern.test(lines[i])) {
          // Check for patterns that suggest potential subdomain misconfiguration
          if (lines[i].includes('CNAME') || 
              lines[i].includes('dns') || 
              lines[i].includes('domain') || 
              lines[i].includes('url') ||
              lines[i].includes('endpoint')) {
            
            const startLine = Math.max(0, i - 2);
            const endLine = Math.min(lines.length - 1, i + 2);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            const remediation = `Protect against subdomain takeover vulnerabilities:

1. Verify all DNS records point to active services:
\`\`\`bash
# Use dig to verify DNS records
dig CNAME yourdomain.example.com

# If the CNAME points to a third-party service, ensure the service is still active and you control the destination
\`\`\`

2. Implement regular DNS auditing:
\`\`\`javascript
// Create a DNS monitoring script
const dns = require('dns');
const subdomains = [
  'api.yourdomain.com',
  'cdn.yourdomain.com',
  'static.yourdomain.com'
];

// Check each subdomain periodically
for (const subdomain of subdomains) {
  dns.resolveNs(subdomain, (err, addresses) => {
    if (err) {
      console.error(\`ERROR: DNS issue with \${subdomain}: \${err.message}\`);
      // Alert the team
    } else {
      console.log(\`\${subdomain} resolves to: \${addresses.join(', ')}\`);
    }
  });
}
\`\`\`

3. For cloud service integrations, implement proper deprovisioning procedures to avoid dangling DNS records.

4. Consider implementing DNS CAA (Certificate Authority Authorization) records to restrict which CAs can issue certificates for your domains.`;
            
            console.log(`Subdomain Takeover Agent: Found potential vulnerability at line ${i + 1} in ${filePath}`);
            
            // Default vulnerability that will be reported
            const defaultVulnerability = {
              repositoryId: 0, // Placeholder, will be set later
              type: "Potential Subdomain Takeover",
              severity: "high" as const,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "Potential subdomain takeover vulnerability detected. The configuration contains references to external hosting services. If these services are not properly configured or have been deprovisioned without removing the DNS records, it could allow attackers to claim the subdomain.",
              references: "OWASP: Subdomain Takeover\nHackerOne Reports on Subdomain Takeovers\nMITRE ATT&CK: T1584 - Compromise Infrastructure",
              status: "open" as const
            };
            
            // Try AI enhancement
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'subdomain-takeover',
                'Analyzing for subdomain takeover vulnerabilities'
              );
              
              // Use AI analysis to enhance the vulnerability report if available
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `Subdomain takeover risk detected. ${aiAnalysis.explanation}`;
              }
            } catch (error) {
              console.error(`Subdomain Takeover Agent: AI analysis failed for ${filePath}:`, error);
            }
            
            // Always report the vulnerability if pattern matches
            vulnerabilities.push(defaultVulnerability);
            
            break;
          }
        }
      }
    }
    
    console.log(`Subdomain Takeover Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};