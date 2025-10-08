import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * LdapInjectionAgent
 * Detects LDAP injection vulnerabilities with AI-enhanced analysis
 */
export const LdapInjectionAgent: AnalysisAgent = {
  name: "LdapInjectionAgent",
  description: "Detects LDAP injection vulnerabilities with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    const lines = content.split('\n');
    
    // Check if file contains LDAP-related code
    if (!content.includes('ldap') && 
        !content.includes('LDAP') && 
        !content.includes('ActiveDirectory') &&
        !content.includes('ldapjs')) {
      console.log(`LDAP Injection Agent: Skipping ${filePath} - no LDAP content`);
      return vulnerabilities;
    }
    
    console.log(`LDAP Injection Agent: Analyzing ${filePath}`);
    
    const patterns = [
      /ldap\.search/i,
      /ldap\.compare/i,
      /ldap\.bind/i,
      /new\s+ActiveDirectory/i,
      /ad\.findUser/i,
      /ad\.authenticate/i,
      /ldapFilter/i,
      /ldapClient/i,
      /ldapjs/i
    ];
    
    for (let i = 0; i < lines.length; i++) {
      for (const pattern of patterns) {
        if (pattern.test(lines[i])) {
          // Check for unsafe LDAP usage
          const hasDynamicInput = (
            lines[i].includes('${') || 
            lines[i].includes('req.') || 
            lines[i].includes('params') || 
            lines[i].includes('query') || 
            lines[i].includes('body') ||
            lines[i].includes('user')
          );
          
          const hasSanitization = (
            content.includes('escape') || 
            content.includes('sanitize') || 
            content.includes('validate')
          );
          
          if (hasDynamicInput && !hasSanitization) {
            const startLine = Math.max(0, i - 3);
            const endLine = Math.min(lines.length - 1, i + 3);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            const remediation = `Prevent LDAP injection by properly sanitizing and escaping user input:

\`\`\`javascript
// VULNERABLE CODE:
const username = req.body.username;
const filter = '(uid=' + username + ')';
ldapClient.search('dc=example,dc=com', { filter: filter }, (err, res) => {
  // Process LDAP results
});

// SECURE CODE:
const ldap = require('ldapjs');
const username = req.body.username;

// Function to escape special LDAP filter characters
function escapeLDAPFilter(input) {
  if (!input) return input;
  return input
    .replace(/\\\\\\\/g, '\\\\5c')  // escape backslash
    .replace(/\\(/g, '\\\\28')      // escape left parenthesis
    .replace(/\\)/g, '\\\\29')      // escape right parenthesis
    .replace(/\\*/g, '\\\\2a')      // escape asterisk
    .replace(/\\\\0/g, '\\\\00');   // escape NULL
}

// Properly escaped filter
const escapedUsername = escapeLDAPFilter(username);
const filter = \`(uid=\${escapedUsername})\`;

// Alternative: Use proper parameterization with ldapjs
const filter = new ldap.EqualityFilter({
  attribute: 'uid',
  value: username
});

ldapClient.search('dc=example,dc=com', { filter: filter }, (err, res) => {
  // Process LDAP results
});
\`\`\`

Additional security measures:
1. Use proper LDAP authentication mechanisms
2. Implement input validation with strict character allowlists
3. Apply the principle of least privilege for LDAP connections
4. Consider using prepared statements or parameterized filters
5. Use a Web Application Firewall (WAF) as an additional layer of protection`;
            
            console.log(`LDAP Injection Agent: Found vulnerability at line ${i + 1} in ${filePath}`);
            
            // Default vulnerability that will be reported
            const defaultVulnerability = {
              repositoryId: 0, // Placeholder, will be set later
              type: "LDAP Injection",
              severity: "critical" as const,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: "LDAP injection vulnerability detected. The application constructs LDAP queries using unsanitized user input, which could allow attackers to manipulate the query structure and gain unauthorized access to sensitive information.",
              references: "OWASP: LDAP Injection Prevention Cheat Sheet\nCWE-90: Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')\nMITRE ATT&CK: T1212 - Exploitation for Credential Access",
              status: "open" as const
            };
            
            // Try AI enhancement
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'ldap-injection',
                'Analyzing for LDAP injection vulnerabilities'
              );
              
              // Use AI analysis to enhance the vulnerability report if available
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `LDAP injection vulnerability detected. ${aiAnalysis.explanation}`;
              }
            } catch (error) {
              console.error(`LDAP Injection Agent: AI analysis failed for ${filePath}:`, error);
            }
            
            // Always report the vulnerability if pattern matches
            vulnerabilities.push(defaultVulnerability);
            
            break;
          }
        }
      }
    }
    
    console.log(`LDAP Injection Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};