import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * TemplateInjectionAgent
 * Detects template injection vulnerabilities with AI-enhanced analysis
 */
export const TemplateInjectionAgent: AnalysisAgent = {
  name: "TemplateInjectionAgent",
  description: "Detects template injection vulnerabilities with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    const lines = content.split('\n');
    
    console.log(`Template Injection Agent: Analyzing ${filePath}`);
    
    // Check for use of template engines
    const templateEngines = [
      /handlebars/i,
      /mustache/i,
      /ejs/i,
      /pug/i,
      /jade/i,
      /nunjucks/i,
      /dot/i,
      /twig/i,
      /liquid/i,
      /template/i,
      /render/i,
      /compile/i,
      /eval/i,
      /new\s+Function/i,
      /Vue/i,
      /lodash\.template/i,
      /\$\{.*\}/
    ];
    
    let usesTemplates = false;
    for (const pattern of templateEngines) {
      if (pattern.test(content)) {
        usesTemplates = true;
        break;
      }
    }
    
    if (!usesTemplates) {
      return vulnerabilities;
    }
    
    const dangerousPatterns = [
      /\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /\.compile\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /eval\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /new\s+Function\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /handlebars\.compile\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /mustache\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /ejs\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /pug\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /jade\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /nunjucks\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /twig\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /liquid\.render\s*\(\s*.*(?:req\.(?:body|query|params)|user\s*\-*input)/i,
      /\$\{(?:req\.(?:body|query|params)|user\s*\-*input)/i
    ];
    
    for (let i = 0; i < lines.length; i++) {
      for (const pattern of dangerousPatterns) {
        if (pattern.test(lines[i])) {
          const startLine = Math.max(0, i - 3);
          const endLine = Math.min(lines.length - 1, i + 3);
          const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
          
          const remediation = `Prevent template injection by properly sanitizing user input:

\`\`\`javascript
// VULNERABLE CODE:
app.get('/greeting', (req, res) => {
  const name = req.query.name;
  const template = \`<h1>Hello, \${name}!</h1>\`;
  res.send(template);  // If name contains JS expressions, they will be evaluated
});

// SECURE CODE:
const handlebars = require('handlebars');
const escapeHTML = require('escape-html');

app.get('/greeting', (req, res) => {
  // Option 1: Escape the user input before placing it in the template
  const name = escapeHTML(req.query.name);
  const template = \`<h1>Hello, \${name}!</h1>\`;
  res.send(template);
  
  // Option 2: Use a template engine with context separation
  const templateSource = '<h1>Hello, {{name}}!</h1>';
  const compiledTemplate = handlebars.compile(templateSource);
  
  // Explicitly pass user data as a context object
  // This keeps the template syntax and data separate
  const html = compiledTemplate({ name: req.query.name });
  res.send(html);
});

// For frameworks like Express + EJS:
app.set('view engine', 'ejs');
app.get('/greeting', (req, res) => {
  // Pass user data as a variable to a predefined template
  // Don't let users control the template itself
  res.render('greeting', { name: req.query.name });
});
\`\`\`

Additional security measures:
1. Never allow users to provide template syntax or control the template structure
2. Use Content Security Policy (CSP) headers to prevent script execution
3. Consider template engines with strict sandboxing
4. Apply input validation with allowlists for accepted input patterns
5. Use safe template context that prevents accessing dangerous methods/properties`;
          
          console.log(`Template Injection Agent: Found vulnerability at line ${i + 1} in ${filePath}`);
          
          // Default vulnerability that will be reported
          const defaultVulnerability = {
            repositoryId: 0, // Placeholder, will be set later
            type: "Template Injection",
            severity: "critical" as const,
            path: filePath,
            lineStart: startLine + 1,
            lineEnd: endLine + 1,
            vulnerableCode,
            remediation,
            description: "Template injection vulnerability detected. The application incorporates user-controlled input directly into templates that are then compiled and rendered, potentially allowing attackers to execute arbitrary code on the server.",
            references: "OWASP: Server-Side Template Injection\nCWE-94: Improper Control of Generation of Code ('Code Injection')\nPortSwigger Research: Template Injection\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
            status: "open" as const
          };
          
          // Try AI enhancement
          try {
            const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
              vulnerableCode,
              filePath,
              'template-injection',
              'Analyzing for template injection vulnerabilities'
            );
            
            // Use AI analysis to enhance the vulnerability report if available
            if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
              defaultVulnerability.remediation = aiAnalysis.remediation;
              defaultVulnerability.description = `Template injection vulnerability detected. ${aiAnalysis.explanation}`;
            }
          } catch (error) {
            console.error(`Template Injection Agent: AI analysis failed for ${filePath}:`, error);
          }
          
          // Always report the vulnerability if pattern matches
          vulnerabilities.push(defaultVulnerability);
          
          break;
        }
      }
    }
    
    console.log(`Template Injection Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};