import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * Interface for XSS check results
 */
interface XssCheck {
  lineIndex: number;
  context: string;
}

/**
 * Check if content contains reflected XSS patterns
 */
function hasReflectedXssPattern(content: string): boolean {
  return /res\.send|res\.write|res\.end|res\.render|echo\s+.*\$_GET|\$\{.*req\.(body|query|params).*\}|response\.write|print\(\s*.*request/i.test(content);
}

/**
 * Check if content contains DOM-based XSS patterns
 */
function hasDomXssPattern(content: string): boolean {
  return /document\.write|innerHTML|outerHTML|insertAdjacentHTML|eval\s*\(|setTimeout\s*\(\s*['"\`]|setInterval\s*\(\s*['"\`]|new\s+Function|dangerouslySetInnerHTML/i.test(content);
}

/**
 * Check if content contains template-based XSS patterns
 */
function hasTemplateXssPattern(content: string): boolean {
  return /\[innerHTML\]|\[innerHtml\]|ng-bind-html|bypassSecurityTrustHtml|v-html|\{\{\{|\{%\s*autoescape\s+false\s*%\}/i.test(content);
}

/**
 * Get framework-specific XSS remediation based on file type
 */
function getFrameworkSpecificRemediation(filePath: string): string {
  if (filePath.endsWith('.jsx') || filePath.endsWith('.tsx')) {
    return getReactRemediation();
  } else if (filePath.endsWith('.vue')) {
    return getVueRemediation();
  } else if (filePath.includes('angular') || filePath.endsWith('.component.ts')) {
    return getAngularRemediation();
  } else if (filePath.endsWith('.js') || filePath.endsWith('.ts')) {
    return getNodeJsRemediation();
  } else if (filePath.endsWith('.php')) {
    return getPhpRemediation();
  } else {
    return getGenericXssRemediation();
  }
}

/**
 * XssDetectionAgent
 * Advanced detection of Cross-Site Scripting (XSS) vulnerabilities
 */
export const XssDetectionAgent: AnalysisAgent = {
  name: "XssDetectionAgent",
  description: "Advanced Cross-Site Scripting (XSS) vulnerability detection",
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to have XSS issues
    if (!isWebRelatedFile(filePath, content)) {
      return vulnerabilities;
    }
    
    const lines = content.split('\n');
    
    // Check for reflected XSS (user input directly output to responses)
    if (hasReflectedXssPattern(content)) {
      const lineIndex = findPatternLine(lines, 
        /res\.send|res\.write|res\.end|res\.render|echo\s+.*\$_GET|\$\{.*req\.(body|query|params).*\}/i);
      
      if (lineIndex >= 0) {
        const startLine = Math.max(0, lineIndex - 3);
        const endLine = Math.min(lines.length - 1, lineIndex + 3);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        try {
          // Use AI to analyze and provide remediation
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'xss-reflected',
            'Analyzing for reflected XSS vulnerabilities where user input is output to HTML responses'
          );
          
          if (aiAnalysis.isVulnerable) {
            vulnerabilities.push({
              repositoryId: 0,
              type: "Cross-Site Scripting (Reflected)",
              severity: "critical",
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation: aiAnalysis.remediation || getFrameworkSpecificRemediation(filePath),
              description: aiAnalysis.explanation || "Reflected XSS vulnerability detected. The application outputs user-controlled data to HTML without proper encoding or sanitization, allowing attackers to inject and execute malicious scripts in users' browsers.",
              references: "OWASP: Cross-Site Scripting Prevention Cheat Sheet\nCWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
              status: "open"
            });
          }
        } catch (error) {
          // Fallback to pattern-based detection if AI analysis fails
          console.error("AI analysis failed for XSS detection:", error);
          
          vulnerabilities.push({
            repositoryId: 0,
            type: "Cross-Site Scripting (Reflected)",
            severity: "critical",
            path: filePath,
            lineStart: startLine + 1,
            lineEnd: endLine + 1,
            vulnerableCode,
            remediation: getFrameworkSpecificRemediation(filePath),
            description: "Reflected XSS vulnerability detected. The application outputs user-controlled data to HTML without proper encoding or sanitization, allowing attackers to inject and execute malicious scripts in users' browsers.",
            references: "OWASP: Cross-Site Scripting Prevention Cheat Sheet\nCWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
            status: "open"
          });
        }
      }
    }
    
    // Check for DOM-based XSS (manipulating DOM with user-controlled data)
    if (hasDomXssPattern(content)) {
      const lineIndex = findPatternLine(lines, 
        /innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\s*\(|dangerouslySetInnerHTML/i);
      
      if (lineIndex >= 0) {
        const startLine = Math.max(0, lineIndex - 3);
        const endLine = Math.min(lines.length - 1, lineIndex + 3);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        try {
          // Use AI to analyze and provide remediation
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'xss-dom',
            'Analyzing for DOM-based XSS vulnerabilities where user-controllable data is used to manipulate the DOM'
          );
          
          if (aiAnalysis.isVulnerable) {
            vulnerabilities.push({
              repositoryId: 0,
              type: "Cross-Site Scripting (DOM-based)",
              severity: "high",
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation: aiAnalysis.remediation || getFrameworkSpecificRemediation(filePath),
              description: aiAnalysis.explanation || "DOM-based XSS vulnerability detected. The application manipulates the DOM using potentially untrusted data, allowing attackers to inject and execute malicious scripts in users' browsers.",
              references: "OWASP: DOM-based XSS Prevention Cheat Sheet\nCWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
              status: "open"
            });
          }
        } catch (error) {
          // Fallback to pattern-based detection if AI analysis fails
          console.error("AI analysis failed for XSS detection:", error);
          
          vulnerabilities.push({
            repositoryId: 0,
            type: "Cross-Site Scripting (DOM-based)",
            severity: "high",
            path: filePath,
            lineStart: startLine + 1,
            lineEnd: endLine + 1,
            vulnerableCode,
            remediation: getFrameworkSpecificRemediation(filePath),
            description: "DOM-based XSS vulnerability detected. The application manipulates the DOM using potentially untrusted data, allowing attackers to inject and execute malicious scripts in users' browsers.",
            references: "OWASP: DOM-based XSS Prevention Cheat Sheet\nCWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
            status: "open"
          });
        }
      }
    }
    
    // Check for framework-specific template XSS
    if (hasTemplateXssPattern(content)) {
      const lineIndex = findPatternLine(lines, 
        /v-html|ng-bind-html|\[innerHTML\]|\{\{\{/i);
      
      if (lineIndex >= 0) {
        const startLine = Math.max(0, lineIndex - 3);
        const endLine = Math.min(lines.length - 1, lineIndex + 3);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        try {
          // Use AI to analyze and provide remediation
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'xss-template',
            'Analyzing for template-based XSS vulnerabilities where unsafe template rendering occurs'
          );
          
          if (aiAnalysis.isVulnerable) {
            vulnerabilities.push({
              repositoryId: 0,
              type: "Cross-Site Scripting (Template)",
              severity: "critical",
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation: aiAnalysis.remediation || getFrameworkSpecificRemediation(filePath),
              description: aiAnalysis.explanation || "Template-based XSS vulnerability detected. The application renders HTML from templates with insufficient sanitization, allowing attackers to inject and execute malicious scripts.",
              references: "OWASP: Cross-Site Scripting Prevention Cheat Sheet\nCWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
              status: "open"
            });
          }
        } catch (error) {
          // Fallback to pattern-based detection if AI analysis fails
          console.error("AI analysis failed for XSS detection:", error);
          
          vulnerabilities.push({
            repositoryId: 0,
            type: "Cross-Site Scripting (Template)",
            severity: "critical",
            path: filePath,
            lineStart: startLine + 1,
            lineEnd: endLine + 1,
            vulnerableCode,
            remediation: getFrameworkSpecificRemediation(filePath),
            description: "Template-based XSS vulnerability detected. The application renders HTML from templates with insufficient sanitization, allowing attackers to inject and execute malicious scripts.",
            references: "OWASP: Cross-Site Scripting Prevention Cheat Sheet\nCWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\nMITRE ATT&CK: T1059.007 - Command and Scripting Interpreter: JavaScript",
            status: "open"
          });
        }
      }
    }
    
    return vulnerabilities;
  }
};

/**
 * Helper function to find a pattern in code lines
 */
function findPatternLine(lines: string[], pattern: RegExp): number {
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      return i;
    }
  }
  return -1;
}

/**
 * Check if file is web-related for XSS analysis
 */
function isWebRelatedFile(filePath: string, content: string): boolean {
  // Check file extension
  const webExtensions = ['.html', '.htm', '.js', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.php', '.cshtml', '.jsp', '.asp', '.aspx'];
  const fileExt = filePath.substring(filePath.lastIndexOf('.')).toLowerCase();
  const isWebFile = webExtensions.includes(fileExt);
  
  // Check file content for web-related keywords
  const hasWebContent = /html|dom|document|innerHTML|outerHTML|render|template|component|react|vue|angular|svelte|browser|window|location/i.test(content);
  
  return isWebFile || hasWebContent;
}

/**
 * Detect Reflected XSS vulnerabilities
 */
function detectReflectedXss(lines: string[], filePath: string): XssCheck[] {
  const checks: XssCheck[] = [];
  const reflectedPatterns = [
    // Express.js patterns
    /res\.send\s*\(\s*.*req\.(body|query|params)/i,
    /res\.write\s*\(\s*.*req\.(body|query|params)/i,
    /res\.end\s*\(\s*.*req\.(body|query|params)/i,
    /res\.render\s*\(\s*.*,\s*\{.*:.*req\.(body|query|params)/i,
    
    // General patterns
    /response\.write\s*\(\s*.*request\./i,
    /echo\s+.*\$_GET/i,
    /echo\s+.*\$_POST/i,
    /echo\s+.*\$_REQUEST/i,
    /print\s*\(\s*.*request\./i,
    
    // Template string with user input
    /\`.*\$\{.*req\.(body|query|params).*\}.*\`/i,
    
    // HTML literal with user input
    /<[^>]*>\s*\$\{.*req\.(body|query|params).*\}/i
  ];
  
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of reflectedPatterns) {
      if (pattern.test(lines[i])) {
        // Check if there's any sanitization or encoding nearby
        const contextLines = lines.slice(Math.max(0, i - 5), Math.min(lines.length, i + 5)).join('\n');
        if (!hasXssSanitization(contextLines)) {
          checks.push({
            lineIndex: i,
            context: pattern.source
          });
          break;
        }
      }
    }
  }
  
  return checks;
}

/**
 * Detect Stored XSS vulnerabilities
 */
function detectStoredXss(lines: string[], filePath: string): XssCheck[] {
  const checks: XssCheck[] = [];
  const storedPatterns = [
    // DB data sent to client
    /res\.send\s*\(\s*.*result/i,
    /res\.render\s*\(\s*.*,\s*\{.*:.*data/i,
    /res\.render\s*\(\s*.*,\s*\{.*:.*result/i,
    /res\.render\s*\(\s*.*,\s*\{.*:.*user/i,
    /res\.render\s*\(\s*.*,\s*\{.*:.*row/i,
    /res\.json\s*\(\s*.*data/i,
    
    // Template string with DB data
    /\`.*\$\{.*data.*\}.*\`/i,
    /\`.*\$\{.*user.*\}.*\`/i,
    /\`.*\$\{.*result.*\}.*\`/i,
    
    // HTML with DB data
    /<[^>]*>\s*\$\{.*data.*\}/i,
    /<[^>]*>\s*\$\{.*user.*\}/i,
    /<[^>]*>\s*\$\{.*result.*\}/i
  ];
  
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of storedPatterns) {
      if (pattern.test(lines[i])) {
        // Look for DB operations in previous lines
        const prevLines = lines.slice(Math.max(0, i - 20), i).join('\n');
        if (prevLines.match(/find|select|query|get|fetch/i)) {
          // Check if there's any sanitization or encoding
          const contextLines = lines.slice(Math.max(0, i - 5), Math.min(lines.length, i + 5)).join('\n');
          if (!hasXssSanitization(contextLines)) {
            checks.push({
              lineIndex: i,
              context: pattern.source
            });
            break;
          }
        }
      }
    }
  }
  
  return checks;
}

/**
 * Detect DOM-based XSS vulnerabilities
 */
function detectDomXss(lines: string[], filePath: string): XssCheck[] {
  const checks: XssCheck[] = [];
  const domPatterns = [
    // Direct DOM manipulation
    /document\.write\s*\(/i,
    /\.innerHTML\s*=/i,
    /\.outerHTML\s*=/i,
    /\.insertAdjacentHTML\s*\(/i,
    /\$\s*\(\s*.*\s*\)\.html\s*\(/i,
    
    // Eval-like functions
    /eval\s*\(/i,
    /setTimeout\s*\(\s*['"\`]/i,
    /setInterval\s*\(\s*['"\`]/i,
    /new\s+Function\s*\(/i,
    
    // Dangerous DOM sources + sinks
    /document\.URL.*innerHTML/i,
    /location\.hash.*innerHTML/i,
    /document\.referrer.*innerHTML/i,
    /window\.name.*innerHTML/i,
    
    // React dangerouslySetInnerHTML
    /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/i
  ];
  
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of domPatterns) {
      if (pattern.test(lines[i])) {
        // Check if there's any sanitization or encoding
        const contextLines = lines.slice(Math.max(0, i - 5), Math.min(lines.length, i + 5)).join('\n');
        if (!hasXssSanitization(contextLines)) {
          checks.push({
            lineIndex: i,
            context: pattern.source
          });
          break;
        }
      }
    }
  }
  
  return checks;
}

/**
 * Detect Template-based XSS vulnerabilities
 */
function detectTemplateXss(lines: string[], filePath: string): XssCheck[] {
  const checks: XssCheck[] = [];
  const templatePatterns = [
    // Angular
    /\[innerHTML\]\s*=/i,
    /\[innerHtml\]\s*=/i,
    /ng-bind-html\s*=/i,
    /bypassSecurityTrustHtml/i,
    
    // Vue
    /v-html\s*=/i,
    
    // Other template engines
    /\{\{\{\s*.*\s*\}\}\}/i,  // Triple curly braces in Handlebars/Mustache
    /\{%\s*autoescape\s+false\s*%\}/i  // Disabling autoescape in Jinja/Nunjucks/Twig
  ];
  
  for (let i = 0; i < lines.length; i++) {
    for (const pattern of templatePatterns) {
      if (pattern.test(lines[i])) {
        // Check if there's any sanitization or encoding
        const contextLines = lines.slice(Math.max(0, i - 5), Math.min(lines.length, i + 5)).join('\n');
        if (!hasXssSanitization(contextLines)) {
          checks.push({
            lineIndex: i,
            context: pattern.source
          });
          break;
        }
      }
    }
  }
  
  return checks;
}

/**
 * Check if proper XSS sanitization is being used
 */
function hasXssSanitization(code: string): boolean {
  const sanitizationPatterns = [
    /escapeHTML/i,
    /escape/i,
    /sanitize/i,
    /encode/i,
    /DOMPurify/i,
    /htmlspecialchars/i,
    /createTextNode/i,
    /textContent/i,
    /encodeURIComponent/i,
    /markupSafe/i,
    /xssSanitize/i,
    /angular\.copy/i,
    /ngSanitize/i,
    /v-text/i,
    /React\.Fragment/i
  ];
  
  for (const pattern of sanitizationPatterns) {
    if (pattern.test(code)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Get remediation based on XSS type and context
 */
function getXssRemediation(xssType: string, context: string, filePath: string): string {
  let baseRemediation = "";
  
  if (filePath.endsWith('.jsx') || filePath.endsWith('.tsx') || context.includes('React')) {
    baseRemediation = getReactRemediation();
  } else if (filePath.endsWith('.vue') || context.includes('Vue')) {
    baseRemediation = getVueRemediation();
  } else if (context.includes('Angular') || context.includes('ng-')) {
    baseRemediation = getAngularRemediation();
  } else if (filePath.endsWith('.js') || filePath.endsWith('.ts')) {
    baseRemediation = getNodeJsRemediation();
  } else if (filePath.endsWith('.php')) {
    baseRemediation = getPhpRemediation();
  } else {
    baseRemediation = getGenericXssRemediation();
  }
  
  return baseRemediation;
}

/**
 * Get React-specific XSS remediation
 */
function getReactRemediation(): string {
  return `Prevent XSS in React applications:

\`\`\`jsx
// VULNERABLE CODE:
function UserProfile({ user }) {
  return <div dangerouslySetInnerHTML={{ __html: user.bio }} />;
}

// SECURE CODE:
function UserProfile({ user }) {
  // React automatically escapes variables in JSX
  return <div>{user.bio}</div>;
}

// For rendering HTML content safely:
import DOMPurify from 'dompurify';

function UserProfile({ user }) {
  const sanitizedHtml = DOMPurify.sanitize(user.bio);
  
  return <div dangerouslySetInnerHTML={{ __html: sanitizedHtml }} />;
}

// For URLs, use URL validation:
function UserLink({ user }) {
  // Validate URL before rendering
  const isValidUrl = (url) => {
    try {
      const parsed = new URL(url);
      return ['http:', 'https:'].includes(parsed.protocol);
    } catch (e) {
      return false;
    }
  };
  
  return (
    <a href={isValidUrl(user.website) ? user.website : '#'}>
      {user.name}'s Website
    </a>
  );
}
\`\`\`

Additional security measures:
1. Use Content Security Policy (CSP) headers
2. Always use React's built-in escaping through JSX syntax
3. For dynamic attributes like 'href', validate values before use
4. Avoid using 'dangerouslySetInnerHTML' when possible
5. Consider using React libraries like 'react-sanitized-html'`;
}

/**
 * Get Vue-specific XSS remediation
 */
function getVueRemediation(): string {
  return `Prevent XSS in Vue.js applications:

\`\`\`vue
<!-- VULNERABLE CODE: -->
<template>
  <div v-html="userContent"></div>
</template>

<!-- SECURE CODE: -->
<template>
  <!-- Vue automatically escapes mustache interpolations -->
  <div>{{ userContent }}</div>
</template>

<!-- For cases where HTML rendering is necessary: -->
<template>
  <div v-html="sanitizedContent"></div>
</template>

<script>
import DOMPurify from 'dompurify';

export default {
  computed: {
    sanitizedContent() {
      return DOMPurify.sanitize(this.userContent);
    }
  }
}
</script>

<!-- For URL attributes: -->
<template>
  <a :href="safeUrl">User's Website</a>
</template>

<script>
export default {
  computed: {
    safeUrl() {
      // Validate URL before using
      const url = this.userWebsite;
      try {
        const parsed = new URL(url);
        return ['http:', 'https:'].includes(parsed.protocol) ? url : '#';
      } catch (e) {
        return '#';
      }
    }
  }
}
</script>
\`\`\`

Additional security measures:
1. Use Content Security Policy (CSP) headers
2. Prefer using mustache syntax {{ }} which auto-escapes content
3. Use v-bind for attributes rather than direct interpolation
4. Avoid v-html whenever possible
5. Consider Vue-specific sanitization libraries`;
}

/**
 * Get Angular-specific XSS remediation
 */
function getAngularRemediation(): string {
  return `Prevent XSS in Angular applications:

\`\`\`typescript
// VULNERABLE CODE:
@Component({
  template: \`<div [innerHTML]="userContent"></div>\`
})
class UserProfileComponent {
  userContent: string;
}

// SECURE CODE:
// Angular automatically sanitizes content bound with [innerHTML]
// but it's still safer to avoid it when possible
@Component({
  template: \`<div>{{userContent}}</div>\`
})
class UserProfileComponent {
  userContent: string;
}

// For cases where you need to bypass Angular's sanitization:
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';

@Component({
  template: \`<div [innerHTML]="safeUserContent"></div>\`
})
class UserProfileComponent {
  userContent: string;
  safeUserContent: SafeHtml;
  
  constructor(private sanitizer: DomSanitizer) {}
  
  ngOnInit() {
    // Still risky - only use when you fully trust the HTML
    // or have sanitized it yourself with DOMPurify
    this.safeUserContent = this.sanitizer.bypassSecurityTrustHtml(this.userContent);
  }
}

// For URLs:
@Component({
  template: \`<a [href]="safeUrl">User's Website</a>\`
})
class UserProfileComponent {
  userWebsite: string;
  safeUrl: SafeUrl;
  
  constructor(private sanitizer: DomSanitizer) {}
  
  ngOnInit() {
    // Validate URL before sanitizing
    if (this.isValidUrl(this.userWebsite)) {
      this.safeUrl = this.sanitizer.bypassSecurityTrustUrl(this.userWebsite);
    } else {
      this.safeUrl = '#';
    }
  }
  
  private isValidUrl(url: string): boolean {
    try {
      const parsed = new URL(url);
      return ['http:', 'https:'].includes(parsed.protocol);
    } catch (e) {
      return false;
    }
  }
}
\`\`\`

Additional security measures:
1. Use Content Security Policy (CSP) headers
2. Prefer interpolation syntax {{ }} which auto-escapes content
3. Use Angular's built-in sanitization for dynamic binding
4. Be cautious with bypassSecurityTrust* methods
5. Consider server-side pre-rendering for sensitive content`;
}

/**
 * Get Node.js-specific XSS remediation
 */
function getNodeJsRemediation(): string {
  return `Prevent XSS in Node.js web applications:

\`\`\`javascript
// VULNERABLE CODE:
app.get('/profile', (req, res) => {
  const userInput = req.query.username;
  res.send(\`<h1>Welcome, \${userInput}!</h1>\`);
});

// SECURE CODE - Using Express with a template engine:
const express = require('express');
const app = express();
app.set('view engine', 'ejs');

app.get('/profile', (req, res) => {
  const username = req.query.username;
  // EJS automatically escapes variables
  res.render('profile', { username });
});

// SECURE CODE - Using direct HTML encoding:
const escapeHtml = require('escape-html');

app.get('/profile', (req, res) => {
  const userInput = escapeHtml(req.query.username);
  res.send(\`<h1>Welcome, \${userInput}!</h1>\`);
});

// SECURE CODE - Using a sanitization library:
const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');
const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

app.get('/profile', (req, res) => {
  let userInput = req.query.username;
  // Only if you need to allow some HTML:
  userInput = DOMPurify.sanitize(userInput);
  res.send(\`<h1>Welcome, \${userInput}!</h1>\`);
});

// SECURE CODE - Using Content-Security-Policy:
app.use((req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; object-src 'none'"
  );
  next();
});
\`\`\`

Additional security measures:
1. Use template engines that auto-escape content (EJS, Pug, Handlebars)
2. Implement Content-Security-Policy headers
3. Use CSRF tokens for forms and state-changing operations
4. Consider using helmet.js for security headers
5. Validate and sanitize all user inputs`;
}

/**
 * Get PHP-specific XSS remediation
 */
function getPhpRemediation(): string {
  return `Prevent XSS in PHP applications:

\`\`\`php
// VULNERABLE CODE:
<?php
$username = $_GET['username'];
echo "<h1>Welcome, $username!</h1>";
?>

// SECURE CODE - Using htmlspecialchars:
<?php
$username = htmlspecialchars($_GET['username'], ENT_QUOTES, 'UTF-8');
echo "<h1>Welcome, $username!</h1>";
?>

// SECURE CODE - Using a template engine like Twig:
<?php
// In your controller
$loader = new \\Twig\\Loader\\FilesystemLoader('/path/to/templates');
$twig = new \\Twig\\Environment($loader);
echo $twig->render('profile.html.twig', ['username' => $_GET['username']]);
?>

{# In your template file profile.html.twig #}
<h1>Welcome, {{ username }}</h1>

// SECURE CODE - Setting security headers:
<?php
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'");
?>

// SECURE CODE - Using a filtering library:
<?php
require_once 'vendor/autoload.php';
use voku\\helper\\AntiXSS;

$antiXss = new AntiXSS();
$username = $antiXss->xss_clean($_GET['username']);
echo "<h1>Welcome, $username!</h1>";
?>
\`\`\`

Additional security measures:
1. Always use htmlspecialchars() before outputting data
2. Consider using dedicated HTML purifiers like HTMLPurifier
3. Implement Content-Security-Policy headers
4. Use modern PHP frameworks that handle escaping automatically
5. Validate user input with filter_input() and filter_var()`;
}

/**
 * Get generic XSS remediation
 */
function getGenericXssRemediation(): string {
  return `Prevent Cross-Site Scripting (XSS) vulnerabilities:

1. Output Encoding
\`\`\`
// Always encode/escape data before inserting it into HTML
// For HTML context:
const inputValue = "user data";
const safeHtml = escapeHtml(inputValue);

// For JavaScript context:
const safeJs = escapeJs(inputValue);

// For URL context:
const safeUrl = encodeURIComponent(inputValue);
\`\`\`

2. Content Security Policy (CSP)
\`\`\`
// Add this HTTP header to your responses
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'
\`\`\`

3. Use Framework Auto-Escaping
\`\`\`
// Most modern frameworks automatically escape output:
// React: <div>{inputValue}</div>
// Vue: <div>{{ inputValue }}</div>
// Angular: <div>{{ inputValue }}</div>
// Template engines: <%= inputValue %>
\`\`\`

4. HTML Sanitization Libraries
\`\`\`
// Use DOMPurify to clean HTML content
import DOMPurify from 'dompurify';
const clean = DOMPurify.sanitize(dirtyHtml);
\`\`\`

5. Context-Specific Escaping
\`\`\`
// Assume we have user input:
const userInput = "potentially unsafe input";

// For HTML elements:
element.textContent = userInput; // Safe - auto-escapes

// For attributes:
element.setAttribute('data-info', userInput); // Safe for most attributes

// For JavaScript events, avoid directly embedding user input:
// DON'T: <button onclick="alert('" + userInput + "')">Click me</button>
// DO: Attach event listeners programmatically instead
\`\`\`

Additional security measures:
1. Consider using existing sanitization libraries
2. Validate input on both client and server sides
3. Use HTTPOnly cookies to prevent cookie theft via XSS
4. Implement proper Content Type headers
5. Keep your frameworks and libraries updated
6. Use security-focused linting rules`;
}