import { AnalysisAgent } from '../github';
import { InsertVulnerability } from '@shared/schema';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * Cross-Site Request Forgery (CSRF) Detection Agent
 * 
 * Identifies CSRF vulnerabilities in web applications where state-changing operations 
 * can be performed without proper validation of the request origin.
 * 
 * CSRF attacks trick users into making unintended requests to a website where they're 
 * authenticated, potentially leading to unauthorized actions being performed on their behalf.
 */
export const CsrfDetectionAgent: AnalysisAgent = {
  name: 'CSRF Detection',
  description: 'Identifies Cross-Site Request Forgery vulnerabilities in web applications',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain CSRF issues
    if (!isRelevantFile(filePath, content)) {
      return vulnerabilities;
    }

    // Get all lines of the file
    const lines = content.split('\n');
    
    // Check for state-changing endpoints without CSRF protection
    const csrfIssues = detectCsrfIssues(lines, filePath, content);
    
    for (const issue of csrfIssues) {
      const contextLines = getContextLines(lines, issue.lineIndex, 5);
      const vulnerableCode = contextLines.join('\n');
      
      try {
        // Use AI to validate vulnerability and provide additional context
        const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
          vulnerableCode,
          filePath,
          'csrf',
          'Checking for Cross-Site Request Forgery vulnerabilities in state-changing operations'
        );
        
        if (aiAnalysis.isVulnerable) {
          vulnerabilities.push({
            repositoryId: 0, // Will be set by the caller
            type: 'Cross-Site Request Forgery (CSRF)',
            severity: 'high',
            path: filePath,
            lineStart: Math.max(1, issue.lineIndex - 5 + 1),
            lineEnd: Math.min(lines.length, issue.lineIndex + 5 + 1),
            vulnerableCode,
            remediation: getCsrfRemediation(filePath),
            description: `CSRF vulnerability detected. ${aiAnalysis.explanation}`,
            references: 'https://owasp.org/www-community/attacks/csrf',
            status: 'open'
          });
        }
      } catch (error) {
        console.error(`Error analyzing CSRF with AI for ${filePath}:`, error);
        
        // Fallback to pattern-based detection
        vulnerabilities.push({
          repositoryId: 0, // Will be set by the caller
          type: 'Cross-Site Request Forgery (CSRF)',
          severity: 'high',
          path: filePath,
          lineStart: Math.max(1, issue.lineIndex - 5 + 1),
          lineEnd: Math.min(lines.length, issue.lineIndex + 5 + 1),
          vulnerableCode,
          remediation: getCsrfRemediation(filePath),
          description: `Potential CSRF vulnerability detected. The application appears to have state-changing endpoints (${issue.type}) that don't implement proper CSRF protection.`,
          references: 'https://owasp.org/www-community/attacks/csrf',
          status: 'open'
        });
      }
    }
    
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for CSRF analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension
  const isRelevantExtension = /\.(js|ts|jsx|tsx|php|py|rb|java|scala|cs|go)$/i.test(filePath);
  
  // Skip test files and documentation
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss)$/i.test(filePath);
  
  if (!isRelevantExtension || isTestFile || isDocFile) {
    return false;
  }
  
  // Check if file contains web route/controller patterns
  return hasWebRoutesOrControllers(content);
}

/**
 * Check if content contains web route or controller patterns
 */
function hasWebRoutesOrControllers(content: string): boolean {
  const webPatterns = [
    // Express.js
    /\bapp\.(post|put|delete|patch|all)\s*\(/i,
    /\brouter\.(post|put|delete|patch|all)\s*\(/i,
    
    // Fastify
    /\bfastify\.(post|put|delete|patch|all)\s*\(/i,
    
    // Koa.js
    /\brouter\.(post|put|delete|patch|all)\s*\(/i,
    
    // Next.js/React API routes
    /\bexport\s+(?:async\s+)?function\s+(?:POST|PUT|DELETE|PATCH)\s*\(/i,
    /\bhandler\.(post|put|delete|patch|all)\s*\(/i,
    
    // Spring (Java)
    /\b@(PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(/i,
    
    // Django (Python)
    /\burls?\s*\(/i,
    /\bdef\s+post\s*\(/i,
    /\bdef\s+put\s*\(/i,
    /\bdef\s+delete\s*\(/i,
    /\bdef\s+patch\s*\(/i,
    
    // Flask (Python)
    /\b@app\.route\s*\(/i,
    /\b@blueprint\.route\s*\(/i,
    
    // Ruby on Rails
    /\bpost\s+['"]\/\w+['"]/i,
    /\bput\s+['"]\/\w+['"]/i,
    /\bdelete\s+['"]\/\w+['"]/i,
    /\bpatch\s+['"]\/\w+['"]/i,
    /\bdef\s+create\b/i,
    /\bdef\s+update\b/i,
    /\bdef\s+destroy\b/i,
    
    // Laravel (PHP)
    /\bRoute::(post|put|delete|patch|resource)\s*\(/i,
    
    // ASP.NET (C#)
    /\b\[Http(Post|Put|Delete|Patch)\]/i,
    /\broutes\.Map(Post|Put|Delete|Patch)\s*\(/i,
    
    // General patterns
    /\b(controller|routes?|api|endpoints?)\b/i
  ];
  
  return webPatterns.some(pattern => pattern.test(content));
}

/**
 * Detect CSRF issues in code
 */
function detectCsrfIssues(lines: string[], filePath: string, content: string): Array<{ lineIndex: number, type: string }> {
  const csrfIssues: Array<{ lineIndex: number, type: string }> = [];
  
  // Don't analyze files that already have CSRF protection
  if (hasCsrfProtection(content)) {
    return csrfIssues;
  }
  
  // Check for state-changing endpoints
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    // Skip comments and empty lines
    if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
      continue;
    }
    
    let endpointType = '';
    
    // Check for Express.js routes
    if (/\bapp\.(post|put|delete|patch)\s*\(/i.test(line) || 
        /\brouter\.(post|put|delete|patch)\s*\(/i.test(line)) {
      endpointType = 'Express.js route';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for Next.js API routes
    else if (/\bexport\s+(?:async\s+)?function\s+(POST|PUT|DELETE|PATCH)\s*\(/i.test(line)) {
      endpointType = 'Next.js API route';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for Django views
    else if (/\bdef\s+(post|put|delete|patch)\s*\(/i.test(line)) {
      endpointType = 'Django view';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for Flask routes
    else if (/\b@app\.route\s*\([^)]*methods\s*=\s*\[\s*['"](?:POST|PUT|DELETE|PATCH)['"]/.test(line)) {
      endpointType = 'Flask route';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for Spring endpoints
    else if (/\b@(PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(/i.test(line)) {
      endpointType = 'Spring endpoint';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for Ruby on Rails routes
    else if (/\b(post|put|delete|patch)\s+['"]\/\w+['"]/i.test(line)) {
      endpointType = 'Rails route';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for Laravel routes
    else if (/\bRoute::(post|put|delete|patch)\s*\(/i.test(line)) {
      endpointType = 'Laravel route';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for ASP.NET endpoints
    else if (/\b\[Http(Post|Put|Delete|Patch)\]/i.test(line)) {
      endpointType = 'ASP.NET endpoint';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
    // Check for form submissions
    else if (/\bform\b.*\bmethod\s*=\s*['"]post['"]/i.test(line)) {
      endpointType = 'HTML form submission';
      csrfIssues.push({ lineIndex: i, type: endpointType });
    }
  }
  
  return csrfIssues;
}

/**
 * Check if code has CSRF protection implemented
 */
function hasCsrfProtection(content: string): boolean {
  const csrfProtectionPatterns = [
    // CSRF tokens
    /\bcsrf\b/i,
    /\bcsrfToken\b/i,
    /\b_csrf\b/i,
    /\banti-forgery\b/i,
    /\bantiforgery\b/i,
    /\bcsrfProtection\b/i,
    /\bcsrf-token\b/i,
    /\bX-CSRF-TOKEN\b/i,
    
    // Express.js CSRF middleware
    /\bcsurf\b/i,
    /\bcsrf\(\)/i,
    /\bcsurfProtection\b/i,
    
    // Django CSRF protection
    /\b@csrf_protect\b/i,
    /\bcsrf_token\b/i,
    /\bcsrfmiddlewaretoken\b/i,
    /\bensure_csrf_cookie\b/i,
    
    // Spring Security CSRF
    /\bcsrf\(\)/i,
    /\.csrf\(\)/i,
    /\.csrf\(\)/i,
    /\.csrf\(\).disable\(\)/i, // This is actually disabling CSRF, but we'll handle it differently
    
    // Ruby on Rails CSRF protection
    /\bprotect_from_forgery\b/i,
    /\bauthenticity_token\b/i,
    
    // Laravel CSRF protection
    /\b@csrf\b/i,
    /\bcsrf_field\(\)/i,
    /\bcsrf_token\(\)/i,
    
    // ASP.NET CSRF protection
    /\b\[ValidateAntiForgeryToken\]/i,
    /\bAntiForgery\b/i,
    /\bHtmlHelper\b.*\bAntiForgeryToken\b/i,
    
    // Same-site cookies (a mitigation)
    /\bSameSite\s*=\s*['"]Strict['"]/i,
    /\bSameSite\s*=\s*['"]Lax['"]/i,
    
    // Content-Type checking
    /\breq\.is\s*\(\s*['"]json['"]\s*\)/i,
    /\brequest\.getHeader\s*\(\s*['"](Content-Type|content-type)['"]\s*\)/i,
    
    // Custom CSRF protection
    /\bvalidate[A-Z]\w*Origin\b/i,
    /\bcheck[A-Z]\w*Referer\b/i,
    /\borigin\s*===\s*location\.origin\b/i
  ];
  
  const csrfDisablingPatterns = [
    /\.csrf\(\)\.disable\(\)/i,
    /\bcsrfProtection\s*:\s*false\b/i,
    /\bcsrf\s*:\s*false\b/i
  ];
  
  // Check if CSRF protection is explicitly disabled
  if (csrfDisablingPatterns.some(pattern => pattern.test(content))) {
    return false;
  }
  
  return csrfProtectionPatterns.some(pattern => pattern.test(content));
}

/**
 * Get context lines around the vulnerable line
 */
function getContextLines(lines: string[], lineIndex: number, contextSize: number): string[] {
  const startIndex = Math.max(0, lineIndex - contextSize);
  const endIndex = Math.min(lines.length - 1, lineIndex + contextSize);
  
  return lines.slice(startIndex, endIndex + 1);
}

/**
 * Get remediation based on file type
 */
function getCsrfRemediation(filePath: string): string {
  if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    // JavaScript/TypeScript remediation
    return `Implement CSRF protection for state-changing operations:

\`\`\`javascript
// Express.js example with csurf middleware
const express = require('express');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');
const bodyParser = require('body-parser');

const app = express();

// Setup middleware
app.use(bodyParser.urlencoded({ extended: false }));
app.use(cookieParser());

// Setup CSRF protection
const csrfProtection = csrf({ cookie: true });

// Apply CSRF protection to state-changing routes
app.get('/form', csrfProtection, (req, res) => {
  // Pass the CSRF token to the view
  res.render('form', { csrfToken: req.csrfToken() });
});

app.post('/process', csrfProtection, (req, res) => {
  // The request must include a valid _csrf token
  // Process the form...
  res.send('Form processed!');
});

// Next.js API routes example
// pages/api/user.js
import { withIronSessionApiRoute } from 'iron-session/next';
import { NextApiRequest, NextApiResponse } from 'next';

// Helper to validate CSRF token
function validateCsrfToken(req, token) {
  // Compare token from session with token from request
  return req.session.csrfToken === token;
}

async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'POST') {
    // Check CSRF token for state-changing operations
    const csrfToken = req.headers['x-csrf-token'] || req.body._csrf;
    
    if (!csrfToken || !validateCsrfToken(req, csrfToken)) {
      return res.status(403).json({ error: 'Invalid CSRF token' });
    }
    
    // Process the request...
    return res.status(200).json({ success: true });
  }
  
  return res.status(405).json({ error: 'Method not allowed' });
}

// On the client side, include the CSRF token in the request
const submitForm = async (data) => {
  const response = await fetch('/api/user', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]').content
    },
    body: JSON.stringify(data)
  });
  return response.json();
};
\`\`\`

HTML form example with CSRF token:
\`\`\`html
<form action="/process" method="post">
  <!-- Include the CSRF token in a hidden field -->
  <input type="hidden" name="_csrf" value="<%= csrfToken %>">
  
  <!-- Other form fields -->
  <input type="text" name="name">
  <button type="submit">Submit</button>
</form>
\`\`\`

Best practices for preventing CSRF:
1. Use a CSRF protection middleware or library
2. Include CSRF tokens in all state-changing forms and requests
3. Validate CSRF tokens on the server for all state-changing operations
4. Set the SameSite attribute on cookies (Strict or Lax)
5. For APIs, use custom headers and validate Origin/Referer headers
6. Consider using the double submit cookie pattern for API endpoints
7. Verify the Content-Type header for API requests`;
  } else if (/\.py$/i.test(filePath)) {
    // Python remediation
    return `Implement CSRF protection for state-changing operations:

\`\`\`python
# Django example with built-in CSRF protection
from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from django.middleware.csrf import get_token

# Ensure the CSRF cookie is set
@ensure_csrf_cookie
def get_csrf_token(request):
    # Just getting the CSRF token is enough for Django to set the cookie
    return JsonResponse({'csrfToken': get_token(request)})

# Protect state-changing views with @csrf_protect
@csrf_protect
def update_profile(request):
    if request.method == 'POST':
        # Process form data...
        return JsonResponse({'success': True})
    return JsonResponse({'error': 'Method not allowed'}, status=405)

# In your Django template, include the CSRF token
'''
<form method="post" action="/update_profile/">
    {% csrf_token %}
    <input type="text" name="name">
    <button type="submit">Update</button>
</form>
'''

# For AJAX requests in Django:
'''
<script>
    function submitForm(data) {
        const csrfToken = document.querySelector('[name=csrfmiddlewaretoken]').value;
        
        fetch('/update_profile/', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': csrfToken
            },
            body: JSON.stringify(data)
        })
        .then(response => response.json())
        .then(data => console.log(data));
    }
</script>
'''

# Flask example with Flask-WTF for CSRF protection
from flask import Flask, render_template, request, jsonify
from flask_wtf.csrf import CSRFProtect
from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'  # Use a strong secret key in production
csrf = CSRFProtect(app)

class ProfileForm(FlaskForm):
    name = StringField('Name')
    submit = SubmitField('Update')

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    form = ProfileForm()
    
    if request.method == 'POST' and form.validate_on_submit():
        # Process form data...
        return jsonify({'success': True})
    
    return render_template('profile.html', form=form)

# In your Flask template:
'''
<form method="post">
    {{ form.csrf_token }}
    {{ form.name.label }} {{ form.name() }}
    {{ form.submit() }}
</form>
'''

# For AJAX requests in Flask:
'''
<script>
    function submitForm(data) {
        const csrfToken = document.querySelector('input[name="csrf_token"]').value;
        
        fetch('/profile', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': csrfToken
            },
            body: JSON.stringify(data)
        })
        .then(response => response.json())
        .then(data => console.log(data));
    }
</script>
'''
\`\`\`

Best practices for preventing CSRF in Python:
1. Use built-in CSRF protection from frameworks like Django and Flask-WTF
2. Ensure CSRF tokens are included in all forms and AJAX requests
3. Use decorators like @csrf_protect to protect state-changing views
4. For APIs, validate custom headers and Origin/Referer headers
5. Set the SameSite attribute on cookies (Strict or Lax)
6. Use secure session management
7. Keep framework and libraries updated`;
  } else if (/\.php$/i.test(filePath)) {
    // PHP remediation
    return `Implement CSRF protection for state-changing operations:

\`\`\`php
<?php
// Laravel example with built-in CSRF protection
// Routes are automatically protected by the VerifyCsrfToken middleware

// In your controller
public function update(Request $request)
{
    // The request has already been validated for CSRF token
    // Process the request...
    return response()->json(['success' => true]);
}

// In your Blade template, include the CSRF token
/*
<form method="POST" action="/update">
    @csrf
    <input type="text" name="name">
    <button type="submit">Update</button>
</form>
*/

// For AJAX requests in Laravel
/*
<script>
    const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
    
    fetch('/update', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-TOKEN': csrfToken
        },
        body: JSON.stringify(data)
    })
    .then(response => response.json())
    .then(data => console.log(data));
</script>
*/

// Vanilla PHP example
session_start();

// Generate and store CSRF token
function generateCsrfToken() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// Validate CSRF token
function validateCsrfToken($token) {
    if (!isset($_SESSION['csrf_token']) || !isset($token)) {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $token);
}

// In a form processing script
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Check CSRF token
    if (!validateCsrfToken($_POST['csrf_token'])) {
        // Invalid token
        http_response_code(403);
        echo json_encode(['error' => 'Invalid CSRF token']);
        exit;
    }
    
    // Process the form...
    echo json_encode(['success' => true]);
}
?>

<!-- In your HTML form -->
<form method="post" action="/process.php">
    <input type="hidden" name="csrf_token" value="<?php echo generateCsrfToken(); ?>">
    <input type="text" name="name">
    <button type="submit">Submit</button>
</form>
\`\`\`

Best practices for preventing CSRF in PHP:
1. Use built-in CSRF protection from frameworks like Laravel and Symfony
2. Generate secure random tokens and validate them on the server
3. Set the SameSite attribute on cookies (Strict or Lax)
4. For APIs, validate custom headers and Origin/Referer headers
5. Use PHP's hash_equals() for constant-time comparison of tokens
6. Regenerate tokens after successful submission for one-time use
7. Keep PHP and framework versions updated`;
  } else {
    // Generic remediation
    return `Implement Cross-Site Request Forgery (CSRF) protection for state-changing operations:

Core principles for preventing CSRF:
1. Token-based protection:
   - Generate cryptographically strong random tokens
   - Include tokens in forms and AJAX requests
   - Validate tokens server-side for all state-changing operations
   - Use unique, unpredictable tokens for each user session
   - Consider using the synchronizer token pattern

2. Cookie-based protections:
   - Set the SameSite attribute on cookies (Strict or Lax)
   - Use the double submit cookie pattern for APIs
   - Consider using encrypted cookies for token storage

3. Header-based validations:
   - Validate Origin and Referer headers for cross-origin requests
   - Require custom headers for API requests (e.g., X-Requested-With)
   - Implement CORS properly to restrict cross-origin requests

4. Additional protections:
   - Use re-authentication for sensitive operations
   - Implement proper session management
   - Set short session timeouts for security-critical features
   - Consider applying the principle of defense in depth

Example implementation pattern (pseudocode):
\`\`\`
// Server-side token generation and validation
function generateCsrfToken():
    token = secureRandomString(32)
    userSession.csrfToken = token
    return token

function validateCsrfToken(requestToken):
    storedToken = userSession.csrfToken
    
    if not storedToken or not requestToken:
        return false
        
    return secureCompare(storedToken, requestToken)

// Protect state-changing endpoints
function updateResource(request):
    if request.method in ["POST", "PUT", "DELETE", "PATCH"]:
        token = request.headers["X-CSRF-Token"] || request.body["_csrf"]
        
        if not validateCsrfToken(token):
            return errorResponse(403, "Invalid CSRF token")
            
        // Process the request...
        
    else:
        return errorResponse(405, "Method not allowed")
\`\`\`

HTML form example:
\`\`\`
<form method="post" action="/update">
  <input type="hidden" name="_csrf" value="{{csrfToken}}">
  <!-- Form fields -->
  <button type="submit">Submit</button>
</form>
\`\`\`

AJAX request example:
\`\`\`
const csrfToken = /* get token from meta tag or JS variable */
fetch('/api/update', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrfToken
  },
  body: JSON.stringify(data)
});
\`\`\`

Always refer to framework-specific documentation for secure CSRF protection implementations.`;
  }
}