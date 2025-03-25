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
  description: 'Identifies Cross-Site Request Forgery vulnerabilities where state-changing operations lack proper request origin validation',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain CSRF issues
    if (!isRelevantFile(filePath, content)) {
      return vulnerabilities;
    }
    
    // Get all lines of the file
    const lines = content.split('\n');
    
    // Check for CSRF issues in the code
    const csrfIssues = detectCsrfIssues(lines, filePath, content);
    
    for (const issue of csrfIssues) {
      const lineIndex = issue.lineIndex;
      const lineNumber = lineIndex + 1;
      
      // Get context around the vulnerable line
      const contextLines = getContextLines(lines, lineIndex, 5);
      const vulnerableCode = contextLines.join('\n');
      
      try {
        // Use AI to validate the vulnerability
        const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
          vulnerableCode,
          filePath,
          'csrf-vulnerability',
          `Checking for ${issue.type} CSRF vulnerability where state-changing operations lack proper request origin validation`
        );
        
        if (aiAnalysis.isVulnerable) {
          vulnerabilities.push({
            repositoryId: 0, // Will be set by the caller
            type: 'Cross-Site Request Forgery (CSRF)',
            severity: 'high',
            path: filePath,
            lineStart: Math.max(1, lineNumber - 5),
            lineEnd: Math.min(lines.length, lineNumber + 5),
            vulnerableCode,
            remediation: aiAnalysis.remediation || getCsrfRemediation(filePath),
            description: `${issue.type} CSRF vulnerability detected. ${aiAnalysis.explanation}`,
            references: 'https://owasp.org/www-community/attacks/csrf',
            status: 'open'
          });
        }
      } catch (error) {
        console.error(`Error analyzing CSRF with AI for ${filePath}:`, error);
        
        // Fallback to pattern-based detection if AI analysis fails
        vulnerabilities.push({
          repositoryId: 0, // Will be set by the caller
          type: 'Cross-Site Request Forgery (CSRF)',
          severity: 'high',
          path: filePath,
          lineStart: Math.max(1, lineNumber - 5),
          lineEnd: Math.min(lines.length, lineNumber + 5),
          vulnerableCode,
          remediation: getCsrfRemediation(filePath),
          description: `Potential ${issue.type} CSRF vulnerability detected. State-changing operations should implement proper request origin validation using CSRF tokens, SameSite cookies, or custom headers.`,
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
  const isRelevantExtension = /\.(js|ts|jsx|tsx|py|php|rb|java|go|cs|jsp|asp|aspx)$/i.test(filePath);
  
  // Skip test files, documentation, and static files
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss|html)$/i.test(filePath);
  
  // Only process relevant files that aren't tests or documentation
  if (!isRelevantExtension || isTestFile || isDocFile) {
    return false;
  }
  
  // Check for web routes or controller patterns
  return hasWebRoutesOrControllers(content);
}

/**
 * Check if content contains web route or controller patterns
 */
function hasWebRoutesOrControllers(content: string): boolean {
  const webPatterns = [
    // Express.js routes
    /\b(app|router)\.(get|post|put|delete|patch)\s*\(/i,
    
    // Controller classes/functions
    /\b(controller|controller\s+class|\s+controller\s*{|function\s+.*controller)/i,
    
    // Route definitions
    /\b(route|routes|@Route|@RequestMapping|@PostMapping|@PutMapping|@DeleteMapping)/i,
    
    // HTTP methods
    /\b(post|put|delete|patch)\s*\(/i,
    /\.(post|put|delete|patch)\s*\(/i,
    
    // Form handling
    /\b(form|submit|action=)/i,
    
    // State changing operations
    /\b(save|update|create|delete|remove|edit)\b/i,
    
    // Request/Response handling
    /\b(request|response|req|res)\b/i,
    
    // AJAX calls
    /\b(fetch|ajax|axios|xhr)\b/i,
    
    // Authentication
    /\b(auth|login|logout|register|signup)\b/i
  ];
  
  return webPatterns.some(pattern => pattern.test(content));
}

/**
 * Detect CSRF issues in code
 */
function detectCsrfIssues(lines: string[], filePath: string, content: string): Array<{ lineIndex: number, type: string }> {
  const csrfIssues: Array<{ lineIndex: number, type: string }> = [];
  
  // Check if code has CSRF protection
  const hasCsrfProtection = hasCsrfProtection(content);
  
  if (!hasCsrfProtection) {
    // Look for state-changing operations
    const stateChangingPatterns = [
      // Express.js routes with state-changing methods
      /\b(app|router)\.(post|put|delete|patch)\s*\(['"]([^'"]+)['"]/i,
      
      // HTTP request methods that change state
      /\b(fetch|ajax|axios|http)\s*\([^)]*method\s*:\s*['"]*(POST|PUT|DELETE|PATCH)/i,
      /\b(fetch|ajax|axios|http)\s*\([^)]*['"]*(POST|PUT|DELETE|PATCH)/i,
      
      // Form submissions
      /<form\s+[^>]*method\s*=\s*["']*(post|put|delete|patch)/i,
      /<form\s+[^>]*action\s*=\s*["']*/i,
      
      // State changing operations
      /\b(save|update|create|delete|remove|edit)\s*\(/i,
      
      // Authentication endpoints
      /\b(login|logout|register|signup|changePassword)\s*\(/i,
      
      // Database modifications
      /\b(insert|update|delete)\s+into\b/i,
      /\.(insert|update|delete)\s*\(/i,
      
      // Transaction operations
      /\b(transaction|commit|rollback)\b/i
    ];
    
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      
      // Skip comments and empty lines
      if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
        continue;
      }
      
      for (const pattern of stateChangingPatterns) {
        if (pattern.test(line)) {
          csrfIssues.push({ lineIndex: i, type: 'State-Changing Operation' });
          break;
        }
      }
    }
  }
  
  return csrfIssues;
}

/**
 * Check if code has CSRF protection implemented
 */
function hasCsrfProtection(content: string): boolean {
  const csrfProtectionPatterns = [
    // CSRF token patterns
    /\b(csrf|xsrf)Token\b/i,
    /\b(_csrf|_xsrf|csrfToken|csrfmiddlewaretoken)\b/i,
    
    // CSRF middleware/library imports
    /\brequire\s*\(\s*['"]csurf['"]\s*\)/i,
    /\bimport\s+.*\s+from\s+['"]csurf['"]/i,
    /\brequire\s*\(\s*['"]csrf['"]\s*\)/i,
    /\bimport\s+.*\s+from\s+['"]csrf['"]/i,
    
    // CSRF middleware usage
    /\bapp\.use\s*\(\s*csrf\s*\(/i,
    /\bapp\.use\s*\(\s*csurf\s*\(/i,
    
    // CSRF token generation/validation
    /\bcsurf\s*\(/i,
    /\bcsrf\s*\(/i,
    /\bgenerateCSRFToken\b/i,
    /\bvalidateCSRFToken\b/i,
    
    // CSRF token in headers/forms
    /\bheaders\s*\[\s*['"]X-CSRF-Token['"]\s*\]/i,
    /\bheaders\s*\[\s*['"]CSRF-Token['"]\s*\]/i,
    /\bheaders\.append\s*\(\s*['"]X-CSRF-Token['"]/i,
    /<input\s+[^>]*name\s*=\s*["'](_csrf|csrf|_token|csrfmiddlewaretoken)/i,
    
    // SameSite cookie attribute
    /\bSameSite\s*=\s*(['"]Strict['"]|['"]Lax['"])/i,
    
    // Custom headers for CSRF protection
    /\bX-Requested-With\s*:\s*['"]XMLHttpRequest['"]/i,
    
    // Framework-specific CSRF protection
    // Spring Security
    /\bcsrf\s*\(\s*\)/i,
    // Django
    /\bcsrf_exempt\b/i,
    /\bensure_csrf_cookie\b/i,
    /\bcsrf_protect\b/i,
    // Ruby on Rails
    /\bprotect_from_forgery\b/i,
    /\bauthenticity_token\b/i,
    // Laravel
    /\b@csrf\b/i,
    // ASP.NET
    /\b@Html\.AntiForgeryToken\s*\(\s*\)/i,
    /\b[ValidateAntiForgeryToken]/i,
    
    // Double submit cookie pattern
    /\bX-XSRF-TOKEN\b/i
  ];
  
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
    // Node.js/Express.js remediation
    return `Protect against CSRF attacks by implementing proper request validation:

\`\`\`javascript
// Express.js with csurf middleware
const express = require('express');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');
const bodyParser = require('body-parser');

const app = express();

// Parse cookies and form data
app.use(cookieParser());
app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());

// Setup CSRF protection
const csrfProtection = csrf({ cookie: true });

// Apply CSRF protection to all routes that change state
app.get('/form', csrfProtection, (req, res) => {
  // Pass the CSRF token to the view
  res.render('form', { csrfToken: req.csrfToken() });
});

app.post('/process', csrfProtection, (req, res) => {
  // The request will be automatically validated by the csrfProtection middleware
  // If the CSRF token is invalid, it will respond with a 403 Forbidden error
  
  // Process the request if the CSRF token is valid
  res.send('Data processed successfully');
});

// For a React frontend with axios
// client/src/api.js
import axios from 'axios';

// Create an axios instance with CSRF token handling
const api = axios.create({
  baseURL: '/api',
  withCredentials: true // Important for cookies
});

// Add a request interceptor to include the CSRF token
api.interceptors.request.use(config => {
  // Get the CSRF token from a cookie or meta tag
  const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
  
  if (csrfToken) {
    config.headers['X-CSRF-Token'] = csrfToken;
  }
  
  return config;
});

export default api;

// Use the secure API instance for requests
import api from './api';

async function updateUser(userData) {
  try {
    const response = await api.post('/users/update', userData);
    return response.data;
  } catch (error) {
    console.error('Error updating user:', error);
    throw error;
  }
}
\`\`\`

For a more modern approach with SameSite cookies:

\`\`\`javascript
const express = require('express');
const cookieParser = require('cookie-parser');
const bodyParser = require('body-parser');
const crypto = require('crypto');

const app = express();

app.use(cookieParser());
app.use(bodyParser.json());

// CSRF protection middleware
function csrfProtection(req, res, next) {
  // Skip for GET, HEAD, OPTIONS requests (they should be safe)
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    return next();
  }
  
  // Check for the custom header that browser won't send in cross-site requests
  const csrfHeader = req.headers['x-requested-with'];
  if (!csrfHeader || csrfHeader !== 'XMLHttpRequest') {
    return res.status(403).json({ error: 'CSRF validation failed' });
  }
  
  // Additional token validation if needed
  const csrfTokenHeader = req.headers['x-csrf-token'];
  const csrfTokenCookie = req.cookies.csrfToken;
  
  if (!csrfTokenHeader || !csrfTokenCookie || csrfTokenHeader !== csrfTokenCookie) {
    return res.status(403).json({ error: 'CSRF token validation failed' });
  }
  
  next();
}

// Generate and set CSRF token
app.use((req, res, next) => {
  if (!req.cookies.csrfToken) {
    // Generate a random token
    const csrfToken = crypto.randomBytes(16).toString('hex');
    
    // Set as a cookie with SameSite attribute
    res.cookie('csrfToken', csrfToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production', // Use secure in production
      sameSite: 'lax', // Prevents cookie from being sent in cross-site requests
      maxAge: 24 * 60 * 60 * 1000 // 1 day
    });
    
    req.csrfToken = csrfToken;
  } else {
    req.csrfToken = req.cookies.csrfToken;
  }
  
  next();
});

// Apply CSRF protection to routes that change state
app.post('/api/users', csrfProtection, (req, res) => {
  // Process the request
  res.json({ success: true });
});

app.put('/api/users/:id', csrfProtection, (req, res) => {
  // Process the request
  res.json({ success: true });
});

app.delete('/api/users/:id', csrfProtection, (req, res) => {
  // Process the request
  res.json({ success: true });
});
\`\`\`

Best practices for preventing CSRF in JavaScript/Node.js applications:
1. Use a CSRF protection library like 'csurf' for Express.js
2. Include CSRF tokens in all forms and AJAX requests that modify state
3. Use SameSite cookie attribute set to 'Lax' or 'Strict'
4. Implement custom headers like 'X-Requested-With: XMLHttpRequest'
5. Validate the origin/referer header for additional security
6. Use the double submit cookie pattern when appropriate
7. Apply proper Content-Type validation
8. Use a framework's built-in CSRF protection when available`;
  } else if (/\.(py)$/i.test(filePath)) {
    // Python/Django/Flask remediation
    return `Protect against CSRF attacks by implementing proper request validation:

\`\`\`python
# Django CSRF Protection
# Django has built-in CSRF protection that is enabled by default

# settings.py
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',  # This middleware handles CSRF protection
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

# In templates, include the CSRF token in forms:
'''
<form method="post">
    {% csrf_token %}
    <!-- form fields -->
    <button type="submit">Submit</button>
</form>
'''

# For AJAX requests in Django
'''
<script>
    // Get the CSRF token from the cookie
    function getCookie(name) {
        let cookieValue = null;
        if (document.cookie && document.cookie !== '') {
            const cookies = document.cookie.split(';');
            for (let i = 0; i < cookies.length; i++) {
                const cookie = cookies[i].trim();
                if (cookie.substring(0, name.length + 1) === (name + '=')) {
                    cookieValue = decodeURIComponent(cookie.substring(name.length + 1));
                    break;
                }
            }
        }
        return cookieValue;
    }
    
    const csrftoken = getCookie('csrftoken');
    
    // Use the token in AJAX requests
    fetch('/api/update-user/', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrftoken
        },
        body: JSON.stringify({ name: 'New Name' })
    });
</script>
'''

# In rare cases where you need to exempt a view from CSRF protection:
from django.views.decorators.csrf import csrf_exempt

@csrf_exempt
def my_view(request):
    # This view is not protected against CSRF attacks
    # Only use this when absolutely necessary (e.g., for APIs with their own authentication)
    pass


# Flask CSRF Protection
# Using Flask-WTF for CSRF protection

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFProtect
from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'  # Use a strong secret key in production
csrf = CSRFProtect(app)

# A simple form with CSRF protection
class MyForm(FlaskForm):
    name = StringField('Name')
    submit = SubmitField('Submit')

@app.route('/form', methods=['GET', 'POST'])
def form():
    form = MyForm()
    if form.validate_on_submit():
        # Form is valid and CSRF token is valid
        name = form.name.data
        # Process the data
        return f'Hello, {name}!'
    return render_template('form.html', form=form)

# In Flask templates:
'''
<form method="post">
    {{ form.csrf_token }}
    {{ form.name.label }} {{ form.name() }}
    {{ form.submit() }}
</form>
'''

# For AJAX requests in Flask
'''
<script>
    // Get the CSRF token from the meta tag
    const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
    
    // Use the token in AJAX requests
    fetch('/api/update-user', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrfToken
        },
        body: JSON.stringify({ name: 'New Name' })
    });
</script>
'''

# Include the CSRF token in the template
@app.route('/')
def index():
    return render_template('index.html')

# Add this to your base template
'''
<head>
    <meta name="csrf-token" content="{{ csrf_token() }}">
</head>
'''
\`\`\`

Best practices for preventing CSRF in Python web applications:
1. Use built-in CSRF protection provided by frameworks (Django, Flask-WTF)
2. Include CSRF tokens in all forms and AJAX requests that modify state
3. Set the SameSite cookie attribute to 'Lax' or 'Strict'
4. Validate the origin/referer header for additional security
5. Use HTTPS to prevent token theft via MITM attacks
6. Set proper cookie security attributes (HttpOnly, Secure)
7. Don't disable CSRF protection unless absolutely necessary
8. Regenerate CSRF tokens periodically or after authentication`;
  } else if (/\.(php)$/i.test(filePath)) {
    // PHP remediation
    return `Protect against CSRF attacks by implementing proper request validation:

\`\`\`php
<?php
// Basic PHP CSRF Protection Example

// Start a session if not already started
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Function to generate a CSRF token
function generateCsrfToken() {
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// Function to validate a CSRF token
function validateCsrfToken($token) {
    if (!isset($_SESSION['csrf_token']) || $token !== $_SESSION['csrf_token']) {
        // CSRF validation failed
        header('HTTP/1.0 403 Forbidden');
        echo 'CSRF token validation failed';
        exit;
    }
    return true;
}

// Set SameSite attribute for cookies
session_set_cookie_params([
    'lifetime' => 3600,
    'path' => '/',
    'domain' => $_SERVER['HTTP_HOST'],
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax'
]);

// For a form page
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    // Generate a CSRF token for the form
    $csrfToken = generateCsrfToken();
?>
<!DOCTYPE html>
<html>
<head>
    <title>CSRF Protected Form</title>
</head>
<body>
    <form method="post" action="process.php">
        <input type="hidden" name="csrf_token" value="<?php echo $csrfToken; ?>">
        <label for="name">Name:</label>
        <input type="text" name="name" id="name">
        <button type="submit">Submit</button>
    </form>
    
    <!-- For AJAX requests -->
    <script>
        // Function to make AJAX requests with CSRF protection
        function makeAjaxRequest(url, method, data) {
            const xhr = new XMLHttpRequest();
            xhr.open(method, url, true);
            xhr.setRequestHeader('Content-Type', 'application/json');
            xhr.setRequestHeader('X-CSRF-Token', '<?php echo $csrfToken; ?>');
            xhr.onreadystatechange = function() {
                if (xhr.readyState === 4) {
                    if (xhr.status === 200) {
                        console.log('Success:', xhr.responseText);
                    } else {
                        console.error('Error:', xhr.status);
                    }
                }
            };
            xhr.send(JSON.stringify(data));
        }
        
        // Example usage
        // makeAjaxRequest('/api/update-user.php', 'POST', { name: 'New Name' });
    </script>
</body>
</html>
<?php
}

// For a form processing page (process.php)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Validate the CSRF token
    if (!isset($_POST['csrf_token']) || !validateCsrfToken($_POST['csrf_token'])) {
        // The validateCsrfToken function will handle the error response
        exit;
    }
    
    // Process the form data
    $name = $_POST['name'] ?? '';
    // Do something with the data
    echo "Hello, " . htmlspecialchars($name) . "!";
}

// For an API endpoint
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $_SERVER['REQUEST_URI'] === '/api/update-user.php') {
    // Get the JSON data
    $jsonData = file_get_contents('php://input');
    $data = json_decode($jsonData, true);
    
    // Check for CSRF token in header
    $csrfToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!validateCsrfToken($csrfToken)) {
        // The validateCsrfToken function will handle the error response
        exit;
    }
    
    // Process the API request
    $name = $data['name'] ?? '';
    // Do something with the data
    echo json_encode(['success' => true, 'message' => "Hello, $name!"]);
}

// Laravel CSRF Protection
// Laravel has built-in CSRF protection

// In a Blade template:
/*
<form method="POST" action="/profile">
    @csrf
    <!-- Form fields -->
    <button type="submit">Submit</button>
</form>
*/

// For AJAX requests in Laravel:
/*
<script>
    $.ajaxSetup({
        headers: {
            'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content')
        }
    });
    
    $.ajax({
        url: '/api/update-user',
        method: 'POST',
        data: { name: 'New Name' }
    });
</script>
*/

// Include the CSRF token meta tag:
/*
<head>
    <meta name="csrf-token" content="{{ csrf_token() }}">
</head>
*/

// If you need to exclude routes from CSRF protection in Laravel:
/*
// In App\Http\Middleware\VerifyCsrfToken.php
protected $except = [
    'stripe/*',
    'webhook/*',
];
*/
?>
\`\`\`

Best practices for preventing CSRF in PHP applications:
1. Generate and validate CSRF tokens for all state-changing operations
2. Use built-in CSRF protection provided by frameworks (Laravel, Symfony)
3. Include CSRF tokens in all forms and AJAX requests
4. Set the SameSite cookie attribute to 'Lax' or 'Strict'
5. Validate the origin/referer header for additional security
6. Set secure cookie attributes (HttpOnly, Secure)
7. Use HTTPS to prevent token theft
8. Regenerate CSRF tokens periodically or after authentication
9. Double-check anti-CSRF measures for critical operations (payments, account modifications)`;
  } else {
    // Generic remediation
    return `Protect against Cross-Site Request Forgery (CSRF) attacks using these best practices:

1. Implement Strong CSRF Tokens:
   - Generate cryptographically strong random tokens
   - Include tokens in all forms and AJAX requests that change state
   - Validate tokens server-side on all state-changing operations
   - Regenerate tokens periodically or after authentication

2. Cookie Security:
   - Set SameSite=Lax or SameSite=Strict attribute on session cookies
   - Use HttpOnly flag to prevent JavaScript access to sensitive cookies
   - Set Secure flag to ensure cookies are only sent over HTTPS

3. Custom Headers For AJAX:
   - Use the X-Requested-With: XMLHttpRequest header for AJAX requests
   - Implement custom headers for request verification (browsers prevent custom headers in cross-origin requests)
   - Apply the double submit cookie pattern when appropriate

4. Origin Validation:
   - Check the Origin or Referer header against a whitelist
   - Reject requests with missing or unexpected headers
   - Implement proper CORS (Cross-Origin Resource Sharing) policies

5. Framework-Based Protection:
   - Use built-in CSRF protection mechanisms in web frameworks:
     * Django: CSRF middleware
     * Express.js: csurf middleware
     * Spring: CSRF protection filter
     * Laravel: @csrf directive
     * Ruby on Rails: protect_from_forgery
     * ASP.NET: AntiForgeryToken

Example secure pattern (pseudocode):
\`\`\`
// Server-side implementation
function csrfProtection(request, response, next) {
    // Skip for non-state-changing methods
    if (request.method in ['GET', 'HEAD', 'OPTIONS']) {
        return next()
    }
    
    // Token verification from request body or header
    const tokenFromRequest = request.body.csrf_token || request.headers['x-csrf-token']
    const tokenFromSession = request.session.csrf_token
    
    if (!tokenFromRequest || !tokenFromSession || tokenFromRequest !== tokenFromSession) {
        return response.sendError(403, 'CSRF validation failed')
    }
    
    next()
}

// Generate token
function generateCsrfToken() {
    return secureRandomBytesHex(32)
}

// Set token in user session
function setTokenInSession(request) {
    request.session.csrf_token = generateCsrfToken()
    return request.session.csrf_token
}
\`\`\`

Always refer to language-specific and framework-specific documentation for secure CSRF prevention patterns, as implementation details vary.`;
  }
}