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
      console.log(`CSRF Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`CSRF Agent: Analyzing ${filePath}`);
    
    // Get all lines of the file
    const lines = content.split('\n');
    
    // Check for CSRF issues in the code
    const csrfIssues = detectCsrfIssues(lines, filePath, content);
    console.log(`CSRF Agent: Found ${csrfIssues.length} potential CSRF issues in ${filePath}`);
    
    for (const issue of csrfIssues) {
      const lineIndex = issue.lineIndex;
      const lineNumber = lineIndex + 1;
      
      // Get context around the vulnerable line
      const contextLines = getContextLines(lines, lineIndex, 5);
      const vulnerableCode = contextLines.join('\n');
      
      console.log(`CSRF Agent: Found potential ${issue.type} CSRF vulnerability at line ${lineNumber} in ${filePath}`);
      
      // Default vulnerability that will be reported
      const defaultVulnerability = {
        repositoryId: 0, // Will be set by the caller
        type: 'Cross-Site Request Forgery (CSRF)',
        severity: 'high' as const,
        path: filePath,
        lineStart: Math.max(1, lineNumber - 5),
        lineEnd: Math.min(lines.length, lineNumber + 5),
        vulnerableCode,
        remediation: getCsrfRemediation(filePath),
        description: `${issue.type} without CSRF protection detected at line ${lineNumber}. This endpoint modifies server state but lacks protection against Cross-Site Request Forgery attacks. Attackers could trick authenticated users into performing unintended actions by crafting malicious requests. Implement CSRF tokens, SameSite cookies, or custom header validation to protect this endpoint.`,
        references: 'OWASP: Cross-Site Request Forgery Prevention Cheat Sheet\nCWE-352: Cross-Site Request Forgery (CSRF)\nMITRE ATT&CK: T1539 - Steal Web Session Cookie\nOWASP Top 10: A01:2021 - Broken Access Control',
        status: 'open' as const
      };
      
      try {
        // Use AI to enhance the vulnerability report
        const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
          vulnerableCode,
          filePath,
          'csrf-vulnerability',
          `Checking for ${issue.type} CSRF vulnerability where state-changing operations lack proper request origin validation`
        );
        
        // Use AI analysis to enhance the vulnerability report if available
        if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
          defaultVulnerability.remediation = aiAnalysis.remediation;
          defaultVulnerability.description = `${issue.type} CSRF vulnerability detected. ${aiAnalysis.explanation}`;
        }
      } catch (error) {
        console.error(`Error analyzing CSRF with AI for ${filePath}:`, error);
      }
      
      // Always report the vulnerability if pattern matches
      vulnerabilities.push(defaultVulnerability);
    }
    
    console.log(`CSRF Agent: Total ${vulnerabilities.length} vulnerabilities found in ${filePath}`);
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
    // Express.js/Node.js routes - must have route path
    /\b(app|router)\.(get|post|put|delete|patch|all)\s*\(\s*['"]/i,
    
    // Fastify routes
    /\bfastify\.(get|post|put|delete|patch)\s*\(\s*['"]/i,
    
    // Controller decorators (NestJS, Spring, etc.)
    /@(Controller|RestController|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(/i,
    
    // Flask/Python routes
    /@(app|bp|blueprint)\.(route|get|post|put|delete|patch)\s*\(/i,
    
    // FastAPI routes
    /@router\.(get|post|put|delete|patch)\s*\(/i,
    
    // Django class-based views
    /class\s+\w+.*\(.*View\)/i,
    
    // Ruby on Rails controllers
    /class\s+\w+Controller\s*<\s*ApplicationController/i,
    
    // PHP routes (Laravel, Symfony)
    /Route::(get|post|put|delete|patch)\s*\(/i,
    
    // Form submissions with method
    /<form\s+[^>]*method\s*=\s*["'](post|put|delete|patch)/i
  ];
  
  return webPatterns.some(pattern => pattern.test(content));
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
 * Detect CSRF issues in code
 */
function detectCsrfIssues(lines: string[], filePath: string, content: string): Array<{ lineIndex: number, type: string }> {
  const csrfIssues: Array<{ lineIndex: number, type: string }> = [];
  
  // Check if code has CSRF protection
  const hasProtection = hasCsrfProtection(content);
  
  if (!hasProtection) {
    // Look for state-changing operations
    const stateChangingPatterns = [
      // Express.js/Node.js routes with state-changing methods (must have route path)
      /\b(app|router)\.(post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]/i,
      
      // Fastify routes
      /\bfastify\.(post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]/i,
      
      // NestJS decorators
      /@(Post|Put|Delete|Patch)\s*\(\s*['"]/i,
      
      // Flask/Python routes with state-changing methods
      /@(app|bp|router)\.(post|put|delete|patch)\s*\(\s*['"]/i,
      
      // Form submissions
      /<form\s+[^>]*method\s*=\s*["'](post|put|delete|patch)/i
    ];
    
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      
      // Skip comments and empty lines
      if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
        continue;
      }
      
      // Check EACH pattern and report specific type
      for (const pattern of stateChangingPatterns) {
        if (pattern.test(line)) {
          // Determine specific operation type for better reporting
          let operationType = 'State-Changing Operation';
          if (/\.post\s*\(/i.test(line)) operationType = 'POST Endpoint';
          else if (/\.put\s*\(/i.test(line)) operationType = 'PUT Endpoint';
          else if (/\.delete\s*\(/i.test(line)) operationType = 'DELETE Endpoint';
          else if (/\.patch\s*\(/i.test(line)) operationType = 'PATCH Endpoint';
          else if (/@Post/i.test(line)) operationType = 'POST Decorator';
          else if (/@Put/i.test(line)) operationType = 'PUT Decorator';
          else if (/@Delete/i.test(line)) operationType = 'DELETE Decorator';
          else if (/@Patch/i.test(line)) operationType = 'PATCH Decorator';
          else if (/<form/i.test(line)) operationType = 'Form Submission';
          
          csrfIssues.push({ lineIndex: i, type: operationType });
          break; // Only report once per line
        }
      }
    }
  }
  
  return csrfIssues;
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
# Django has built-in CSRF protection, make sure it's enabled in settings.py
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',  # This middleware provides CSRF protection
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

# In your templates, include the CSRF token in all forms:
# {% csrf_token %}

# For AJAX requests, include the CSRF token in the headers:
const csrftoken = document.querySelector('[name=csrfmiddlewaretoken]').value;

fetch('/api/endpoint/', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/json',
        'X-CSRFToken': csrftoken
    },
    body: JSON.stringify(data)
})
\`\`\`

For Flask applications:

\`\`\`python
from flask import Flask, request, render_template
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'  # Use a strong secret key
csrf = CSRFProtect(app)

@app.route('/form', methods=['GET'])
def show_form():
    return render_template('form.html')

@app.route('/process', methods=['POST'])
def process_form():
    # CSRF protection is automatically applied
    # If the CSRF token is invalid, it will return a 400 Bad Request
    
    # Process the form data
    return "Form processed successfully"

# In your templates:
# <form method="post">
#     {{ form.csrf_token }}
#     <!-- form fields -->
#     <button type="submit">Submit</button>
# </form>

# For AJAX requests:
# var csrfToken = "{{ csrf_token() }}";
# 
# fetch('/api/endpoint', {
#     method: 'POST',
#     headers: {
#         'Content-Type': 'application/json',
#         'X-CSRFToken': csrfToken
#     },
#     body: JSON.stringify(data)
# })
\`\`\`

Best practices for preventing CSRF in Python applications:
1. Enable CSRF middleware in your framework (Django's CsrfViewMiddleware or Flask-WTF's CSRFProtect)
2. Include the CSRF token in all forms that perform state-changing operations
3. For AJAX requests, include the CSRF token in the request headers
4. Set cookies with the SameSite attribute
5. Use the framework's built-in CSRF protection mechanisms
6. Validate the Origin/Referer header when processing requests
7. Consider implementing additional custom header checks`;
  } else if (/\.(php)$/i.test(filePath)) {
    // PHP remediation
    return `Protect against CSRF attacks by implementing proper request validation:

\`\`\`php
<?php
// Function to generate CSRF token
function generateCSRFToken() {
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// Function to verify CSRF token
function verifyCSRFToken($token) {
    if (!isset($_SESSION['csrf_token']) || $token !== $_SESSION['csrf_token']) {
        http_response_code(403);
        die('CSRF token validation failed');
    }
    return true;
}

// Start session at the beginning of your script
session_start();

// For form submissions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || !verifyCSRFToken($_POST['csrf_token'])) {
        http_response_code(403);
        die('CSRF token validation failed');
    }
    
    // Process the form data
    // ...
}

// In your HTML form:
?>
<form method="post" action="process.php">
    <input type="hidden" name="csrf_token" value="<?php echo generateCSRFToken(); ?>">
    <!-- form fields -->
    <button type="submit">Submit</button>
</form>

<?php
// For AJAX requests:
// In your JavaScript:
// const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
//
// fetch('/api/endpoint.php', {
//     method: 'POST',
//     headers: {
//         'Content-Type': 'application/json',
//         'X-CSRF-Token': csrfToken
//     },
//     body: JSON.stringify(data)
// })

// In your PHP API endpoint:
$headers = getallheaders();
$csrfToken = isset($headers['X-CSRF-Token']) ? $headers['X-CSRF-Token'] : null;

if (!$csrfToken || !verifyCSRFToken($csrfToken)) {
    http_response_code(403);
    die('CSRF token validation failed');
}

// Set cookies with SameSite attribute
setcookie('session_id', $sessionId, [
    'expires' => time() + 86400,
    'path' => '/',
    'domain' => $_SERVER['HTTP_HOST'],
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax' // Use 'Strict' for more security
]);
\`\`\`

For Laravel applications:

\`\`\`php
<!-- Laravel automatically includes CSRF protection -->
<!-- In your forms, include the CSRF token: -->
<form method="POST" action="/profile">
    @csrf
    <!-- form fields -->
    <button type="submit">Submit</button>
</form>

<!-- For AJAX requests: -->
<meta name="csrf-token" content="{{ csrf_token() }}">

<script>
    // Set up AJAX headers
    $.ajaxSetup({
        headers: {
            'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content')
        }
    });
    
    // Make AJAX request
    $.ajax({
        url: '/api/endpoint',
        type: 'POST',
        data: {
            // your data
        },
        success: function(response) {
            // handle success
        },
        error: function(xhr) {
            // handle error
        }
    });
</script>
\`\`\`

Best practices for preventing CSRF in PHP applications:
1. Generate a random CSRF token and store it in the user's session
2. Include the CSRF token in all forms that perform state-changing operations
3. Verify the token on all POST, PUT, DELETE requests
4. Use the SameSite cookie attribute set to 'Lax' or 'Strict'
5. Set cookies with secure and httpOnly flags
6. Use framework-provided CSRF protection when available (Laravel's @csrf, Symfony's CSRF token)
7. Implement additional custom header checks where possible`;
  } else if (/\.(java|jsp)$/i.test(filePath)) {
    // Java/Spring remediation
    return `Protect against CSRF attacks by implementing proper request validation:

\`\`\`java
// Spring Security CSRF Protection

// In your Spring Security configuration:
@Configuration
@EnableWebSecurity
public class WebSecurityConfig extends WebSecurityConfigurerAdapter {

    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .csrf() // CSRF protection is enabled by default
            // .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()) // Optional: Use cookie-based CSRF
            .and()
            .authorizeRequests()
                .antMatchers("/", "/home").permitAll()
                .anyRequest().authenticated()
                .and()
            .formLogin()
                .loginPage("/login")
                .permitAll()
                .and()
            .logout()
                .permitAll();
    }
}

// In your Thymeleaf templates:
<form th:action="@{/process}" method="post">
    <!-- CSRF token is automatically included by Thymeleaf -->
    <input type="text" name="username" />
    <button type="submit">Submit</button>
</form>

// For AJAX requests:
// Get the CSRF token
var token = $("meta[name='_csrf']").attr("content");
var header = $("meta[name='_csrf_header']").attr("content");

// Set up AJAX headers
$(document).ajaxSend(function(e, xhr, options) {
    xhr.setRequestHeader(header, token);
});

// Make AJAX request
$.ajax({
    url: "/api/endpoint",
    type: "POST",
    data: JSON.stringify(data),
    contentType: "application/json",
    success: function(response) {
        // handle success
    },
    error: function(xhr) {
        // handle error
    }
});
\`\`\`

For JSP applications without Spring:

\`\`\`java
// In your servlet:
public class CSRFProtectionFilter implements Filter {
    
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;
        HttpSession session = httpRequest.getSession(false);
        
        // Skip for GET, HEAD, OPTIONS
        if (httpRequest.getMethod().matches("^(GET|HEAD|OPTIONS)$")) {
            chain.doFilter(request, response);
            return;
        }
        
        // Check for CSRF token
        String requestToken = httpRequest.getHeader("X-CSRF-TOKEN");
        if (requestToken == null) {
            requestToken = httpRequest.getParameter("_csrf");
        }
        
        String sessionToken = (session != null) ? (String) session.getAttribute("csrfToken") : null;
        
        if (sessionToken == null || requestToken == null || !sessionToken.equals(requestToken)) {
            httpResponse.setStatus(HttpServletResponse.SC_FORBIDDEN);
            httpResponse.getWriter().write("CSRF validation failed");
            return;
        }
        
        chain.doFilter(request, response);
    }
    
    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        // Initialization code if needed
    }
    
    @Override
    public void destroy() {
        // Cleanup code if needed
    }
}

// Register the filter in web.xml
<filter>
    <filter-name>csrfProtectionFilter</filter-name>
    <filter-class>com.example.CSRFProtectionFilter</filter-class>
</filter>
<filter-mapping>
    <filter-name>csrfProtectionFilter</filter-name>
    <url-pattern>/*</url-pattern>
</filter-mapping>

// In a JSP that generates a form:
<%
    // Generate CSRF token and store in session
    String csrfToken = java.util.UUID.randomUUID().toString();
    session.setAttribute("csrfToken", csrfToken);
%>
<form method="post" action="process.jsp">
    <input type="hidden" name="_csrf" value="<%= csrfToken %>">
    <!-- form fields -->
    <button type="submit">Submit</button>
</form>
\`\`\`

Best practices for preventing CSRF in Java applications:
1. Use Spring Security's built-in CSRF protection when possible
2. Include the CSRF token in all forms that perform state-changing operations
3. For AJAX requests, include the CSRF token in the request headers
4. Configure cookies with the SameSite attribute
5. Implement custom filters for CSRF protection if not using a framework
6. Use a synchronized token pattern
7. Verify the Origin/Referer header for additional security`;
  } else {
    // Generic remediation
    return `Protect against CSRF attacks by implementing proper request validation:

1. Generate a random CSRF token for each user session
2. Include the token in all forms that perform state-changing operations
3. Verify the token on the server for all POST, PUT, DELETE requests
4. For AJAX requests, include the CSRF token in a custom HTTP header
5. Use the SameSite cookie attribute set to 'Lax' or 'Strict'
6. Set cookies with secure and httpOnly flags
7. Implement Origin/Referer header validation
8. Use your framework's built-in CSRF protection when available

Example implementation pattern:

1. When a user logs in or starts a session, generate a random token
2. Store this token in the user's session on the server side
3. Include this token as a hidden field in all forms
4. For AJAX requests, include the token in a custom HTTP header
5. On the server, validate that the token from the request matches the one in the session
6. Reject the request if the tokens don't match or if the token is missing
7. Consider implementing additional protections like checking the Origin/Referer header`;
  }
}