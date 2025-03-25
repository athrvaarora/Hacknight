import { AnalysisAgent } from '../github';
import { InsertVulnerability } from '@shared/schema';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * Path Traversal Detection Agent
 * 
 * Identifies path traversal vulnerabilities in code where user input is used in file operations
 * without proper sanitization. Path traversal vulnerabilities allow attackers to access files
 * outside the intended directory structure, potentially accessing sensitive files or performing
 * unauthorized operations.
 */
export const PathTraversalAgent: AnalysisAgent = {
  name: 'Path Traversal Detection',
  description: 'Identifies path traversal vulnerabilities where user input can be used to access files outside intended directory structure',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain path traversal issues
    if (!isRelevantFile(filePath, content)) {
      return vulnerabilities;
    }

    // Check if file contains patterns that might indicate path traversal vulnerability
    if (hasFileOperations(content) && hasUserInput(content)) {
      // Get all lines of the file
      const lines = content.split('\n');
      
      // Analyze each line for potential path traversal vulnerability
      for (let i = 0; i < lines.length; i++) {
        const lineNumber = i + 1;
        const line = lines[i];
        
        // Skip comments and empty lines
        if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
          continue;
        }
        
        // Check for file operations with user input
        if (hasFileOperationWithUserInput(line)) {
          // Get context around the vulnerable line
          const contextLines = getContextLines(lines, i, 5);
          const vulnerableCode = contextLines.join('\n');
          
          // Check if there is proper path validation/sanitization in the context
          if (!hasPathValidation(vulnerableCode)) {
            try {
              // Use AI to validate vulnerability and provide additional context
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'path-traversal',
                'Checking for path traversal vulnerabilities where file operations use unsanitized user input'
              );
              
              if (aiAnalysis.isVulnerable) {
                vulnerabilities.push({
                  repositoryId: 0, // Will be set by the caller
                  type: 'Path Traversal',
                  severity: 'critical',
                  path: filePath,
                  lineStart: Math.max(1, lineNumber - 5),
                  lineEnd: Math.min(lines.length, lineNumber + 5),
                  vulnerableCode,
                  remediation: getRemediation(filePath),
                  description: `Path traversal vulnerability detected. ${aiAnalysis.explanation}`,
                  references: 'https://owasp.org/www-community/attacks/Path_Traversal',
                  status: 'open'
                });
              }
            } catch (error) {
              console.error(`Error analyzing path traversal with AI for ${filePath}:`, error);
              
              // Fallback to pattern-based detection
              vulnerabilities.push({
                repositoryId: 0, // Will be set by the caller
                type: 'Path Traversal',
                severity: 'critical',
                path: filePath,
                lineStart: Math.max(1, lineNumber - 5),
                lineEnd: Math.min(lines.length, lineNumber + 5),
                vulnerableCode,
                remediation: getRemediation(filePath),
                description: 'Potential path traversal vulnerability detected. User input appears to be used in file operations without proper path validation or sanitization.',
                references: 'https://owasp.org/www-community/attacks/Path_Traversal',
                status: 'open'
              });
            }
          }
        }
      }
    }
    
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for path traversal analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension
  const isRelevantExtension = /\.(js|ts|jsx|tsx|py|php|rb|java|go|cs)$/i.test(filePath);
  
  // Skip test files and documentation
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss|html)$/i.test(filePath);
  
  // Only process relevant files that aren't tests or documentation
  if (!isRelevantExtension || isTestFile || isDocFile) {
    return false;
  }
  
  // Check for file operations and user input
  return hasFileOperations(content) && hasUserInput(content);
}

/**
 * Check if content contains file operation patterns
 */
function hasFileOperations(content: string): boolean {
  const fileOperationPatterns = [
    // JavaScript/Node.js
    /\bfs\s*\.\s*(read|write|append|create|open|unlink|access|stat|exists)/i,
    /\bpath\s*\.\s*(join|resolve|normalize)/i,
    /\brequire\s*\(\s*['"][^'"]*['"]\s*\)/i,
    /\bimport\s*\(\s*['"][^'"]*['"]\s*\)/i,
    /\breadFileSync\b/i,
    /\bwriteFileSync\b/i,
    /\bfs\.promises\b/i,
    /\bcreateReadStream\b/i,
    /\bcreateWriteStream\b/i,
    
    // Python
    /\bopen\s*\(/i,
    /\bos\s*\.\s*(path|listdir|walk|scandir|stat|mkdir|makedirs|remove|unlink|rmdir|access)/i,
    /\bwith\s+open\s*\(/i,
    /\bPathlib\b/i,
    /\bPath\s*\(/i,
    /\bglob\s*\.\s*(glob|iglob)\b/i,
    /\bshutil\s*\.\s*(copy|move|rmtree)\b/i,
    
    // PHP
    /\b(fopen|file_get_contents|file_put_contents|readfile|include|require|include_once|require_once)\s*\(/i,
    /\bfile_exists\s*\(/i,
    /\bunlink\s*\(/i,
    /\bcopy\s*\(/i,
    /\brename\s*\(/i,
    /\binclude\b/i,
    /\brequire\b/i,
    
    // Java
    /\bjava\.io\.File\b/i,
    /\bnew\s+File\s*\(/i,
    /\bFiles\s*\.\s*(read|write|copy|move|delete|exists|createDirectories|walk)/i,
    /\bPaths\s*\.\s*get\s*\(/i,
    /\bFileInputStream\b/i,
    /\bFileOutputStream\b/i,
    /\bFileReader\b/i,
    /\bFileWriter\b/i,
    
    // Go
    /\bos\s*\.\s*(Open|Create|Remove|RemoveAll|Mkdir|MkdirAll|Stat|Chdir)/i,
    /\bioutil\s*\.\s*(ReadFile|WriteFile|ReadDir|ReadAll)/i,
    /\bfilepath\s*\.\s*(Join|Abs|Clean|EvalSymlinks)/i,
    
    // C#
    /\bFile\s*\.\s*(Open|Create|Delete|Copy|Move|Exists|ReadAllText|WriteAllText|ReadAllBytes|WriteAllBytes)/i,
    /\bDirectory\s*\.\s*(GetFiles|CreateDirectory|Delete|Exists)/i,
    /\bPath\s*\.\s*(Combine|GetFullPath|GetFileName)/i,
    /\bFileStream\b/i,
    /\bStreamReader\b/i,
    /\bStreamWriter\b/i
  ];
  
  return fileOperationPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if content contains user input patterns
 */
function hasUserInput(content: string): boolean {
  const userInputPatterns = [
    // Web frameworks
    /\breq\.params/i,
    /\breq\.query/i,
    /\breq\.body/i,
    /\breq\.files/i,
    /\brequest\.params/i,
    /\brequest\.query/i,
    /\brequest\.body/i,
    /\brequest\.files/i,
    /\bparams\[/i,
    /\bquery\[/i,
    /\bbody\[/i,
    
    // PHP
    /\$_GET\b/i,
    /\$_POST\b/i,
    /\$_REQUEST\b/i,
    /\$_FILES\b/i,
    
    // General patterns
    /\binput\s*\(/i,
    /\bprompt\s*\(/i,
    /\bgetParameter\b/i,
    /\bgetValue\b/i,
    /\bgetAttribute\b/i,
    /\bgetParameterValues\b/i,
    /\buser\s*\.\s*input/i,
    /\bfrom\s+user/i,
    /\breader\s*\.\s*readLine/i,
    /\bdocument\.getElementById\(/i,
    /\$(["']).*\1\.val\(\)/i,
    /\.value/i,
    /\bpython\s+input\s*\(/i,
    /\bfetch\s*\(/i,
    /\bxhr\s*\.\s*open\s*\(/i,
    /\bxmlhttp\s*\.\s*open\s*\(/i,
    /\bajax\s*\(/i,
    /\baxios\s*\.\s*(get|post|put|delete|patch)\s*\(/i
  ];
  
  return userInputPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if line contains file operations with user input
 */
function hasFileOperationWithUserInput(line: string): boolean {
  // Specific patterns for file operations with variables
  const fileOpWithVarPatterns = [
    // JavaScript/Node.js
    /\bfs\s*\.\s*(?:read|write|append|create|open|unlink|access|stat|exists)(?:File|Sync)?\s*\(\s*(.*)$/i,
    /\bpath\s*\.\s*(?:join|resolve|normalize)\s*\(\s*(.*)$/i,
    /\brequire\s*\(\s*(.*)$/i,
    /\bimport\s*\(\s*(.*)$/i,
    
    // Python
    /\bopen\s*\(\s*(.*)$/i,
    /\bos\s*\.\s*path\s*\.\s*(?:join|exists|isfile|isdir)\s*\(\s*(.*)$/i,
    
    // PHP
    /(?:fopen|file_get_contents|file_put_contents|readfile|include|require|include_once|require_once)\s*\(\s*(.*)$/i,
    
    // Java
    /\bnew\s+File\s*\(\s*(.*)$/i,
    /\bFiles\s*\.\s*(?:read|write|copy|move|delete|exists)\s*\(\s*(.*)$/i,
    
    // General
    /\b(?:read|write|open|create|delete)\w*\s*\(\s*(.*[a-zA-Z].*)\s*\)/i
  ];
  
  // Variables that might contain user input
  const userInputVarPatterns = [
    /\buser/i,
    /\binput/i,
    /\bparam/i,
    /\bquery/i,
    /\brequest/i,
    /\breq\b/i,
    /\bpath/i,
    /\bfilename/i,
    /\bfile/i,
    /\bdocument/i,
    /\bupload/i,
    /\burl/i,
    /\bid\b/i,
    /\bname\b/i,
    /\bvalue\b/i,
    /\$_[A-Z]+/i
  ];
  
  // Check if line contains both a file operation with a variable and a variable that might contain user input
  for (const fileOpPattern of fileOpWithVarPatterns) {
    const match = line.match(fileOpPattern);
    if (match && match[1]) {
      const paramText = match[1];
      for (const userVarPattern of userInputVarPatterns) {
        if (userVarPattern.test(paramText)) {
          return true;
        }
      }
    }
  }
  
  return false;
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
 * Check if code has proper path validation
 */
function hasPathValidation(code: string): boolean {
  const pathValidationPatterns = [
    // Path normalization and validation
    /\bpath\s*\.\s*normalize\s*\(/i,
    /\bpath\s*\.\s*resolve\s*\(/i,
    /\b(?:resolve|normalize|validate|sanitize|check)Path\b/i,
    
    // Directory checking
    /\.startsWith\s*\(\s*(?:dir|directory|root|base|__dirname)\b/i,
    /\bpath\s*\.\s*dirname\s*\(/i,
    /\bpath\s*\.\s*relative\s*\(/i,
    /\bpath\s*\.\s*isAbsolute\s*\(/i,
    
    // Explicit validation
    /\bvalidate\w*Path\b/i,
    /\bsanitize\w*Path\b/i,
    /\bcheck\w*Path\b/i,
    /\bisValid\w*Path\b/i,
    /\bresolve\s*\.\.\/\b/i,
    
    // Regular expressions for path validation
    /\.replace\s*\(\s*\/\.\.\//i,
    /\.match\s*\(\s*\/\^[\\\/]?(?!\.{2}[\\\/]|\.{2}$)/i,
    /\.replace\s*\(\s*\/\.\./i,
    
    // Traversal protection
    /\.indexOf\s*\(\s*['"]\.\.['"].*===?\s*-1/i,
    /\.includes\s*\(\s*['"]\.\.['"].*!==?\s*true/i,
    /!.*\.includes\s*\(\s*['"]\.\.['"].*\)/i,
    
    // Whitelist approaches
    /\ballowlist\b/i,
    /\bwhitelist\b/i,
    /\bsafelist\b/i,
    /\ballowedPaths\b/i,
    /\bvalidPaths\b/i,
    
    // Framework protections
    /\bexpress\s*\.\s*static\s*\(/i,
    /\bend_points_outside_root\s*=\s*false/i,
    /\bserve_files_outside_of_root\s*=\s*false/i
  ];
  
  return pathValidationPatterns.some(pattern => pattern.test(code));
}

/**
 * Get remediation based on file type
 */
function getRemediation(filePath: string): string {
  if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    // JavaScript/TypeScript remediation
    return `Prevent path traversal by validating and sanitizing file paths:

\`\`\`javascript
const path = require('path');
const fs = require('fs');

// VULNERABLE CODE
function readUserFile(fileName) {
  const filePath = './documents/' + fileName;
  return fs.readFileSync(filePath, 'utf8');
}

// SECURE CODE - Approach 1: Normalize and verify the path
function readUserFileSafely1(fileName) {
  const basePath = path.resolve('./documents');
  // Normalize the path to handle ../ sequences
  const filePath = path.normalize(path.join(basePath, fileName));
  
  // Verify the normalized path still starts with the base path
  if (!filePath.startsWith(basePath)) {
    throw new Error('Invalid file path');
  }
  
  return fs.readFileSync(filePath, 'utf8');
}

// SECURE CODE - Approach 2: Whitelist approach
function readUserFileSafely2(fileName) {
  // Only allow alphanumeric filenames with extensions
  if (!/^[a-zA-Z0-9_-]+\.[a-zA-Z0-9]+$/.test(fileName)) {
    throw new Error('Invalid file name');
  }
  
  const filePath = path.join('./documents', fileName);
  return fs.readFileSync(filePath, 'utf8');
}

// SECURE CODE - Approach 3: Remove path traversal sequences
function readUserFileSafely3(fileName) {
  // Remove path traversal sequences
  const sanitizedName = fileName.replace(/\.\.\//g, '').replace(/\.\./g, '');
  const filePath = path.join('./documents', sanitizedName);
  return fs.readFileSync(filePath, 'utf8');
}

// SECURE CODE - Approach 4: Using a security library
// npm install express-validator
const { param, validationResult } = require('express-validator');

app.get('/documents/:fileName', [
  // Validate fileName parameter
  param('fileName').custom(value => {
    if (value.includes('../') || value.includes('..\\')) {
      throw new Error('Path traversal detected');
    }
    if (!/^[a-zA-Z0-9_-]+\.[a-zA-Z0-9]+$/.test(value)) {
      throw new Error('Invalid file name format');
    }
    return true;
  })
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }
  
  const basePath = path.resolve('./documents');
  const filePath = path.join(basePath, req.params.fileName);
  
  // Extra protection
  const resolvedPath = path.resolve(filePath);
  if (!resolvedPath.startsWith(basePath)) {
    return res.status(403).json({ error: 'Access denied' });
  }
  
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      return res.status(404).json({ error: 'File not found' });
    }
    res.send(data);
  });
});
\`\`\`

Best practices for preventing path traversal:
1. Normalize paths using path.normalize() to resolve ../ sequences
2. Always verify that final paths are within the intended directory
3. Use path.resolve() to get absolute paths for comparison
4. Consider a whitelist approach for allowed filenames
5. Implement proper input validation and sanitization
6. Use security libraries for input validation
7. Avoid using user input directly in file operations`;
  } else if (/\.py$/i.test(filePath)) {
    // Python remediation
    return `Prevent path traversal by validating and sanitizing file paths:

\`\`\`python
import os
from pathlib import Path

# VULNERABLE CODE
def read_user_file(filename):
    file_path = os.path.join('./documents', filename)
    with open(file_path, 'r') as file:
        return file.read()

# SECURE CODE - Approach 1: Normalize and verify the path
def read_user_file_safely_1(filename):
    base_path = os.path.abspath('./documents')
    # Normalize the path to handle ../ sequences
    file_path = os.path.normpath(os.path.join(base_path, filename))
    
    # Verify the normalized path still starts with the base path
    if not file_path.startswith(base_path):
        raise ValueError('Invalid file path')
    
    with open(file_path, 'r') as file:
        return file.read()

# SECURE CODE - Approach 2: Whitelist approach
def read_user_file_safely_2(filename):
    import re
    # Only allow alphanumeric filenames with extensions
    if not re.match(r'^[a-zA-Z0-9_-]+\.[a-zA-Z0-9]+$', filename):
        raise ValueError('Invalid file name')
    
    file_path = os.path.join('./documents', filename)
    with open(file_path, 'r') as file:
        return file.read()

# SECURE CODE - Approach 3: Using pathlib for safer path handling
def read_user_file_safely_3(filename):
    # Define the base directory
    base_dir = Path('./documents').resolve()
    
    try:
        # Attempt to resolve the complete path
        file_path = (base_dir / filename).resolve()
        
        # Check if the resolved path is within the base directory
        if not str(file_path).startswith(str(base_dir)):
            raise ValueError('Invalid file path')
        
        return file_path.read_text()
    except (ValueError, OSError) as e:
        raise ValueError(f'Error accessing file: {e}')

# SECURE CODE - Approach 4: Using a web framework with built-in protections
# Flask example with path validation
from flask import Flask, request, abort, send_from_directory
import re

app = Flask(__name__)

@app.route('/documents/<filename>')
def get_document(filename):
    # Validate filename
    if not re.match(r'^[a-zA-Z0-9_-]+\.[a-zA-Z0-9]+$', filename):
        abort(400, 'Invalid filename')
    
    # Use send_from_directory which has built-in path traversal protection
    return send_from_directory('documents', filename)
\`\`\`

Best practices for preventing path traversal in Python:
1. Use os.path.normpath() to normalize paths and resolve ../ sequences
2. Always verify that final paths are within the intended directory using startswith()
3. Consider using pathlib for safer path manipulation
4. Implement proper input validation with regex patterns
5. Use built-in framework protections like Flask's send_from_directory
6. Avoid using user input directly in file operations
7. Apply the principle of least privilege when accessing files`;
  } else if (/\.php$/i.test(filePath)) {
    // PHP remediation
    return `Prevent path traversal by validating and sanitizing file paths:

\`\`\`php
<?php
// VULNERABLE CODE
function readUserFile($filename) {
    $filePath = './documents/' . $filename;
    return file_get_contents($filePath);
}

// SECURE CODE - Approach 1: Normalize and verify the path
function readUserFileSafely1($filename) {
    $basePath = realpath('./documents');
    // Normalize the path to handle ../ sequences
    $filePath = $basePath . '/' . $filename;
    $realPath = realpath($filePath);
    
    // Verify the normalized path still starts with the base path
    if ($realPath === false || strpos($realPath, $basePath) !== 0) {
        throw new Exception('Invalid file path');
    }
    
    return file_get_contents($realPath);
}

// SECURE CODE - Approach 2: Whitelist approach
function readUserFileSafely2($filename) {
    // Only allow alphanumeric filenames with extensions
    if (!preg_match('/^[a-zA-Z0-9_-]+\\.[a-zA-Z0-9]+$/', $filename)) {
        throw new Exception('Invalid file name');
    }
    
    $filePath = './documents/' . $filename;
    return file_get_contents($filePath);
}

// SECURE CODE - Approach 3: Remove path traversal sequences
function readUserFileSafely3($filename) {
    // Remove path traversal sequences
    $sanitizedName = str_replace(['../', '..\\', '../', '..'], '', $filename);
    $filePath = './documents/' . $sanitizedName;
    return file_get_contents($filePath);
}

// SECURE CODE - Approach 4: Using basename to get just the filename
function readUserFileSafely4($filename) {
    // Get only the basename, removing any directory components
    $safeFilename = basename($filename);
    $filePath = './documents/' . $safeFilename;
    return file_get_contents($filePath);
}

// SECURE CODE - Approach 5: Web framework with validation
// Laravel example with validation
Route::get('/documents/{filename}', function ($filename) {
    // Validate filename
    $validator = Validator::make(['filename' => $filename], [
        'filename' => 'required|regex:/^[a-zA-Z0-9_-]+\\.[a-zA-Z0-9]+$/'
    ]);
    
    if ($validator->fails()) {
        return response()->json(['error' => 'Invalid filename'], 400);
    }
    
    $basePath = realpath(public_path('documents'));
    $filePath = $basePath . '/' . $filename;
    $realPath = realpath($filePath);
    
    if ($realPath === false || strpos($realPath, $basePath) !== 0) {
        return response()->json(['error' => 'File not found'], 404);
    }
    
    return response()->file($realPath);
});
?>
\`\`\`

Best practices for preventing path traversal in PHP:
1. Use realpath() to resolve the actual path and check if it's within the allowed directory
2. Apply the basename() function to strip directory components
3. Implement proper input validation with regex patterns
4. Use framework features like Laravel's Validator and Response
5. Consider a whitelist approach for allowed filenames
6. Avoid using user input directly in file operations
7. Implement proper error handling without revealing system information`;
  } else {
    // Generic remediation
    return `Prevent path traversal vulnerabilities by following these best practices:

1. Normalize and validate file paths:
   - Use language-specific path normalization functions
   - Always verify normalized paths are within allowed directories
   - Implement proper path comparison with absolute paths

2. Input validation approaches:
   - Implement whitelist validation for filenames (e.g., alphanumeric with extensions only)
   - Reject filenames containing suspicious sequences like '../'
   - Use regular expressions to validate input format

3. Filesystem security:
   - Apply the principle of least privilege
   - Set appropriate file permissions
   - Use dedicated directories for user-accessible files

4. Implementation techniques:
   - Use built-in framework protections when available
   - Consider using security libraries for input validation
   - Implement proper error handling without system information disclosure

5. Additional protections:
   - Consider using unique, unpredictable file names
   - Map user input to pre-defined resources instead of direct path construction
   - Log access attempts and implement monitoring for suspicious patterns

Example secure pattern (pseudocode):
\`\`\`
function safelyAccessFile(userProvidedFileName):
    // Step 1: Validate input format
    if (!isValidFileName(userProvidedFileName)):
        throw AccessDeniedError
    
    // Step 2: Construct and normalize path
    basePath = getAbsolutePath(SAFE_DIRECTORY)
    filePath = normalizePath(join(basePath, userProvidedFileName))
    
    // Step 3: Verify path is still within allowed directory
    if (!filePath.startsWith(basePath)):
        throw AccessDeniedError
    
    // Step 4: Safely access the file
    return readFile(filePath)
\`\`\`

Always refer to language-specific documentation for secure file access patterns, as implementation details vary significantly.`;
  }
}