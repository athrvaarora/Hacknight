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
  description: 'Identifies path traversal vulnerabilities where user-supplied file paths can be manipulated to access unauthorized files',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain path traversal issues
    if (!isRelevantFile(filePath, content)) {
      console.log(`Path Traversal Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`Path Traversal Agent: Analyzing ${filePath}`);
    
    // Get all lines of the file
    const lines = content.split('\n');
    
    // Check for file operations with user input
    for (let i = 0; i < lines.length; i++) {
      const lineNumber = i + 1;
      const line = lines[i];
      
      // Skip comments and empty lines
      if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
        continue;
      }
      
      // Check for file operations that involve user input
      if (hasFileOperationWithUserInput(line)) {
        // Get context around the vulnerable line
        const contextLines = getContextLines(lines, i, 5);
        const vulnerableCode = contextLines.join('\n');
        
        // Check if there is proper path validation or sanitization
        if (!hasPathValidation(vulnerableCode)) {
          console.log(`Path Traversal Agent: Found potential vulnerability at line ${lineNumber} in ${filePath}`);
          
          // Default vulnerability that will be reported
          const defaultVulnerability = {
            repositoryId: 0, // Will be set by the caller
            type: 'Path Traversal',
            severity: 'high' as const,
            path: filePath,
            lineStart: Math.max(1, lineNumber - 5),
            lineEnd: Math.min(lines.length, lineNumber + 5),
            vulnerableCode,
            remediation: getRemediation(filePath),
            description: 'Path traversal vulnerability detected. User input is used in file operations without proper validation or sanitization, allowing attackers to access files outside the intended directory.',
            references: 'OWASP: Path Traversal\nCWE-22: Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)\nMITRE ATT&CK: T1083 - File and Directory Discovery',
            status: 'open' as const
          };
          
          try {
            // Use AI to enhance the vulnerability report
            const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
              vulnerableCode,
              filePath,
              'path-traversal',
              'Checking for path traversal vulnerabilities where user input can access unauthorized files'
            );
            
            // Use AI analysis to enhance the vulnerability report if available
            if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
              defaultVulnerability.remediation = aiAnalysis.remediation;
              defaultVulnerability.description = `Path traversal vulnerability detected. ${aiAnalysis.explanation}`;
            }
          } catch (error) {
            console.error(`Error analyzing path traversal with AI for ${filePath}:`, error);
          }
          
          // Always report the vulnerability if pattern matches and no validation
          vulnerabilities.push(defaultVulnerability);
        }
      }
    }
    
    console.log(`Path Traversal Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for path traversal analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension - MORE permissive to catch ALL vulnerabilities
  const isRelevantExtension = /\.(js|ts|jsx|tsx|py|php|rb|java|go|cs|cpp|c|jsp|asp|aspx|scala|kt|swift|rs)$/i.test(filePath);
  
  // Skip ONLY test files and documentation
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss)$/i.test(filePath);
  
  // More permissive: analyze ANY code file (not just those with obvious patterns)
  // This ensures we don't miss vulnerabilities in files that don't match pre-filters
  return isRelevantExtension && !isTestFile && !isDocFile;
}

/**
 * Check if content contains file operation patterns
 */
function hasFileOperations(content: string): boolean {
  const fileOperationPatterns = [
    // Node.js file operations
    /\bfs\.(read|write|open|close|readFile|writeFile|appendFile|readdir|access|stat|unlink|rename|mkdir|rmdir)\b/i,
    /\bpath\.(join|resolve|normalize)\s*\(/i,
    /\brequire\s*\(\s*['"]fs['"]\s*\)/i,
    
    // Python file operations  
    /\bopen\s*\(/i,
    /\bwith\s+open\s*\(/i,
    /\bos\.(path\.|listdir|walk|access|remove|rename|stat|mkdir|rmdir)\b/i,
    /\bimport\s+os\b/i,
    /\bfrom\s+os\s+import\b/i,
    
    // PHP file operations
    /\b(fopen|file_get_contents|file_put_contents|readfile|include|require|include_once|require_once)\s*\(/i,
    
    // Java file operations
    /\b(FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\b/i,
    /\bFiles\.(read|write|list|lines|walk|move|copy|delete|exists)\b/i,
    /\bPaths\.get\s*\(/i,
    
    // Ruby file operations
    /\bFile\.(open|read|write|readlines|exist\?|rename|delete)\b/i,
    /\bDir\.(glob|foreach|entries|mkdir|pwd)\b/i
  ];
  
  return fileOperationPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if content contains user input patterns
 */
function hasUserInput(content: string): boolean {
  const userInputPatterns = [
    // HTTP request parameters - be specific about request object access
    /\b(req\.params|req\.query|req\.body|req\.files|request\.params|request\.query|request\.body|request\.files)\b/i,
    /\b(params|query|body)\[["'].*["']\]/i,
    
    // PHP inputs - specific superglobals
    /\b(\$_GET|\$_POST|\$_REQUEST|\$_FILES)\b/i,
    
    // Python inputs - specific request object access
    /\b(request\.(args|form|values|files|json|data)|flask\.request\.|django\.request\.)\b/i,
    
    // File upload handling patterns
    /\b(multer|upload|formidable|busboy|express-fileupload)\b/i,
    
    // Command line arguments (less risky but still relevant)
    /\b(process\.argv|sys\.argv|ARGV|args\[)\b/i
  ];
  
  return userInputPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if line contains file operations with user input
 */
function hasFileOperationWithUserInput(line: string): boolean {
  // File operation patterns - specific to actual file system operations
  const fileOpPatterns = [
    // Filesystem operations in various languages
    /\bfs\.(read|write|open|close|readFile|writeFile|appendFile|readdir|readSync|writeSync|access|stat|unlink|rename|mkdir|rmdir|createReadStream|createWriteStream)\b/i,
    /\bpath\.(join|resolve|normalize)\s*\(/i,
    /\b(open|with\s+open)\s*\(/i,
    /\bos\.(path\.|listdir|walk|access|remove|rename|stat)\b/i,
    /\b(fopen|file_get_contents|file_put_contents|readfile|include|require)\s*\(/i,
    /\b(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(/i,
    /\bFiles\.(read|write|list|lines|walk|move|copy|delete|exists|createDirectory|createFile)\b/i,
    /\bPaths\.get\s*\(/i,
    /\bFile\.(open|read|write|readlines|exist\?|rename|delete|chmod|unlink)\b/i,
    /\bDir\.(glob|foreach|entries|mkdir|pwd|chdir|rmdir)\b/i
  ];
  
  // User input patterns - very specific to actual request handling
  const userInputPatterns = [
    /\breq\.(params|query|body|files)\b/i,
    /\brequest\.(params|query|body|files|args|form|values|json|data)\b/i,
    /\b(params|query|body)\[["'][a-zA-Z0-9_]+["']\]/i,
    /\b\$_(GET|POST|REQUEST|FILES)\[/i,
    /\bprocess\.argv\[/i,
    /\bsys\.argv\[/i
  ];
  
  // Check if line contains both a file operation and a user input pattern
  return fileOpPatterns.some(pattern => pattern.test(line)) && 
         userInputPatterns.some(pattern => pattern.test(line));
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
    // Path sanitization functions
    /\b(normalize|resolve|join|basename|sanitize|escape|validate|isValidPath)\b/i,
    
    // Path validation patterns
    /\bpath\s*\.\s*(normalize|resolve|join)\s*\(/i,
    /\brequire\s*\(\s*['"]path['"]\s*\)/i,
    
    // Regular expressions for path validation
    /\/(\\.|[^\/])+\/\.+/i,
    /\.test\s*\(\s*.*\s*\)/i,
    /\.match\s*\(\s*.*\s*\)/i,
    
    // Common path traversal prevention techniques
    /\.replace\s*\(\s*\/\.\.\/g/i,
    /\.indexOf\s*\(\s*['"]\.\.['"].*\s*===?\s*-1\)/i,
    /\.startsWith\s*\(\s*['"]\//i,
    /\.includes\s*\(\s*['"]\.\.['"].*\s*===?\s*false\)/i,
    
    // Path constraints
    /\bconst\s+allowedPaths\b/i,
    /\bwhitelist\b/i,
    /\ballowedDirectories\b/i,
    /\ballowedFiles\b/i,
    
    // Directory traversal detection
    /\bif\s*\(.*\.\..*\)/i,
    /\bif\s*\(.*includes\s*\(.*\.\..*\)\)/i,
    /\bif\s*\(.*indexOf\s*\(.*\.\..*\)\)/i,
    
    // Check for basedir pattern
    /\bconst\s+basedir\b/i,
    /\bconst\s+baseDir\b/i,
    /\bconst\s+BASE_DIR\b/i,
    /join\s*\(\s*__dirname/i,
    /resolve\s*\(\s*__dirname/i
  ];
  
  return pathValidationPatterns.some(pattern => pattern.test(code));
}

/**
 * Get remediation based on file type
 */
function getRemediation(filePath: string): string {
  if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    // JavaScript/TypeScript remediation
    return `Prevent path traversal vulnerabilities by implementing proper path validation and sanitization:

\`\`\`javascript
const path = require('path');
const fs = require('fs');
const express = require('express');

const app = express();
app.use(express.json());

// VULNERABLE CODE
app.get('/download', (req, res) => {
  const fileName = req.query.file;
  const filePath = './public/files/' + fileName;
  
  // Vulnerable: Direct use of user input in file path
  fs.readFile(filePath, (err, data) => {
    if (err) {
      return res.status(404).send('File not found');
    }
    res.send(data);
  });
});

// SECURE CODE - Approach 1: Path normalization and basedir checking
app.get('/download-secure1', (req, res) => {
  const fileName = req.query.file;
  
  // Check if fileName is provided and is a string
  if (!fileName || typeof fileName !== 'string') {
    return res.status(400).send('Invalid file name');
  }
  
  // Normalize the path and ensure it doesn't contain directory traversal
  const normalizedPath = path.normalize(fileName).replace(/^(\\.\\.\\/)+/, '');
  
  // Define a base directory for allowed files
  const baseDir = path.join(__dirname, 'public', 'files');
  
  // Join the baseDir and normalized fileName
  const filePath = path.join(baseDir, normalizedPath);
  
  // Ensure the resulting path starts with the baseDir
  if (!filePath.startsWith(baseDir)) {
    return res.status(403).send('Access denied');
  }
  
  fs.readFile(filePath, (err, data) => {
    if (err) {
      return res.status(404).send('File not found');
    }
    res.send(data);
  });
});

// SECURE CODE - Approach 2: Whitelist of allowed files
app.get('/download-secure2', (req, res) => {
  const fileName = req.query.file;
  
  // Check if fileName is provided and is a string
  if (!fileName || typeof fileName !== 'string') {
    return res.status(400).send('Invalid file name');
  }
  
  // Define a whitelist of allowed files
  const allowedFiles = ['report.pdf', 'sample.txt', 'image.jpg'];
  
  if (!allowedFiles.includes(fileName)) {
    return res.status(403).send('Access denied');
  }
  
  const filePath = path.join(__dirname, 'public', 'files', fileName);
  
  fs.readFile(filePath, (err, data) => {
    if (err) {
      return res.status(404).send('File not found');
    }
    res.send(data);
  });
});

// SECURE CODE - Approach 3: Using path.basename to only use filename
app.get('/download-secure3', (req, res) => {
  const fileName = req.query.file;
  
  // Check if fileName is provided and is a string
  if (!fileName || typeof fileName !== 'string') {
    return res.status(400).send('Invalid file name');
  }
  
  // Extract only the basename (filename) from the path
  const safeFileName = path.basename(fileName);
  
  const filePath = path.join(__dirname, 'public', 'files', safeFileName);
  
  fs.readFile(filePath, (err, data) => {
    if (err) {
      return res.status(404).send('File not found');
    }
    res.send(data);
  });
});

// SECURE CODE - Approach 4: Using regex to validate filename format
app.get('/download-secure4', (req, res) => {
  const fileName = req.query.file;
  
  // Check if fileName is provided and is a string
  if (!fileName || typeof fileName !== 'string') {
    return res.status(400).send('Invalid file name');
  }
  
  // Only allow alphanumeric filenames with certain extensions
  const validFilePattern = /^[a-zA-Z0-9_-]+\\.(pdf|txt|jpg|png)$/;
  
  if (!validFilePattern.test(fileName)) {
    return res.status(400).send('Invalid file format');
  }
  
  const filePath = path.join(__dirname, 'public', 'files', fileName);
  
  fs.readFile(filePath, (err, data) => {
    if (err) {
      return res.status(404).send('File not found');
    }
    res.send(data);
  });
});
\`\`\`

Best practices for preventing path traversal vulnerabilities in JavaScript/TypeScript:
1. Use path.join() with __dirname or a base directory to construct file paths
2. Normalize user input with path.normalize() and remove directory traversal sequences
3. Validate that the final path is within the intended directory (starts with base directory)
4. Use path.basename() to extract just the filename when only a filename is expected
5. Implement a whitelist of allowed files or file patterns
6. Use regular expressions to validate file formats
7. Always validate user input before using it in file operations
8. Consider using a file access abstraction layer that enforces security rules`;
  } else if (/\.(py)$/i.test(filePath)) {
    // Python remediation
    return `Prevent path traversal vulnerabilities by implementing proper path validation and sanitization:

\`\`\`python
import os
from os.path import join, abspath, basename, normpath
from pathlib import Path
import re
from flask import Flask, request, send_file

app = Flask(__name__)

# VULNERABLE CODE
@app.route('/download')
def download_file():
    filename = request.args.get('file')
    file_path = 'public/files/' + filename
    
    # Vulnerable: Direct use of user input in file path
    return send_file(file_path)

# SECURE CODE - Approach 1: Path normalization and basedir checking
@app.route('/download-secure1')
def download_secure1():
    filename = request.args.get('file')
    
    if not filename or not isinstance(filename, str):
        return "Invalid file name", 400
    
    # Define a base directory for allowed files
    base_dir = abspath(join(app.root_path, 'public', 'files'))
    
    # Normalize the path and remove directory traversal
    normalized_path = normpath(filename).lstrip('/')
    
    # Join the base_dir and normalized filename
    file_path = join(base_dir, normalized_path)
    
    # Ensure the resulting path starts with the base_dir
    if not file_path.startswith(base_dir):
        return "Access denied", 403
    
    if os.path.isfile(file_path):
        return send_file(file_path)
    else:
        return "File not found", 404

# SECURE CODE - Approach 2: Whitelist of allowed files
@app.route('/download-secure2')
def download_secure2():
    filename = request.args.get('file')
    
    if not filename or not isinstance(filename, str):
        return "Invalid file name", 400
    
    # Define a whitelist of allowed files
    allowed_files = ['report.pdf', 'sample.txt', 'image.jpg']
    
    if filename not in allowed_files:
        return "Access denied", 403
    
    file_path = join(app.root_path, 'public', 'files', filename)
    
    if os.path.isfile(file_path):
        return send_file(file_path)
    else:
        return "File not found", 404

# SECURE CODE - Approach 3: Using os.path.basename to only use filename
@app.route('/download-secure3')
def download_secure3():
    filename = request.args.get('file')
    
    if not filename or not isinstance(filename, str):
        return "Invalid file name", 400
    
    # Extract only the basename (filename) from the path
    safe_filename = basename(filename)
    
    file_path = join(app.root_path, 'public', 'files', safe_filename)
    
    if os.path.isfile(file_path):
        return send_file(file_path)
    else:
        return "File not found", 404

# SECURE CODE - Approach 4: Using regex to validate filename format
@app.route('/download-secure4')
def download_secure4():
    filename = request.args.get('file')
    
    if not filename or not isinstance(filename, str):
        return "Invalid file name", 400
    
    # Only allow alphanumeric filenames with certain extensions
    valid_file_pattern = re.compile(r'^[a-zA-Z0-9_-]+\\.(pdf|txt|jpg|png)$')
    
    if not valid_file_pattern.match(filename):
        return "Invalid file format", 400
    
    file_path = join(app.root_path, 'public', 'files', filename)
    
    if os.path.isfile(file_path):
        return send_file(file_path)
    else:
        return "File not found", 404

# SECURE CODE - Approach 5: Using pathlib (Python 3.4+)
@app.route('/download-secure5')
def download_secure5():
    filename = request.args.get('file')
    
    if not filename or not isinstance(filename, str):
        return "Invalid file name", 400
    
    # Define base directory and file path using pathlib
    base_dir = Path(app.root_path) / 'public' / 'files'
    
    try:
        # resolve() will fail if the path points outside base_dir due to symlinks
        file_path = (base_dir / filename).resolve()
        
        # Ensure the file is within base_dir
        if not str(file_path).startswith(str(base_dir)):
            return "Access denied", 403
        
        if file_path.is_file():
            return send_file(str(file_path))
        else:
            return "File not found", 404
    except (ValueError, FileNotFoundError):
        return "Invalid path", 400
\`\`\`

Best practices for preventing path traversal vulnerabilities in Python:
1. Use os.path.join() or pathlib.Path with absolute paths to construct file paths
2. Normalize user input with os.path.normpath() and remove directory traversal sequences
3. Validate that the final path is within the intended directory
4. Use os.path.basename() or Path.name to extract just the filename
5. Use pathlib.Path.resolve() to resolve symlinks and canonicalize paths, with proper checks
6. Implement a whitelist of allowed files or file patterns
7. Use regular expressions to validate file formats
8. Always validate user input before using it in file operations`;
  } else if (/\.(php)$/i.test(filePath)) {
    // PHP remediation
    return `Prevent path traversal vulnerabilities by implementing proper path validation and sanitization:

\`\`\`php
<?php
// VULNERABLE CODE
function getFile() {
    $filename = $_GET['file'];
    $filepath = 'public/files/' . $filename;
    
    // Vulnerable: Direct use of user input in file path
    if (file_exists($filepath)) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . basename($filepath) . '"');
        readfile($filepath);
    } else {
        echo 'File not found';
    }
}

// SECURE CODE - Approach 1: Path normalization and basedir checking
function getFileSecure1() {
    $filename = isset($_GET['file']) ? $_GET['file'] : '';
    
    if (empty($filename) || !is_string($filename)) {
        header('HTTP/1.0 400 Bad Request');
        echo 'Invalid file name';
        return;
    }
    
    // Define a base directory for allowed files
    $base_dir = realpath(__DIR__ . '/public/files');
    
    // Remove directory traversal sequences
    $filename = str_replace('../', '', $filename);
    $filename = str_replace('..\\\\', '', $filename);
    
    // Join the base_dir and sanitized filename
    $filepath = $base_dir . '/' . $filename;
    
    // Ensure the resulting path starts with the base_dir
    if (strpos(realpath($filepath), $base_dir) !== 0) {
        header('HTTP/1.0 403 Forbidden');
        echo 'Access denied';
        return;
    }
    
    if (file_exists($filepath) && is_file($filepath)) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . basename($filepath) . '"');
        readfile($filepath);
    } else {
        header('HTTP/1.0 404 Not Found');
        echo 'File not found';
    }
}

// SECURE CODE - Approach 2: Whitelist of allowed files
function getFileSecure2() {
    $filename = isset($_GET['file']) ? $_GET['file'] : '';
    
    if (empty($filename) || !is_string($filename)) {
        header('HTTP/1.0 400 Bad Request');
        echo 'Invalid file name';
        return;
    }
    
    // Define a whitelist of allowed files
    $allowed_files = ['report.pdf', 'sample.txt', 'image.jpg'];
    
    if (!in_array($filename, $allowed_files)) {
        header('HTTP/1.0 403 Forbidden');
        echo 'Access denied';
        return;
    }
    
    $filepath = __DIR__ . '/public/files/' . $filename;
    
    if (file_exists($filepath) && is_file($filepath)) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . basename($filepath) . '"');
        readfile($filepath);
    } else {
        header('HTTP/1.0 404 Not Found');
        echo 'File not found';
    }
}

// SECURE CODE - Approach 3: Using basename to only use filename
function getFileSecure3() {
    $filename = isset($_GET['file']) ? $_GET['file'] : '';
    
    if (empty($filename) || !is_string($filename)) {
        header('HTTP/1.0 400 Bad Request');
        echo 'Invalid file name';
        return;
    }
    
    // Extract only the basename (filename) from the path
    $safe_filename = basename($filename);
    
    $filepath = __DIR__ . '/public/files/' . $safe_filename;
    
    if (file_exists($filepath) && is_file($filepath)) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . $safe_filename . '"');
        readfile($filepath);
    } else {
        header('HTTP/1.0 404 Not Found');
        echo 'File not found';
    }
}

// SECURE CODE - Approach 4: Using regex to validate filename format
function getFileSecure4() {
    $filename = isset($_GET['file']) ? $_GET['file'] : '';
    
    if (empty($filename) || !is_string($filename)) {
        header('HTTP/1.0 400 Bad Request');
        echo 'Invalid file name';
        return;
    }
    
    // Only allow alphanumeric filenames with certain extensions
    if (!preg_match('/^[a-zA-Z0-9_-]+\\.(pdf|txt|jpg|png)$/', $filename)) {
        header('HTTP/1.0 400 Bad Request');
        echo 'Invalid file format';
        return;
    }
    
    $filepath = __DIR__ . '/public/files/' . $filename;
    
    if (file_exists($filepath) && is_file($filepath)) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        readfile($filepath);
    } else {
        header('HTTP/1.0 404 Not Found');
        echo 'File not found';
    }
}
?>
\`\`\`

Best practices for preventing path traversal vulnerabilities in PHP:
1. Use realpath() to resolve and canonicalize paths
2. Check that the resolved path starts with the intended base directory
3. Sanitize user input by removing directory traversal sequences
4. Use basename() to extract just the filename when only a filename is expected
5. Implement a whitelist of allowed files or file patterns
6. Use regular expressions to validate file formats
7. Always validate that the file exists AND is a file (not a directory or symlink)
8. Avoid passing user input directly to file system functions`;
  } else {
    // Generic remediation
    return `Prevent path traversal vulnerabilities by implementing proper path validation and sanitization:

General strategies across all programming languages:

1. Input Validation and Sanitization:
   - Validate file input using whitelists of allowed characters, formats, and extensions
   - Reject input containing path traversal sequences like "../" or "..\\"
   - Normalize paths to remove redundant separators and resolve references
   - Use absolute paths with a secure base directory

2. File Access Controls:
   - Define and enforce a secure base directory for all file operations
   - Verify that the final resolved path is within the intended directory
   - Use path canonicalization functions to resolve the actual file path
   - Extract just the filename component when only a filename is needed

3. Implementation Techniques:
   - Use language-specific path manipulation libraries instead of string operations
   - Implement a whitelist of allowed files or directories
   - Apply multiple layers of validation
   - Add additional security through proper file permission settings

4. Security by Design:
   - Consider using a virtual file system abstraction layer
   - Implement access control checks based on user permissions
   - Log all file access attempts for security monitoring
   - Use sandboxing or containerization when possible

Example secure pattern (pseudocode):
\`\`\`
function getSecureFilePath(userInput, baseDirectory):
    // Step 1: Validate input
    if !isValidInput(userInput):
        throw InvalidInputError
    
    // Step 2: Sanitize by removing path traversal sequences
    sanitizedInput = removeDotDotSlash(userInput)
    
    // Step 3: Normalize path
    normalizedPath = normalizePath(sanitizedInput)
    
    // Step 4: Join with base directory and resolve
    fullPath = resolveFullPath(joinPath(baseDirectory, normalizedPath))
    
    // Step 5: Verify the path is within the base directory
    if !isWithinDirectory(fullPath, baseDirectory):
        throw AccessDeniedError
    
    // Step 6: Verify file exists and is appropriate type
    if !fileExists(fullPath) or !isRegularFile(fullPath):
        throw FileNotFoundError
    
    return fullPath
\`\`\`

Always refer to language-specific documentation for secure file handling patterns, as implementation details vary.`;
  }
}