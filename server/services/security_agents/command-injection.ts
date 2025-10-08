import { AnalysisAgent } from '../github';
import { InsertVulnerability } from '@shared/schema';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * Command Injection Detection Agent
 * Identifies command injection vulnerabilities in code
 * 
 * Command injection allows an attacker to execute arbitrary commands on the host
 * operating system via a vulnerable application. This occurs when an application
 * passes unsafe user-supplied data to a system shell.
 */
export const CommandInjectionAgent: AnalysisAgent = {
  name: 'Command Injection Detection',
  description: 'Identifies command injection vulnerabilities where user input can be used to execute arbitrary system commands',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain command injection issues
    if (!isRelevantFile(filePath, content)) {
      console.log(`Command Injection Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }

    console.log(`Command Injection Agent: Analyzing ${filePath}`);
    
    // Check if file contains patterns that might indicate command injection
    if (hasCommandExecutionPatterns(content)) {
      // Get all lines of the file
      const lines = content.split('\n');
      
      // Check each line for potential command injection vulnerabilities
      for (let i = 0; i < lines.length; i++) {
        const lineNumber = i + 1;
        const line = lines[i];
        
        // Check for user input being used in command execution
        if (hasUserInputInCommands(line)) {
          const contextLines = getContextLines(lines, i, 5);
          const vulnerableCode = contextLines.join('\n');
          
          // Determine if proper validation or sanitization is in place
          if (!hasSanitization(vulnerableCode)) {
            console.log(`Command Injection Agent: Found potential vulnerability at line ${lineNumber} in ${filePath}`);
            
            // Default vulnerability that will be reported
            const defaultVulnerability = {
              repositoryId: 0, // Will be set by the caller
              type: 'Command Injection',
              severity: 'critical' as const,
              path: filePath,
              lineStart: lineNumber - 3 > 0 ? lineNumber - 3 : 1,
              lineEnd: lineNumber + 3 < lines.length ? lineNumber + 3 : lines.length,
              vulnerableCode,
              remediation: getRemediation(filePath),
              description: 'Command injection vulnerability detected. User input appears to be used in command execution without proper sanitization, allowing attackers to execute arbitrary system commands.',
              references: 'OWASP: Command Injection\nCWE-78: Improper Neutralization of Special Elements used in an OS Command\nMITRE ATT&CK: T1059 - Command and Scripting Interpreter',
              status: 'open' as const
            };
            
            // Use AI to enhance analysis and provide better remediation
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'command-injection',
                'Checking for command injection vulnerabilities'
              );
              
              // Use AI analysis to enhance the vulnerability report if available
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `Command injection vulnerability detected. ${aiAnalysis.explanation}`;
              }
            } catch (error) {
              console.error(`Error analyzing command injection with AI for ${filePath}:`, error);
            }
            
            // Always report the vulnerability if pattern matches and no sanitization
            vulnerabilities.push(defaultVulnerability);
          }
        }
      }
    }
    
    console.log(`Command Injection Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

/**
 * Check if the file is relevant for command injection analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension - be MORE permissive to catch more vulnerabilities
  const isRelevantExtension = /\.(js|ts|jsx|tsx|py|php|rb|pl|sh|bash|java|go|cs|scala|kt|swift|rs)$/i.test(filePath);
  
  // Skip ONLY test files and documentation (but analyze everything else)
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss)$/i.test(filePath);
  
  // More permissive: analyze ANY code file that might have command execution
  // Don't require patterns in content - just check if it's a relevant file type
  return isRelevantExtension && !isTestFile && !isDocFile;
}

/**
 * Check if content contains command execution patterns
 */
function hasCommandExecutionPatterns(content: string): boolean {
  const commandExecutionPatterns = [
    // JavaScript/TypeScript
    /\bexec\s*\(/i,
    /\bspawn\s*\(/i,
    /\bchild_process\b/i,
    /\.exec\s*\(/i,
    /\.spawn\s*\(/i,
    /\.execSync\s*\(/i,
    /\.spawnSync\s*\(/i,
    /\.execFile\s*\(/i,
    /\.fork\s*\(/i,
    /\bshell\s*\.\s*run\s*\(/i,
    
    // Python
    /\bos\.system\s*\(/i,
    /\bos\.popen\s*\(/i,
    /\bsubprocess\b/i,
    /\bsubprocess\.Popen\s*\(/i,
    /\bsubprocess\.call\s*\(/i,
    /\bsubprocess\.run\s*\(/i,
    /\bsubprocess\.check_output\s*\(/i,
    /\bcommands\.getoutput\s*\(/i,
    /\bcommands\.getstatusoutput\s*\(/i,
    
    // PHP
    /\bexec\s*\(/i,
    /\bshell_exec\s*\(/i,
    /\bsystem\s*\(/i,
    /\bpassthru\s*\(/i,
    /\bproc_open\s*\(/i,
    /\bpopen\s*\(/i,
    /\`.*\`/i,  // Backticks in PHP
    
    // Ruby
    /\`.*\`/i,  // Backticks in Ruby
    /\%x\{.*\}/i,
    /\%x\(.*\)/i,
    /\bsystem\s*\(/i,
    /\bexec\s*\(/i,
    /\bOpen3\.popen3\s*\(/i,
    
    // Java
    /\bRuntime\.getRuntime\(\)\.exec\s*\(/i,
    /\bProcessBuilder\s*\(/i,
    /\bProcess\s*\(/i,
    
    // Go
    /\bexec\.Command\s*\(/i,
    /\bos\/exec\b/i,
    /\bos.StartProcess\s*\(/i
  ];
  
  return commandExecutionPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if line contains user input being used in command execution
 */
function hasUserInputInCommands(line: string): boolean {
  // Skip comments and empty lines
  if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
    return false;
  }
  
  // Patterns that indicate command execution
  const commandPatterns = [
    /exec\s*\(/i,
    /spawn\s*\(/i,
    /system\s*\(/i,
    /popen\s*\(/i,
    /subprocess\.(Popen|call|run|check_output)\s*\(/i,
    /shell_exec\s*\(/i,
    /passthru\s*\(/i,
    /proc_open\s*\(/i,
    /Runtime\.getRuntime\(\)\.exec\s*\(/i,
    /ProcessBuilder\s*\(/i,
    /exec\.Command\s*\(/i,
    /\`.*\${.*}.*\`/i,  // Template literals in JavaScript
    /\`.*\$(.*)\`/i,    // Command substitution in shell
    /\`.*\`/i           // Backticks for command execution
  ];
  
  // Patterns that indicate user input
  const userInputPatterns = [
    /req\.params/i,
    /req\.query/i,
    /req\.body/i,
    /request\.params/i,
    /request\.query/i,
    /request\.body/i,
    /\$_GET/i,
    /\$_POST/i,
    /\$_REQUEST/i,
    /\$_COOKIE/i,
    /params\[/i,
    /\bgetParameter\s*\(/i,
    /\binput\s*\(/i,
    /\bprompt\s*\(/i,
    /\.value/i,
    /document\.getElementById\(/i,
    /\.innerHTML/i,
    /\.val\(\)/i
  ];
  
  // Check if line contains both command execution and user input
  return (
    commandPatterns.some(pattern => pattern.test(line)) &&
    userInputPatterns.some(pattern => pattern.test(line))
  );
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
 * Check if code has proper sanitization for command injection
 */
function hasSanitization(code: string): boolean {
  const sanitizationPatterns = [
    // JavaScript/Node.js
    /\bshelljs\b/i,
    /\bchild_process\.execFile\b/i,  // execFile is safer than exec
    /\.replace\(/i,
    /\.match\(/i,
    /\bvalidate\b/i,
    /\bescapeShellArg\b/i,
    /\bescapeShellCmd\b/i,
    /\bsanitize\b/i,
    /\bescape\b/i,
    
    // Python
    /\bshlex\.quote\b/i,
    /\bshlex\.split\b/i,
    /\bpipes\.quote\b/i,
    /\bsubprocess\.list2cmdline\b/i,
    /\bsubprocess\.Popen\([^,]+,\s*shell\s*=\s*False/i,
    
    // PHP
    /\bescapeshellarg\b/i,
    /\bescapeshellcmd\b/i,
    
    // General
    /\bwhitelist\b/i,
    /\ballowlist\b/i,
    /\bregex\b/i,
    /\.match\(/i
  ];
  
  return sanitizationPatterns.some(pattern => pattern.test(code));
}

/**
 * Get remediation for command injection based on file type
 */
function getRemediation(filePath: string): string {
  if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    // JavaScript/TypeScript remediation
    return `Prevent command injection by avoiding shell execution when possible and properly validating input:

\`\`\`javascript
// VULNERABLE CODE
const { exec } = require('child_process');
function runCommand(input) {
  exec('ls ' + input, (error, stdout, stderr) => {
    console.log(stdout);
  });
}

// REMEDIATION 1: Use child_process.execFile (doesn't invoke shell)
const { execFile } = require('child_process');
function runCommandSafely(input) {
  execFile('ls', [input], (error, stdout, stderr) => {
    console.log(stdout);
  });
}

// REMEDIATION 2: Validate input against whitelist
const { exec } = require('child_process');
function runCommandWithValidation(input) {
  // Only allow alphanumeric characters
  if (!/^[a-zA-Z0-9]+$/.test(input)) {
    throw new Error('Invalid input');
  }
  exec('ls ' + input, (error, stdout, stderr) => {
    console.log(stdout);
  });
}

// REMEDIATION 3: Use a dedicated library
const shelljs = require('shelljs');
function runCommandWithShellJS(input) {
  // ShellJS has built-in protections
  shelljs.ls(input);
}
\`\`\`

Best practices for preventing command injection:
1. Avoid passing user input to command execution functions
2. Use safer alternatives like execFile or spawn with shell=false
3. If shell execution is required, validate input against a strict whitelist
4. Use libraries with built-in protections
5. Implement proper input sanitization
6. Consider using a dedicated library for the task instead of executing commands`;
  } else if (/\.py$/i.test(filePath)) {
    // Python remediation
    return `Prevent command injection by avoiding shell execution when possible and properly validating input:

\`\`\`python
import os
import subprocess
import shlex

# VULNERABLE CODE
def run_command(input_param):
    os.system('ls ' + input_param)  # Vulnerable to injection

# REMEDIATION 1: Use subprocess with shell=False (preferred)
def run_command_safely(input_param):
    subprocess.run(['ls', input_param], shell=False)  # Pass arguments as a list

# REMEDIATION 2: Use shlex.quote for shell commands
def run_shell_command_safely(input_param):
    safe_param = shlex.quote(input_param)
    subprocess.run(f'ls {safe_param}', shell=True)

# REMEDIATION 3: Validate input against whitelist
def run_command_with_validation(input_param):
    # Only allow alphanumeric characters
    if not input_param.isalnum():
        raise ValueError("Invalid input")
    subprocess.run(['ls', input_param], shell=False)
\`\`\`

Best practices for preventing command injection in Python:
1. Always use subprocess with shell=False and pass arguments as a list
2. If you must use shell=True, sanitize inputs with shlex.quote
3. Implement proper input validation against a strict whitelist
4. Avoid os.system, os.popen and similar functions that invoke a shell
5. Use the principle of least privilege for your application
6. Consider higher-level libraries instead of executing commands directly`;
  } else if (/\.php$/i.test(filePath)) {
    // PHP remediation
    return `Prevent command injection by avoiding shell execution when possible and properly validating input:

\`\`\`php
<?php
// VULNERABLE CODE
function runCommand($input) {
    system('ls ' . $input);  // Vulnerable to injection
}

// REMEDIATION 1: Use escapeshellarg for parameters
function runCommandSafely($input) {
    system('ls ' . escapeshellarg($input));
}

// REMEDIATION 2: Validate input against whitelist
function runCommandWithValidation($input) {
    // Only allow alphanumeric characters
    if (!preg_match('/^[a-zA-Z0-9]+$/', $input)) {
        throw new Exception('Invalid input');
    }
    system('ls ' . $input);
}

// REMEDIATION 3: Use safer alternatives
function runCommandWithoutShell($input) {
    $descriptors = [
        0 => ['pipe', 'r'],  // STDIN
        1 => ['pipe', 'w'],  // STDOUT
        2 => ['pipe', 'w']   // STDERR
    ];
    
    $process = proc_open('ls', $descriptors, $pipes);
    
    if (is_resource($process)) {
        fwrite($pipes[0], $input);
        fclose($pipes[0]);
        
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[2]);
        
        proc_close($process);
        
        return $output;
    }
    
    return false;
}
?>
\`\`\`

Best practices for preventing command injection in PHP:
1. Use escapeshellarg() for arguments and escapeshellcmd() for commands
2. Implement proper input validation against a strict whitelist
3. Avoid passing user input to command execution functions
4. Consider using alternatives to shell commands
5. Use proper configuration settings (disable_functions, etc.)
6. Implement proper error handling without revealing command details`;
  } else {
    // Generic remediation
    return `Prevent command injection by following these best practices:

1. Avoid passing user input to command execution functions
2. Use safer alternatives that don't invoke a shell
3. If shell execution is required:
   - Validate input against a strict whitelist
   - Use language-specific escaping functions
   - Consider using an allow-list of permitted commands
4. Implement proper input sanitization
5. Use libraries with built-in protections
6. Consider higher-level alternatives instead of executing commands
7. Apply the principle of least privilege
8. Implement proper error handling without revealing command details

The specific implementation varies by language, but these principles apply universally.`;
  }
}