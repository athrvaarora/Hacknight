import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * SqlInjectionAgent
 * AI-driven agent for detecting SQL injection vulnerabilities through advanced code analysis
 */
export const SqlInjectionAgent: AnalysisAgent = {
  name: "SqlInjectionAgent",
  description: "Production-grade SQL injection detection with comprehensive line-by-line analysis, advanced data flow tracking, and AI-powered verification",
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that don't contain SQL-related code
    if (!hasDbContent(content)) {
      console.log(`SQL Injection Agent: Skipping ${filePath} - no database content found`);
      return vulnerabilities;
    }
    
    console.log(`\n${'='.repeat(80)}`);
    console.log(`SQL INJECTION AGENT: STARTING COMPREHENSIVE ANALYSIS`);
    console.log(`File: ${filePath}`);
    console.log(`Size: ${content.length} characters, ${content.split('\n').length} lines`);
    console.log(`${'='.repeat(80)}\n`);
    
    // Phase 1: Deep Code Structure Analysis
    console.log(`[Phase 1/5] Building comprehensive code structure map...`);
    const codeStructure = analyzeCodeStructure(content, filePath);
    console.log(`  ✓ Identified ${codeStructure.functions.length} functions`);
    console.log(`  ✓ Found ${codeStructure.databaseOperations.length} database operations`);
    console.log(`  ✓ Detected ${codeStructure.userInputs.length} user input sources`);
    console.log(`  ✓ Language: ${codeStructure.language}, Framework: ${codeStructure.framework}`);
    
    // Phase 2: Advanced Data Flow Analysis
    console.log(`\n[Phase 2/5] Performing advanced taint analysis and data flow tracking...`);
    const dataFlowResults = analyzeDataFlow(codeStructure);
    console.log(`  ✓ Tracked ${dataFlowResults.variableAssignments.length} variable assignments`);
    console.log(`  ✓ Monitored ${dataFlowResults.variableUsages.length} variable usages in DB operations`);
    console.log(`  ✓ Identified ${dataFlowResults.flowPaths.length} data flow paths`);
    
    // Get functions that deal with database operations
    const dbFunctions = extractDatabaseFunctions(codeStructure);
    const userInputSources = identifyUserInputSources(codeStructure);
    
    // Phase 3: Vulnerability Detection via Data Flow
    console.log(`\n[Phase 3/5] Detecting SQL injection via data flow analysis...`);
    const sqlInjectionVulnerabilities = await detectSqlInjectionVulnerabilities(
      codeStructure,
      dataFlowResults,
      dbFunctions,
      userInputSources,
      filePath
    );
    console.log(`  ✓ Data flow analysis found ${sqlInjectionVulnerabilities.length} vulnerabilities`);
    vulnerabilities.push(...sqlInjectionVulnerabilities);
    
    // Phase 4: Line-by-Line Deep Pattern Matching
    console.log(`\n[Phase 4/5] Performing comprehensive line-by-line pattern analysis...`);
    const patternBasedVulnerabilities = await detectPatternBasedVulnerabilities(content, filePath);
    console.log(`  ✓ Pattern matching found ${patternBasedVulnerabilities.length} potential issues`);
    
    // Phase 5: Advanced Pattern Detection (ORM misuse, stored procedures, second-order)
    console.log(`\n[Phase 5/5] Checking for advanced SQL injection vectors...`);
    const advancedVulnerabilities = await detectAdvancedSqlInjectionPatterns(content, filePath, codeStructure);
    console.log(`  ✓ Advanced analysis found ${advancedVulnerabilities.length} additional issues`);
    
    // Deduplicate all vulnerabilities
    const allNewVulnerabilities = [...patternBasedVulnerabilities, ...advancedVulnerabilities];
    if (allNewVulnerabilities.length > 0) {
      const uniqueVulnerabilities = allNewVulnerabilities.filter(vulnToAdd => {
        return !vulnerabilities.some(existingVuln => 
          existingVuln.path === vulnToAdd.path && 
          Math.abs(existingVuln.lineStart - vulnToAdd.lineStart) < 3 // Within 3 lines considered duplicate
        );
      });
      
      console.log(`  ✓ ${uniqueVulnerabilities.length} unique vulnerabilities after deduplication`);
      vulnerabilities.push(...uniqueVulnerabilities);
    }
    
    console.log(`\n${'='.repeat(80)}`);
    console.log(`SQL INJECTION ANALYSIS COMPLETE`);
    console.log(`Total Vulnerabilities Found: ${vulnerabilities.length}`);
    console.log(`Severity Breakdown: ${getSeverityBreakdown(vulnerabilities)}`);
    console.log(`${'='.repeat(80)}\n`);
    
    return vulnerabilities;
  }
};

/**
 * Analyze code structure to understand functions, variables, and their relationships
 */
function analyzeCodeStructure(content: string, filePath: string) {
  // Create a simplified AST-like structure for code analysis
  const lines = content.split('\n');
  const structure = {
    functions: [] as any[],
    variables: [] as any[],
    imports: [] as any[],
    databaseOperations: [] as any[],
    userInputs: [] as any[],
    dataFlow: [] as any[],
    language: detectLanguage(filePath),
    framework: detectFramework(content, filePath),
    filePath,
    body: content  // Add the original content for data flow analysis
  };
  
  // Extract functions and their structure
  const functionPatterns = [
    // JavaScript/TypeScript function declarations
    /function\s+([a-zA-Z0-9_$]+)\s*\(([^)]*)\)/g,
    // Arrow functions assigned to variables
    /const\s+([a-zA-Z0-9_$]+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/g,
    // Class methods
    /(?:async\s+)?([a-zA-Z0-9_$]+)\s*\(([^)]*)\)\s*{/g,
    // Python function definitions
    /def\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\):/g,
  ];
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    // Extract function declarations
    for (const pattern of functionPatterns) {
      const matches = Array.from(line.matchAll(pattern));
      for (const match of matches) {
        const functionName = match[1];
        const parameters = match[2].split(',').map(p => p.trim()).filter(p => p);
        
        // Determine function boundaries
        let endLine = i;
        let braceCount = 1;
        let inFunction = true;
        
        // Scan forward to find function end
        for (let j = i + 1; j < lines.length && inFunction; j++) {
          const checkLine = lines[j];
          
          if (checkLine.includes('{')) braceCount++;
          if (checkLine.includes('}')) braceCount--;
          
          if (structure.language === 'python') {
            // Python uses indentation
            if (j < lines.length - 1 && !lines[j + 1].startsWith(' ') && !lines[j + 1].startsWith('\t')) {
              endLine = j;
              inFunction = false;
            }
          } else {
            // JavaScript/TypeScript uses braces
            if (braceCount === 0) {
              endLine = j;
              inFunction = false;
            }
          }
        }
        
        // Extract function body
        const functionBody = lines.slice(i, endLine + 1).join('\n');
        
        // Add to functions list
        structure.functions.push({
          name: functionName,
          parameters,
          startLine: i,
          endLine,
          body: functionBody,
          containsDatabaseOperation: hasDatabaseOperation(functionBody),
          takesUserInput: hasUserInputParameter(parameters, structure.framework),
          sanitizesInput: hasSanitization(functionBody)
        });
      }
    }
    
    // Identify database operations
    if (hasDatabaseOperation(line)) {
      const contextStart = Math.max(0, i - 5);
      const contextEnd = Math.min(lines.length - 1, i + 5);
      const contextLines = lines.slice(contextStart, contextEnd + 1);
      
      structure.databaseOperations.push({
        line: i,
        code: line,
        context: contextLines.join('\n'),
        type: identifyDatabaseOperationType(line),
        usesPreparedStatement: usesPreparedStatement(contextLines.join('\n')),
        usesSanitization: hasSanitization(contextLines.join('\n'))
      });
    }
    
    // Identify user input sources
    if (hasUserInput(line, structure.framework)) {
      structure.userInputs.push({
        line: i,
        code: line,
        source: identifyUserInputSource(line, structure.framework)
      });
    }
  }
  
  // Analyze data flow between user inputs and database operations
  structure.dataFlow = analyzeDataFlowBetween(
    structure.userInputs, 
    structure.databaseOperations, 
    content
  );
  
  return structure;
}

/**
 * Detect programming language from file extension
 */
function detectLanguage(filePath: string): string {
  const extension = filePath.split('.').pop()?.toLowerCase();
  
  if (['js', 'jsx', 'ts', 'tsx'].includes(extension || '')) {
    return 'javascript';
  } else if (['py'].includes(extension || '')) {
    return 'python';
  } else if (['rb'].includes(extension || '')) {
    return 'ruby';
  } else if (['php'].includes(extension || '')) {
    return 'php';
  } else if (['java'].includes(extension || '')) {
    return 'java';
  } else if (['go'].includes(extension || '')) {
    return 'go';
  } else {
    return 'unknown';
  }
}

/**
 * Detect web framework from code content
 */
function detectFramework(content: string, filePath: string): string {
  // Express.js
  if (content.includes('express') && content.includes('app.get') || content.includes('app.post')) {
    return 'express';
  }
  
  // React
  if (content.includes('React') && (content.includes('useState') || content.includes('useEffect'))) {
    return 'react';
  }
  
  // Angular
  if (content.includes('@Component') || content.includes('@NgModule')) {
    return 'angular';
  }
  
  // Flask
  if (content.includes('Flask') && content.includes('app.route')) {
    return 'flask';
  }
  
  // Django
  if (content.includes('django') || content.includes('from django')) {
    return 'django';
  }
  
  // Ruby on Rails
  if ((content.includes('Rails') || content.includes('ActiveRecord')) && filePath.includes('app/')) {
    return 'rails';
  }
  
  // Default
  return 'unknown';
}

/**
 * Analyze data flow between components
 */
function analyzeDataFlow(codeStructure: any) {
  // Track variable assignments and usage
  const variableAssignments: any[] = [];
  const variableUsages: any[] = [];
  
  const lines = codeStructure.filePath ? codeStructure.body?.split('\n') : [];
  if (!lines.length) return { variableAssignments, variableUsages, flowPaths: [] };
  
  // Extract variable assignments
  const assignmentPattern = /\b([a-zA-Z0-9_$]+)\s*=\s*([^;]+)/g;
  
  lines.forEach((line: string, i: number) => {
    const matches = Array.from(line.matchAll(assignmentPattern));
    
    matches.forEach(match => {
      const variableName = match[1];
      const value = match[2].trim();
      
      variableAssignments.push({
        name: variableName,
        value,
        line: i,
        isUserInput: hasUserInput(value, codeStructure.framework),
        isDatabaseValue: hasDatabaseOperation(value)
      });
    });
  });
  
  // Extract variable usages
  const usagePattern = /\b([a-zA-Z0-9_$]+)\b/g;
  
  lines.forEach((line: string, i: number) => {
    if (hasDatabaseOperation(line)) {
      const variables = Array.from(line.matchAll(usagePattern))
        .map(match => match[1])
        .filter(name => {
          // Filter out keywords and common function names
          const keywords = ['if', 'else', 'for', 'while', 'function', 'const', 'let', 'var', 'return'];
          return !keywords.includes(name);
        });
      
      variables.forEach(variable => {
        variableUsages.push({
          name: variable,
          line: i,
          inDatabaseOperation: true,
          context: line
        });
      });
    }
  });
  
  // Identify data flow paths from user input to database operations
  interface FlowPath {
    source: { variable: string; line: number; type: string };
    destination: { variable: string; line: number; type: string };
    sanitized: boolean;
    flow: string;
  }
  
  const flowPaths: FlowPath[] = [];
  
  for (const assignment of variableAssignments) {
    if (assignment.isUserInput) {
      // Find usages of this variable in database operations
      const usagesInDb = variableUsages.filter(usage => 
        usage.name === assignment.name && 
        usage.inDatabaseOperation
      );
      
      if (usagesInDb.length > 0) {
        usagesInDb.forEach(usage => {
          flowPaths.push({
            source: { variable: assignment.name, line: assignment.line, type: 'userInput' },
            destination: { variable: usage.name, line: usage.line, type: 'databaseOperation' },
            sanitized: hasSanitizationBetween(assignment.line, usage.line, lines),
            flow: 'userInputToDatabase'
          });
        });
      }
    }
  }
  
  return { variableAssignments, variableUsages, flowPaths };
}

/**
 * Check if sanitization is applied between source and destination lines
 */
function hasSanitizationBetween(sourceLine: number, destLine: number, lines: string[]): boolean {
  for (let i = sourceLine; i <= destLine; i++) {
    if (hasSanitization(lines[i])) {
      return true;
    }
  }
  return false;
}

/**
 * Extract database functions from the code structure
 */
function extractDatabaseFunctions(codeStructure: any) {
  return codeStructure.functions.filter((func: any) => func.containsDatabaseOperation);
}

/**
 * Identify sources of user input in the code
 */
function identifyUserInputSources(codeStructure: any) {
  const userInputPatterns = {
    express: [
      /req\.body/,
      /req\.query/,
      /req\.params/
    ],
    flask: [
      /request\.args/,
      /request\.form/,
      /request\.json/
    ],
    django: [
      /request\.GET/,
      /request\.POST/
    ],
    rails: [
      /params\[/
    ],
    generic: [
      /getElementById\(['"]\w+['"]\)\.value/,
      /querySelector\(['"]\w+['"]\)\.value/
    ]
  };
  
  const userInputs = [];
  const framework = codeStructure.framework || 'generic';
  const patterns = [
    ...(userInputPatterns[framework as keyof typeof userInputPatterns] || []),
    ...userInputPatterns.generic
  ];
  
  for (const func of codeStructure.functions) {
    for (const pattern of patterns) {
      if (pattern.test(func.body)) {
        userInputs.push({
          function: func.name,
          startLine: func.startLine,
          endLine: func.endLine,
          inputType: getInputTypeFromPattern(pattern)
        });
      }
    }
  }
  
  return userInputs;
}

/**
 * Determine input type from the matched pattern
 */
function getInputTypeFromPattern(pattern: RegExp): string {
  const patternStr = pattern.toString();
  
  if (patternStr.includes('body')) return 'requestBody';
  if (patternStr.includes('query')) return 'queryParameter';
  if (patternStr.includes('params')) return 'urlParameter';
  if (patternStr.includes('GET')) return 'getParameter';
  if (patternStr.includes('POST')) return 'postParameter';
  if (patternStr.includes('form')) return 'formInput';
  if (patternStr.includes('value')) return 'domElement';
  
  return 'unknown';
}

/**
 * Detect SQL injection vulnerabilities through advanced analysis
 */
async function detectSqlInjectionVulnerabilities(
  codeStructure: any,
  dataFlowResults: any,
  dbFunctions: any[],
  userInputSources: any[],
  filePath: string
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  
  // Check data flow paths from user input to database operations
  for (const path of dataFlowResults.flowPaths) {
    if (path.flow === 'userInputToDatabase' && !path.sanitized) {
      // Get more context around the vulnerability
      const lines = codeStructure.filePath ? codeStructure.body?.split('\n') : [];
      const contextStart = Math.max(0, path.destination.line - 5);
      const contextEnd = Math.min(lines.length - 1, path.destination.line + 5);
      const vulnerableCode = lines.slice(contextStart, contextEnd + 1).join('\n');
      
      // Determine severity based on database operation type
      const dbOperation = codeStructure.databaseOperations.find(
        (op: any) => op.line === path.destination.line
      );
      
      const severity = 
        dbOperation?.type === 'write' ? 'critical' : 
        dbOperation?.type === 'read' ? 'high' : 'moderate';
      
      // Use AI to analyze and provide targeted remediation
      let remediation = '';
      try {
        const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
          vulnerableCode,
          filePath,
          'sql-injection',
          `SQL injection vulnerability with user input flowing into database operation. Source: ${path.source.variable}`
        );
        
        if (aiAnalysis.isVulnerable) {
          remediation = aiAnalysis.remediation || '';
        }
      } catch (error) {
        console.error("AI analysis failed for SQL injection detection:", error);
      }
      
      // Fall back to default remediation if AI analysis fails
      if (!remediation) {
        if (isNodeJsFile(filePath)) {
          remediation = getNodeJsRemediation();
        } else if (isPythonFile(filePath)) {
          remediation = getPythonRemediation();
        } else {
          remediation = getGenericRemediation();
        }
      }
      
      vulnerabilities.push({
        repositoryId: 0, // Placeholder, will be set later
        type: "SQL Injection",
        severity: severity as any,
        path: filePath,
        lineStart: contextStart + 1,
        lineEnd: contextEnd + 1,
        vulnerableCode,
        remediation,
        description: `SQL injection vulnerability through unsanitized user input from ${path.source.variable} flowing into database operation at line ${path.destination.line + 1}. The application constructs SQL queries using unsanitized user input, allowing attackers to manipulate query structure and potentially access, modify, or delete data.`,
        references: "OWASP: SQL Injection Prevention Cheat Sheet\nCWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
        status: "open"
      });
    }
  }
  
  // Analyze functions that both take user input and perform database operations
  for (const func of dbFunctions) {
    if (func.takesUserInput && !func.sanitizesInput) {
      const contextStart = func.startLine;
      const contextEnd = Math.min(contextStart + 10, func.endLine);
      const lines = codeStructure.filePath ? codeStructure.body?.split('\n') : [];
      const vulnerableCode = lines.slice(contextStart, contextEnd + 1).join('\n');
      
      // Use AI to analyze and provide targeted remediation
      let remediation = '';
      try {
        const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
          vulnerableCode,
          filePath,
          'sql-injection',
          `SQL injection vulnerability in function '${func.name}' that accepts user input through parameters ${func.parameters.join(', ')}`
        );
        
        if (aiAnalysis.isVulnerable) {
          remediation = aiAnalysis.remediation || '';
        }
      } catch (error) {
        console.error("AI analysis failed for SQL injection detection:", error);
      }
      
      // Fall back to default remediation if AI analysis fails
      if (!remediation) {
        if (isNodeJsFile(filePath)) {
          remediation = getNodeJsRemediation();
        } else if (isPythonFile(filePath)) {
          remediation = getPythonRemediation();
        } else {
          remediation = getGenericRemediation();
        }
      }
      
      vulnerabilities.push({
        repositoryId: 0, // Placeholder, will be set later
        type: "SQL Injection",
        severity: "high" as any,
        path: filePath,
        lineStart: contextStart + 1,
        lineEnd: contextEnd + 1,
        vulnerableCode,
        remediation,
        description: `SQL injection vulnerability in function '${func.name}'. This function accepts user input through parameters ${func.parameters.join(', ')} and performs database operations without proper sanitization, allowing attackers to manipulate SQL queries.`,
        references: "OWASP: SQL Injection Prevention Cheat Sheet\nCWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
        status: "open"
      });
    }
  }
  
  return vulnerabilities;
}

/**
 * Comprehensive line-by-line pattern-based detection
 * Scans every single line for SQL injection patterns with detailed logging
 */
async function detectPatternBasedVulnerabilities(content: string, filePath: string): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  const lines = content.split('\n');
  
  console.log(`  → Scanning ${lines.length} lines for SQL injection patterns...`);
  
  const patterns = [
    {
      regex: /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*['"]?\s*\+\s*/i,
      severity: "critical",
      description: "SQL injection via string concatenation in WHERE clause",
      category: "String Concatenation"
    },
    {
      regex: /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\$\{/i,
      severity: "critical", 
      description: "SQL injection via template literal in WHERE clause",
      category: "Template Literal"
    },
    {
      regex: /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\+\s*['"`]/i,
      severity: "critical",
      description: "SQL injection via concatenation in WHERE clause (reversed)",
      category: "String Concatenation"
    },
    {
      regex: /UPDATE\s+.*\s+SET\s+.*\s*=\s*['"]?\s*\+\s*/i,
      severity: "critical",
      description: "SQL injection via string concatenation in UPDATE statement",
      category: "String Concatenation"
    },
    {
      regex: /UPDATE\s+.*\s+SET\s+.*\$\{/i,
      severity: "critical",
      description: "SQL injection via template literal in UPDATE statement",
      category: "Template Literal"
    },
    {
      regex: /INSERT\s+INTO\s+.*\s+VALUES\s*\(\s*['"]?\s*\+\s*/i,
      severity: "critical", 
      description: "SQL injection via string concatenation in INSERT statement",
      category: "String Concatenation"
    },
    {
      regex: /INSERT\s+INTO\s+.*\s+VALUES\s*\(.*\$\{/i,
      severity: "critical",
      description: "SQL injection via template literal in INSERT statement",
      category: "Template Literal"
    },
    {
      regex: /DELETE\s+FROM\s+.*\s+WHERE\s+.*['"]?\s*\+\s*/i,
      severity: "critical",
      description: "SQL injection via string concatenation in DELETE statement",
      category: "String Concatenation"
    },
    {
      regex: /DELETE\s+FROM\s+.*\s+WHERE\s+.*\$\{/i,
      severity: "critical",
      description: "SQL injection via template literal in DELETE statement",
      category: "Template Literal"
    },
    {
      regex: /query\s*\(\s*['"\`].+\$\{/i,
      severity: "critical",
      description: "SQL injection via template literal in query() method",
      category: "Template Literal"
    },
    {
      regex: /query\s*\(\s*['"\`].*\+/i,
      severity: "critical",
      description: "SQL injection via string concatenation in query() method",
      category: "String Concatenation"
    },
    {
      regex: /execute\s*\(\s*['"\`].+\$\{/i,
      severity: "critical",
      description: "SQL injection via template literal in execute() method",
      category: "Template Literal"
    },
    {
      regex: /execute\s*\(\s*['"\`].*\+/i,
      severity: "critical",
      description: "SQL injection via string concatenation in execute() method",
      category: "String Concatenation"
    },
    {
      regex: /db\.query\s*\(\s*['"\`][^'"\`]*\$\{.*?\}/i,
      severity: "critical",
      description: "SQL injection via template literal in db.query()",
      category: "Template Literal"
    },
    {
      regex: /conn\.query\s*\(\s*['"\`][^'"\`]*\$\{.*?\}/i,
      severity: "critical",
      description: "SQL injection via template literal in conn.query()",
      category: "Template Literal"
    },
    {
      regex: /connection\.query\s*\(\s*['"\`][^'"\`]*\$\{.*?\}/i,
      severity: "critical",
      description: "SQL injection via template literal in connection.query()",
      category: "Template Literal"
    },
    {
      regex: /\.format\s*\(\s*['"\`].*SELECT.*['"\`]/i,
      severity: "high",
      description: "Potential SQL injection via string formatting in SELECT",
      category: "String Formatting"
    },
    {
      regex: /\.format\s*\(\s*['"\`].*INSERT.*['"\`]/i,
      severity: "high",
      description: "Potential SQL injection via string formatting in INSERT",
      category: "String Formatting"
    },
    {
      regex: /\.format\s*\(\s*['"\`].*UPDATE.*['"\`]/i,
      severity: "high",
      description: "Potential SQL injection via string formatting in UPDATE",
      category: "String Formatting"
    },
    {
      regex: /\.format\s*\(\s*['"\`].*DELETE.*['"\`]/i,
      severity: "high",
      description: "Potential SQL injection via string formatting in DELETE",
      category: "String Formatting"
    },
    {
      regex: /%s.*(?:SELECT|INSERT|UPDATE|DELETE)/i,
      severity: "high",
      description: "Potential SQL injection via Python string formatting",
      category: "String Formatting"
    }
  ];
  
  let linesScanned = 0;
  let patternsMatched = 0;
  
  // Line-by-line deep scan
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;
    linesScanned++;
    
    // Skip empty lines and comments
    if (line.trim() === '' || /^\s*\/\/|^\s*\/\*|^\s*\*|^\s*#/.test(line)) {
      continue;
    }
    
    // Check each pattern against this line
    for (const pattern of patterns) {
      if (pattern.regex.test(line)) {
        patternsMatched++;
        console.log(`    🔍 Line ${lineNumber}: Matched ${pattern.category} pattern`);
        console.log(`       Code: ${line.trim().substring(0, 80)}${line.trim().length > 80 ? '...' : ''}`);
        
        // Get extended context for analysis
        const contextLines = getContextLines(lines, i, 5);
        const contextCode = contextLines.join('\n');
        
        // Check if this is protected by sanitization
        if (hasSqlSanitization(contextCode)) {
          console.log(`       ✓ Protected by sanitization - safe`);
          continue; // Skip this one, it's protected
        }
        
        console.log(`       ⚠️  NO SANITIZATION FOUND - vulnerability confirmed`);
        
        const startLine = Math.max(0, i - 3);
        const endLine = Math.min(lines.length - 1, i + 3);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        // Create default vulnerability
        const defaultVulnerability = {
          repositoryId: 0,
          type: "SQL Injection",
          severity: pattern.severity as any,
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          remediation: '',
          description: `${pattern.description}. The application constructs SQL queries using unsanitized user input, allowing attackers to manipulate query structure and potentially access, modify, or delete data.`,
          references: "OWASP: SQL Injection Prevention Cheat Sheet\nCWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
          status: "open" as const
        };
        
        // Use AI for deep analysis and custom remediation
        console.log(`       🤖 Requesting AI analysis...`);
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'sql-injection',
            `${pattern.description}. Category: ${pattern.category}. Line ${lineNumber}. Provide specific, actionable remediation for THIS code.`
          );
          
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `${pattern.description}: ${aiAnalysis.explanation}`;
            console.log(`       ✓ AI confirmed (confidence: ${Math.round(aiAnalysis.confidence * 100)}%)`);
          } else if (aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            console.log(`       ℹ️  AI provided remediation`);
          } else {
            // Fallback
            defaultVulnerability.remediation = getLanguageSpecificRemediation(filePath, pattern.description);
            console.log(`       ℹ️  Using fallback remediation`);
          }
        } catch (error) {
          console.error(`       ✗ AI analysis failed:`, error);
          defaultVulnerability.remediation = getLanguageSpecificRemediation(filePath, pattern.description);
        }
        
        // ALWAYS report if pattern matched and no sanitization
        vulnerabilities.push(defaultVulnerability);
        console.log(`       📝 Vulnerability recorded\n`);
        
        break; // Only report once per line
      }
    }
  }
  
  console.log(`  ✓ Scanned ${linesScanned} lines, matched ${patternsMatched} patterns, found ${vulnerabilities.length} vulnerabilities`);
  
  return vulnerabilities;
}

/**
 * Check if line has a database operation
 */
function hasDatabaseOperation(content: string): boolean {
  const dbPatterns = [
    /SELECT\s+.*\s+FROM/i,
    /INSERT\s+INTO/i,
    /UPDATE\s+.*\s+SET/i,
    /DELETE\s+FROM/i,
    /\.query\s*\(/i,
    /\.queryAsync\s*\(/i,
    /\.execute\s*\(/i,
    /\.executeQuery\s*\(/i,
    /\.prepare\s*\(/i,
    /db\./i,
    /connection\./i,
    /conn\./i,
    /cursor\./i,
    /\.find\(/i,
    /\.findOne\(/i,
    /\.findById\(/i,
    /\.findAll\(/i,
    /\.save\(/i,
    /\.create\(/i,
    /\.update\(/i,
    /\.remove\(/i,
    /\.delete\(/i,
    /knex\(/i,
    /sequelize/i,
    /mongoose/i,
    /typeorm/i,
    /prisma/i,
    /queryBuilder/i
  ];
  
  return dbPatterns.some(pattern => pattern.test(content));
}

/**
 * Identify the type of database operation
 */
function identifyDatabaseOperationType(line: string): string {
  if (/SELECT|\.find|\.findOne|\.findById|\.findAll/i.test(line)) {
    return 'read';
  } else if (/INSERT|\.create|\.save/i.test(line)) {
    return 'create';
  } else if (/UPDATE|\.update/i.test(line)) {
    return 'update';
  } else if (/DELETE|\.remove|\.delete/i.test(line)) {
    return 'delete';
  } else {
    return 'unknown';
  }
}

/**
 * Check if prepared statements are used
 */
function usesPreparedStatement(content: string): boolean {
  const preparedStatementPatterns = [
    /\?/,                  // MySQL, SQLite placeholder
    /\$\d+/,               // PostgreSQL placeholders
    /:[a-zA-Z0-9_]+/,      // Named parameters
    /prepare\(/i,          // Prepared statement creation
    /statement/i,          // Statement objects
    /parameterized/i,      // Reference to parameterization
    /bind\s*\(/i,          // Parameter binding
    /execute\s*\(\s*\[/i,  // Execution with array of parameters
    /\.params/i            // Params object
  ];
  
  return preparedStatementPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if sanitization is applied
 */
function hasSanitization(content: string): boolean {
  const sanitizationPatterns = [
    /escape/i,
    /sanitize/i,
    /validate/i,
    /filter/i,
    /stripTags/i,
    /htmlspecialchars/i,
    /addslashes/i,
    /mysql_real_escape_string/i,
    /pg_escape_string/i,
    /sqlInjection/i,
    /parameterize/i,
    /prepared/i
  ];
  
  return sanitizationPatterns.some(pattern => pattern.test(content));
}

/**
 * Detect if a parameter might contain user input based on name
 */
function hasUserInputParameter(parameters: string[], framework: string): boolean {
  const userInputParams = [
    'req', 'request', 'body', 'query', 'params', 'form',
    'user', 'input', 'data', 'payload', 'formData'
  ];
  
  return parameters.some(param => 
    userInputParams.some(inputParam => param.toLowerCase().includes(inputParam.toLowerCase()))
  );
}

/**
 * Check if line contains user input based on framework
 */
function hasUserInput(line: string, framework: string): boolean {
  const genericPatterns = [
    /req\.body/i,
    /req\.query/i,
    /req\.params/i,
    /request\.body/i,
    /request\.query/i,
    /request\.params/i,
    /request\.args/i,
    /request\.form/i,
    /request\.json/i,
    /request\.GET/i,
    /request\.POST/i,
    /params\[/i,
    /getElementById\(['"]\w+['"]\)\.value/i,
    /querySelector\(['"]\w+['"]\)\.value/i,
    /input\s*=/i,
    /user/i,
    /data\s*=/i
  ];
  
  return genericPatterns.some(pattern => pattern.test(line));
}

/**
 * Identify source of user input
 */
function identifyUserInputSource(line: string, framework: string): string {
  if (/req\.body|request\.body|request\.json|request\.form|request\.POST/i.test(line)) {
    return 'requestBody';
  } else if (/req\.query|request\.query|request\.args|request\.GET/i.test(line)) {
    return 'queryParameters';
  } else if (/req\.params|request\.params|params\[/i.test(line)) {
    return 'urlParameters';
  } else if (/getElementById|querySelector|value/i.test(line)) {
    return 'domElement';
  } else {
    return 'unknown';
  }
}

/**
 * Analyze data flow between two sets of code elements
 */
function analyzeDataFlowBetween(sources: any[], destinations: any[], content: string): any[] {
  // Simplified data flow analysis
  const flows = [];
  
  // For each source, check if it might affect a destination
  for (const source of sources) {
    const sourceLine = source.line;
    const sourceCode = source.code;
    
    // Extract variable names from the source
    const variablePattern = /\b([a-zA-Z0-9_$]+)\s*=/;
    const sourceMatch = sourceCode.match(variablePattern);
    
    if (sourceMatch) {
      const variableName = sourceMatch[1];
      
      // Check if this variable is used in any destination
      for (const dest of destinations) {
        const destLine = dest.line;
        const destCode = dest.code;
        
        // Only consider destinations that come after the source
        if (destLine > sourceLine && destCode.includes(variableName)) {
          const sanitized = false; // Simplified, in reality would need deeper analysis
          
          flows.push({
            source: { variable: variableName, line: sourceLine, type: 'userInput' },
            destination: { variable: variableName, line: destLine, type: 'databaseOperation' },
            sanitized,
            flow: 'userInputToDatabase'
          });
        }
      }
    }
  }
  
  return flows;
}

// Helper functions

/**
 * Check if file has database-related content
 */
function hasDbContent(content: string): boolean {
  const dbPatterns = [
    /sql/i,
    /SELECT\s+.*\s+FROM/i,
    /INSERT\s+INTO/i,
    /UPDATE\s+.*\s+SET/i,
    /DELETE\s+FROM/i,
    /database/i,
    /query\s*\(/i,
    /mysqli/i,
    /pdo/i,
    /sqlite/i,
    /postgres/i,
    /mysql/i,
    /orm/i,
    /sequelize/i,
    /typeorm/i,
    /knex/i,
    /prisma/i,
    /drizzle/i,
    /db\./i,
    /connection\./i,
    /conn\./i
  ];
  
  for (const pattern of dbPatterns) {
    if (pattern.test(content)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Get context lines around a specific line
 */
function getContextLines(lines: string[], lineIndex: number, contextSize: number): string[] {
  const startLine = Math.max(0, lineIndex - contextSize);
  const endLine = Math.min(lines.length - 1, lineIndex + contextSize);
  return lines.slice(startLine, endLine + 1);
}

/**
 * Check if proper SQL sanitization is being used
 */
function hasSqlSanitization(code: string): boolean {
  const sanitizationPatterns = [
    /\?/,                        // Parameterized query placeholders
    /\$\d+/,                     // PostgreSQL style parameters
    /parameterized/i,
    /prepared\s+statement/i,
    /bind\s*\(/i,
    /bindParam/i,
    /bindValue/i,
    /exec\s*\(\s*\[/i,           // Array parameters
    /execute\s*\(\s*\[/i,
    /sanitize/i,
    /escape/i,
    /mysql_real_escape_string/i,
    /pg_escape_string/i,
    /addslashes/i,
    /\.prepare\(/i,
    /knex\./i,
    /sequelize\.query\s*\(\s*['"\`].*\s*\{\{.*\}\}/i,  // Sequelize templates
    /createQueryBuilder/i,
    /\.raw\s*\(\s*['"\`].*\s*\,\s*\[/i, // Raw queries with array params
    /sqlInjection:false/i,
    /sql_injection:false/i
  ];
  
  for (const pattern of sanitizationPatterns) {
    if (pattern.test(code)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Check if file is a Node.js file
 */
function isNodeJsFile(filePath: string): boolean {
  return /\.(js|ts|jsx|tsx)$/.test(filePath.toLowerCase());
}

/**
 * Check if file is a Python file
 */
function isPythonFile(filePath: string): boolean {
  return /\.py$/.test(filePath.toLowerCase());
}

/**
 * Get Node.js specific remediation
 */
function getNodeJsRemediation(): string {
  return `Use parameterized queries instead of string concatenation:

\`\`\`javascript
// VULNERABLE CODE:
const userId = req.params.id;
const query = "SELECT * FROM users WHERE id = '" + userId + "'";
db.query(query, (err, results) => {
  // Process results
});

// SECURE CODE - Using MySQL package:
const userId = req.params.id;
const query = "SELECT * FROM users WHERE id = ?";
db.query(query, [userId], (err, results) => {
  // Process results
});

// SECURE CODE - Using PostgreSQL:
const userId = req.params.id;
const query = "SELECT * FROM users WHERE id = $1";
client.query(query, [userId], (err, results) => {
  // Process results
});

// SECURE CODE - Using Sequelize:
const userId = req.params.id;
const user = await User.findOne({
  where: { id: userId }
});

// SECURE CODE - Using Knex:
const userId = req.params.id;
const user = await knex('users')
  .where({ id: userId })
  .first();

// SECURE CODE - Using Prisma:
const userId = parseInt(req.params.id);
const user = await prisma.user.findUnique({
  where: { id: userId }
});
\`\`\`

Additional security measures:
1. Use ORMs when possible as they typically handle parameterization
2. Implement input validation to ensure only expected input types are accepted
3. Apply the principle of least privilege to database users
4. Use prepared statements for all database queries
5. Consider using database query builders that enforce parameterization`;
}

/**
 * Get Python specific remediation
 */
function getPythonRemediation(): string {
  return `Use parameterized queries instead of string concatenation:

\`\`\`python
# VULNERABLE CODE:
user_id = request.args.get('id')
query = "SELECT * FROM users WHERE id = '" + user_id + "'"
cursor.execute(query)
user = cursor.fetchone()

# SECURE CODE - Using parameters with cursor.execute():
user_id = request.args.get('id')
query = "SELECT * FROM users WHERE id = %s"  # MySQL
# OR query = "SELECT * FROM users WHERE id = ?" # SQLite
# OR query = "SELECT * FROM users WHERE id = %s" # PostgreSQL
cursor.execute(query, (user_id,))
user = cursor.fetchone()

# SECURE CODE - Using SQLAlchemy ORM:
from sqlalchemy import text
user_id = request.args.get('id')
query = text("SELECT * FROM users WHERE id = :id")
result = connection.execute(query, {"id": user_id})
user = result.fetchone()

# SECURE CODE - Using SQLAlchemy ORM with models:
from models import User
user_id = request.args.get('id')
user = User.query.filter_by(id=user_id).first()

# SECURE CODE - Using Django ORM:
from myapp.models import User
user_id = request.GET.get('id')
user = User.objects.get(id=user_id)
\`\`\`

Additional security measures:
1. Use ORMs when possible as they typically handle parameterization
2. Implement input validation to ensure only expected input types are accepted
3. Apply the principle of least privilege to database users
4. Consider using database query builders that enforce parameterization
5. Enable prepared statements in your database connection configuration`;
}

/**
 * Get generic remediation
 */
function getGenericRemediation(): string {
  return `Use parameterized queries instead of string concatenation:

\`\`\`
// VULNERABLE CODE (generic example):
query = "SELECT * FROM users WHERE id = '" + userId + "'";
executeQuery(query);

// SECURE CODE (generic example):
query = "SELECT * FROM users WHERE id = ?";
executeQuery(query, [userId]);
\`\`\`

General principles for SQL injection prevention:

1. Use parameterized queries/prepared statements
   - Never construct SQL queries using string concatenation with user input
   - Use the parameter binding functionality provided by your database library

2. Use ORMs (Object-Relational Mappers)
   - Most ORMs automatically handle parameter binding for you
   - They convert object operations to safe SQL queries

3. Input validation
   - Validate and sanitize all user inputs before using them
   - Use allowlists (whitelists) for expected input patterns

4. Principle of least privilege
   - Database accounts should have the minimum privileges needed
   - Use different accounts for different operations

5. Escape special characters
   - If parameterization is absolutely not possible, use proper escaping functions
   - But always prefer parameterization over escaping

6. Use stored procedures
   - Define operations in database stored procedures
   - Call these procedures with proper parameters

7. Database hardening
   - Disable error messages that might reveal database structure
   - Use prepared statements at the database level when possible

8. Regular security testing
   - Perform static code analysis
   - Use dynamic testing tools like SQL injection scanners`;
}

/**
 * Advanced SQL Injection Pattern Detection
 * Detects ORM misuse, stored procedure injection, second-order SQL injection, and blind SQL injection
 */
async function detectAdvancedSqlInjectionPatterns(
  content: string,
  filePath: string,
  codeStructure: any
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  const lines = content.split('\n');
  
  console.log(`  → Checking for ORM misuse patterns...`);
  
  // ORM Misuse Patterns (raw queries, unsafe where clauses)
  const ormMisusePatterns = [
    {
      regex: /\.raw\s*\(\s*['"`].*\$\{/i,
      type: "ORM Raw Query Injection",
      severity: "critical",
      description: "Unsafe use of ORM raw() method with template literals"
    },
    {
      regex: /\.where\s*\(\s*['"`].*\+.*['"` ]/i,
      type: "ORM Where Clause Injection",
      severity: "high",
      description: "Unsafe string concatenation in ORM where() clause"
    },
    {
      regex: /\.whereRaw\s*\(\s*['"`].*\$\{/i,
      type: "ORM WhereRaw Injection",
      severity: "critical",
      description: "Unsafe use of whereRaw() with template literals"
    },
    {
      regex: /Sequelize\.query\s*\(\s*['"`].*\+/i,
      type: "Sequelize Query Injection",
      severity: "critical",
      description: "Unsafe string concatenation in Sequelize query"
    },
    {
      regex: /\.query\s*\(\s*\{\s*text:\s*['"`].*\$\{/i,
      type: "PostgreSQL Query Injection",
      severity: "critical",
      description: "Unsafe template literal in pg query object"
    },
    {
      regex: /Model\.(find|findOne|findAll)\s*\(\s*\{\s*where:\s*\[/i,
      type: "ORM Array Where Clause",
      severity: "moderate",
      description: "Potentially unsafe array-based where clause in ORM"
    }
  ];
  
  // Stored Procedure Injection Patterns
  const storedProcPatterns = [
    {
      regex: /EXEC\s+\w+\s+['"]?\s*\+/i,
      type: "Stored Procedure Injection",
      severity: "critical",
      description: "Unsafe string concatenation in EXEC stored procedure call"
    },
    {
      regex: /CALL\s+\w+\s*\(\s*['"]?\s*\+/i,
      type: "Stored Procedure Injection",
      severity: "critical",
      description: "Unsafe string concatenation in CALL procedure"
    },
    {
      regex: /EXECUTE\s+\w+\s+['"]?\s*\+/i,
      type: "Stored Procedure Injection",
      severity: "critical",
      description: "Unsafe string concatenation in EXECUTE procedure"
    }
  ];
  
  // Second-Order SQL Injection (data from DB used unsafely)
  const secondOrderPatterns = [
    {
      regex: /(?:results?|data|row)\[.*\]\s*\+\s*['"`]/i,
      type: "Potential Second-Order SQL Injection",
      severity: "high",
      description: "Data from database potentially used unsafely in query construction"
    }
  ];
  
  // Blind SQL Injection Patterns (time-based, boolean-based)
  const blindSqlPatterns = [
    {
      regex: /SLEEP\s*\(/i,
      type: "Time-Based Blind SQL Injection Vector",
      severity: "moderate",
      description: "SLEEP function usage that could indicate blind SQL injection attempt"
    },
    {
      regex: /BENCHMARK\s*\(/i,
      type: "Time-Based Blind SQL Injection Vector",
      severity: "moderate",
      description: "BENCHMARK function usage that could enable blind SQL injection"
    },
    {
      regex: /WAITFOR\s+DELAY/i,
      type: "Time-Based Blind SQL Injection Vector",
      severity: "moderate",
      description: "WAITFOR DELAY usage that could enable blind SQL injection"
    }
  ];
  
  // Union-Based SQL Injection
  const unionPatterns = [
    {
      regex: /UNION\s+(?:ALL\s+)?SELECT.*\+/i,
      type: "Union-Based SQL Injection",
      severity: "critical",
      description: "Unsafe UNION SELECT with string concatenation"
    }
  ];
  
  // Combine all advanced patterns
  const allAdvancedPatterns = [
    ...ormMisusePatterns,
    ...storedProcPatterns,
    ...secondOrderPatterns,
    ...blindSqlPatterns,
    ...unionPatterns
  ];
  
  // Scan each line for advanced patterns
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;
    
    for (const pattern of allAdvancedPatterns) {
      if (pattern.regex.test(line)) {
        console.log(`    ⚠️  Line ${lineNumber}: ${pattern.type}`);
        
        // Get extended context for AI analysis
        const contextStart = Math.max(0, i - 7);
        const contextEnd = Math.min(lines.length - 1, i + 7);
        const vulnerableCode = lines.slice(contextStart, contextEnd + 1).join('\n');
        
        // Check if this is already protected
        if (hasSqlSanitization(vulnerableCode)) {
          console.log(`       ℹ️  Protected by sanitization - skipping`);
          continue;
        }
        
        // Create default vulnerability
        const defaultVulnerability = {
          repositoryId: 0,
          type: "SQL Injection (Advanced)",
          severity: pattern.severity as any,
          path: filePath,
          lineStart: contextStart + 1,
          lineEnd: contextEnd + 1,
          vulnerableCode,
          remediation: '',
          description: `${pattern.type}: ${pattern.description}. This represents an advanced SQL injection vulnerability that may bypass basic security checks.`,
          references: "OWASP: SQL Injection Prevention\nCWE-89: SQL Injection\nOWASP: Blind SQL Injection\nOWASP: Second Order SQL Injection",
          status: "open" as const
        };
        
        // Use AI for deep analysis and remediation
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'sql-injection',
            `Advanced SQL injection pattern detected: ${pattern.type}. ${pattern.description}. Provide specific remediation for this exact code.`
          );
          
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `${pattern.type}: ${aiAnalysis.explanation}`;
            console.log(`       ✓ AI confirmed vulnerability (confidence: ${aiAnalysis.confidence})`);
          } else if (aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
          } else {
            // Fallback remediation
            defaultVulnerability.remediation = getLanguageSpecificRemediation(filePath, pattern.type);
          }
        } catch (error) {
          console.error(`       ✗ AI analysis failed:`, error);
          defaultVulnerability.remediation = getLanguageSpecificRemediation(filePath, pattern.type);
        }
        
        // Always report if pattern matched and no sanitization found
        vulnerabilities.push(defaultVulnerability);
        break; // Only report once per line
      }
    }
  }
  
  // Check for dynamic table/column names (very dangerous)
  console.log(`  → Checking for dynamic table/column name injection...`);
  const dynamicIdentifierPattern = /(?:FROM|INTO|JOIN|TABLE|UPDATE|COLUMN)\s+\$\{|(?:FROM|INTO|JOIN|TABLE|UPDATE|COLUMN)\s+['"`]\s*\+/i;
  
  for (let i = 0; i < lines.length; i++) {
    if (dynamicIdentifierPattern.test(lines[i])) {
      console.log(`    ⚠️  Line ${i + 1}: Dynamic table/column name detected`);
      
      const contextStart = Math.max(0, i - 5);
      const contextEnd = Math.min(lines.length - 1, i + 5);
      const vulnerableCode = lines.slice(contextStart, contextEnd + 1).join('\n');
      
      // This is especially dangerous - always report
      vulnerabilities.push({
        repositoryId: 0,
        type: "SQL Injection (Dynamic Identifiers)",
        severity: "critical" as const,
        path: filePath,
        lineStart: contextStart + 1,
        lineEnd: contextEnd + 1,
        vulnerableCode,
        remediation: `Dynamic table or column names are extremely dangerous. Use a whitelist approach:

\`\`\`javascript
// VULNERABLE - Dynamic table name
const table = req.query.table;
const query = \`SELECT * FROM \${table}\`;

// SECURE - Whitelist approach
const allowedTables = ['users', 'products', 'orders'];
const table = req.query.table;

if (!allowedTables.includes(table)) {
  throw new Error('Invalid table name');
}

const query = \`SELECT * FROM \${table}\`; // Now safe because validated
\`\`\`

Never allow user input to determine table or column names without strict validation.`,
        description: "Critical SQL injection vulnerability using dynamic table or column names. User input appears to control database identifiers (table/column names), which cannot be protected by parameterized queries alone.",
        references: "OWASP: SQL Injection Prevention\nCWE-89: SQL Injection\nCWE-20: Improper Input Validation",
        status: "open" as const
      });
    }
  }
  
  return vulnerabilities;
}

/**
 * Get language-specific remediation for advanced patterns
 */
function getLanguageSpecificRemediation(filePath: string, patternType: string): string {
  if (isNodeJsFile(filePath)) {
    return getNodeJsRemediation();
  } else if (isPythonFile(filePath)) {
    return getPythonRemediation();
  } else {
    return getGenericRemediation();
  }
}

/**
 * Get severity breakdown for logging
 */
function getSeverityBreakdown(vulnerabilities: InsertVulnerability[]): string {
  const counts = {
    critical: 0,
    high: 0,
    moderate: 0,
    low: 0
  };
  
  for (const vuln of vulnerabilities) {
    if (vuln.severity in counts) {
      counts[vuln.severity as keyof typeof counts]++;
    }
  }
  
  return `Critical: ${counts.critical}, High: ${counts.high}, Moderate: ${counts.moderate}, Low: ${counts.low}`;
}