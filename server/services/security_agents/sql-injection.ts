import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';

/**
 * SqlInjectionAgent
 * Specialized agent for detecting SQL injection vulnerabilities with high accuracy
 */
export const SqlInjectionAgent: AnalysisAgent = {
  name: "SqlInjectionAgent",
  description: "Advanced SQL injection vulnerability detection",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that don't contain SQL-related code
    if (!hasDbContent(content)) {
      return vulnerabilities;
    }
    
    const lines = content.split('\n');
    
    const patterns = [
      {
        regex: /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*['"]?\s*\+\s*/i,
        severity: "critical",
        description: "SQL injection vulnerability (string concatenation in WHERE clause)"
      },
      {
        regex: /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\$\{/i,
        severity: "critical", 
        description: "SQL injection vulnerability (template literal in WHERE clause)"
      },
      {
        regex: /UPDATE\s+.*\s+SET\s+.*\s*=\s*['"]?\s*\+\s*/i,
        severity: "critical",
        description: "SQL injection vulnerability (string concatenation in UPDATE statement)"
      },
      {
        regex: /INSERT\s+INTO\s+.*\s+VALUES\s*\(\s*['"]?\s*\+\s*/i,
        severity: "critical", 
        description: "SQL injection vulnerability (string concatenation in INSERT statement)"
      },
      {
        regex: /DELETE\s+FROM\s+.*\s+WHERE\s+.*['"]?\s*\+\s*/i,
        severity: "critical",
        description: "SQL injection vulnerability (string concatenation in DELETE statement)"
      },
      {
        regex: /query\s*\(\s*['"\`].+\$\{/i,
        severity: "critical",
        description: "SQL injection vulnerability (unsanitized template literal in query)"
      },
      {
        regex: /execute\s*\(\s*['"\`].+\$\{/i,
        severity: "critical",
        description: "SQL injection vulnerability (unsanitized template literal in execute)"
      },
      {
        regex: /db\.query\s*\(\s*['"\`][^'"\`]*\$\{.*?\}/i,
        severity: "critical",
        description: "SQL injection vulnerability (unsanitized template literal in db.query)"
      },
      {
        regex: /conn\.query\s*\(\s*['"\`][^'"\`]*\$\{.*?\}/i,
        severity: "critical",
        description: "SQL injection vulnerability (unsanitized template literal in conn.query)"
      },
      {
        regex: /connection\.query\s*\(\s*['"\`][^'"\`]*\$\{.*?\}/i,
        severity: "critical",
        description: "SQL injection vulnerability (unsanitized template literal in connection.query)"
      }
    ];
    
    for (let i = 0; i < lines.length; i++) {
      for (const pattern of patterns) {
        if (pattern.regex.test(lines[i])) {
          // Check for parameterization or sanitization in nearby lines
          const contextLines = getContextLines(lines, i, 5);
          const contextCode = contextLines.join('\n');
          
          if (!hasSqlSanitization(contextCode)) {
            const startLine = Math.max(0, i - 3);
            const endLine = Math.min(lines.length - 1, i + 3);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            let remediation = '';
            if (isNodeJsFile(filePath)) {
              remediation = getNodeJsRemediation();
            } else if (isPythonFile(filePath)) {
              remediation = getPythonRemediation();
            } else {
              remediation = getGenericRemediation();
            }
            
            vulnerabilities.push({
              repositoryId: 0, // Placeholder, will be set later
              type: "SQL Injection",
              severity: pattern.severity as any,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation,
              description: pattern.description + ". The application constructs SQL queries using unsanitized user input, allowing attackers to manipulate query structure and potentially access, modify, or delete data.",
              references: "OWASP: SQL Injection Prevention Cheat Sheet\nCWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application",
              status: "open"
            });
            
            break;
          }
        }
      }
    }
    
    return vulnerabilities;
  }
};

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