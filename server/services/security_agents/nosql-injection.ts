import { AnalysisAgent } from '../github';
import { InsertVulnerability } from '@shared/schema';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * NoSQL Injection Detection Agent
 * 
 * Identifies NoSQL injection vulnerabilities where user input is used in NoSQL
 * database operations without proper sanitization. NoSQL injection can lead to
 * unauthorized data access, data manipulation, and in some cases remote code
 * execution.
 * 
 * The agent focuses on popular NoSQL databases like MongoDB, Redis, Cassandra,
 * CouchDB, and client libraries that interact with these databases.
 */
export const NoSqlInjectionAgent: AnalysisAgent = {
  name: 'NoSQL Injection Detection',
  description: 'Production-grade NoSQL injection detection with comprehensive line-by-line analysis, operator injection detection, and AI-powered verification',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain NoSQL injection issues
    if (!isRelevantFile(filePath, content)) {
      console.log(`NoSQL Injection Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }

    console.log(`\n${'='.repeat(80)}`);
    console.log(`NOSQL INJECTION AGENT: STARTING COMPREHENSIVE ANALYSIS`);
    console.log(`File: ${filePath}`);
    console.log(`Size: ${content.length} characters, ${content.split('\n').length} lines`);
    console.log(`${'='.repeat(80)}\n`);
    
    const lines = content.split('\n');
    
    // Phase 1: Basic Pattern Detection
    console.log(`[Phase 1/5] Performing basic NoSQL operation detection...`);
    const basicVulnerabilities = await detectBasicNoSqlInjection(lines, filePath, content);
    console.log(`  ✓ Found ${basicVulnerabilities.length} basic vulnerabilities`);
    vulnerabilities.push(...basicVulnerabilities);
    
    // Phase 2: Operator Injection Detection
    console.log(`\n[Phase 2/5] Detecting NoSQL operator injection attacks...`);
    const operatorVulnerabilities = await detectOperatorInjection(lines, filePath, content);
    console.log(`  ✓ Found ${operatorVulnerabilities.length} operator injection vulnerabilities`);
    
    // Phase 3: $where Clause Injection
    console.log(`\n[Phase 3/5] Analyzing $where clause vulnerabilities...`);
    const whereVulnerabilities = await detectWhereClauseInjection(lines, filePath, content);
    console.log(`  ✓ Found ${whereVulnerabilities.length} $where clause vulnerabilities`);
    
    // Phase 4: Authentication Bypass Patterns
    console.log(`\n[Phase 4/5] Checking for authentication bypass patterns...`);
    const authBypassVulnerabilities = await detectAuthBypassPatterns(lines, filePath, content);
    console.log(`  ✓ Found ${authBypassVulnerabilities.length} auth bypass vulnerabilities`);
    
    // Phase 5: Advanced NoSQL Injection Vectors
    console.log(`\n[Phase 5/5] Scanning for advanced injection vectors...`);
    const advancedVulnerabilities = await detectAdvancedNoSqlInjection(lines, filePath, content);
    console.log(`  ✓ Found ${advancedVulnerabilities.length} advanced vulnerabilities`);
    
    // Deduplicate all vulnerabilities
    const allNewVulnerabilities = [
      ...operatorVulnerabilities,
      ...whereVulnerabilities,
      ...authBypassVulnerabilities,
      ...advancedVulnerabilities
    ];
    
    if (allNewVulnerabilities.length > 0) {
      const uniqueVulnerabilities = allNewVulnerabilities.filter(vulnToAdd => {
        return !vulnerabilities.some(existingVuln => 
          existingVuln.path === vulnToAdd.path && 
          Math.abs(existingVuln.lineStart - vulnToAdd.lineStart) < 3
        );
      });
      
      console.log(`  ✓ ${uniqueVulnerabilities.length} unique vulnerabilities after deduplication`);
      vulnerabilities.push(...uniqueVulnerabilities);
    }
    
    console.log(`\n${'='.repeat(80)}`);
    console.log(`NOSQL INJECTION ANALYSIS COMPLETE`);
    console.log(`Total Vulnerabilities Found: ${vulnerabilities.length}`);
    console.log(`Severity Breakdown: ${getSeverityBreakdown(vulnerabilities)}`);
    console.log(`${'='.repeat(80)}\n`);
    
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for NoSQL injection analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension - MORE permissive
  const isRelevantExtension = /\.(js|ts|jsx|tsx|py|php|rb|java|go|cs|scala|kt|swift|rs)$/i.test(filePath);
  
  // Skip ONLY test files and documentation
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss)$/i.test(filePath);
  
  // More permissive: analyze ANY code file to catch ALL NoSQL injection vulnerabilities
  // Don't require NoSQL patterns in advance - check line by line instead
  return isRelevantExtension && !isTestFile && !isDocFile;
}

/**
 * Check if content contains NoSQL database patterns
 */
function hasNoSqlContent(content: string): boolean {
  const noSqlPatterns = [
    // MongoDB
    /\bmongo\b/i,
    /\bmongodb\b/i,
    /\bmongoose\b/i,
    /\bMongoClient\b/i,
    /\bObjectId\b/i,
    /\bfind\s*\(/i,
    /\bfindOne\s*\(/i,
    /\bupdateOne\s*\(/i,
    /\bupdateMany\s*\(/i,
    /\bdeleteOne\s*\(/i,
    /\bdeleteMany\s*\(/i,
    /\baggregate\s*\(/i,
    /\binsertOne\s*\(/i,
    /\binsertMany\s*\(/i,
    
    // Redis
    /\bredis\b/i,
    /\bRedisClient\b/i,
    /\bhget\s*\(/i,
    /\bhset\s*\(/i,
    /\bhmset\s*\(/i,
    /\bhgetall\s*\(/i,
    
    // Cassandra
    /\bcassandra\b/i,
    /\bCassandraClient\b/i,
    /\bexecute\s*\(/i,
    /\bbatch\s*\(/i,
    
    // CouchDB
    /\bcouchdb\b/i,
    /\bcouch\b/i,
    /\bnano\b/i,
    /\bget\s*\(/i,
    /\binsert\s*\(/i,
    /\bdestroy\s*\(/i,
    
    // DynamoDB
    /\bdynamodb\b/i,
    /\bDynamoDB\b/i,
    /\bquery\s*\(/i,
    /\bscan\s*\(/i,
    /\bgetItem\s*\(/i,
    /\bputItem\s*\(/i,
    /\bdeleteItem\s*\(/i,
    /\bupdateItem\s*\(/i,
    
    // Other NoSQL patterns
    /\bNoSQL\b/i,
    /\bdocument\s+database\b/i,
    /\bkey-value\s+store\b/i,
    /\bwide-column\s+store\b/i,
    /\bgraph\s+database\b/i
  ];
  
  return noSqlPatterns.some(pattern => pattern.test(content));
}

/**
 * Check if line has NoSQL operation with user input
 */
function hasNoSqlOperationWithUserInput(line: string): boolean {
  // MongoDB query patterns
  const mongoQueryPatterns = [
    /\.(find|findOne)\s*\(\s*\{/i,
    /\.(updateOne|updateMany)\s*\(\s*\{/i,
    /\.(deleteOne|deleteMany)\s*\(\s*\{/i,
    /\.(aggregate)\s*\(\s*\[/i,
    /\.(insertOne|insertMany)\s*\(/i
  ];
  
  // Variables that might contain user input
  const userInputVarPatterns = [
    /\buser/i,
    /\binput/i,
    /\bparam/i,
    /\bquery/i,
    /\breq\b/i,
    /\brequest\b/i,
    /\bbody\b/i,
    /\bid\b/i,
    /\bname\b/i,
    /\bvalue\b/i,
    /\bcriteria\b/i,
    /\bfilter\b/i,
    /\bsearch\b/i
  ];
  
  // Check if line contains both a MongoDB query and potential user input
  for (const queryPattern of mongoQueryPatterns) {
    if (queryPattern.test(line)) {
      for (const userInputPattern of userInputVarPatterns) {
        if (userInputPattern.test(line)) {
          return true;
        }
      }
    }
  }
  
  // ORM/ODM style queries (e.g., Mongoose, Dynamoose)
  const ormQueryPatterns = [
    /Model\.(find|findOne|findById|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete)\s*\(/i,
    /\.where\s*\(\s*['"].*['"]\s*\)\s*\.\s*(equals|in|gt|gte|lt|lte)\s*\(/i,
    /\.find\s*\(\s*\{.*\}/i
  ];
  
  for (const ormPattern of ormQueryPatterns) {
    if (ormPattern.test(line)) {
      for (const userInputPattern of userInputVarPatterns) {
        if (userInputPattern.test(line)) {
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
 * Check if code has proper NoSQL sanitization
 */
function hasNoSqlSanitization(code: string): boolean {
  const sanitizationPatterns = [
    // Input validation / sanitization
    /\b(validate|sanitize|clean|escape|filter)\b/i,
    /\bschema\s*\.\s*validate\s*\(/i,
    /\bvalidator\s*\.\s*validate\s*\(/i,
    /\bjoi\s*\.\s*validate\s*\(/i,
    /\bzod\s*\.\s*validate\s*\(/i,
    /\byup\s*\.\s*validate\s*\(/i,
    /\bcheck\s*\(\s*['"].*['"]\s*\)/i,
    /\bvalidationResult\s*\(/i,
    /\bvalidator\s*\.\s*(isMongoId|isAlphanumeric|isEmail|isInt)\s*\(/i,
    
    // MongoDB specific sanitization
    /\bObjectId\s*\(/i,
    /\bnew\s+ObjectId\s*\(/i,
    /\bmongoose\.Types\.ObjectId\s*\(/i,
    
    // Type conversion
    /\bparseInt\s*\(/i,
    /\bparseFloat\s*\(/i,
    /\bNumber\s*\(/i,
    /\bString\s*\(/i,
    /\bBoolean\s*\(/i,
    
    // Regular expressions
    /\btest\s*\(/i,
    /\bmatch\s*\(/i,
    /\breplace\s*\(/i,
    /\/\^\[a-zA-Z0-9\]\+\$\//i,
    
    // Conditional checks
    /\btypeof\s+.*\s+===?\s+['"]string['"]/i,
    /\btypeof\s+.*\s+===?\s+['"]number['"]/i,
    /\bif\s*\(.*instanceof\s+ObjectId\)/i,
    /\bif\s*\(.*==\s*null\)/i,
    
    // Framework validations
    /\brequire\s*\(\s*['"]express-validator['"]\s*\)/i,
    /\b@Validate\s*\(/i,
    /\bmongoose\.Schema\s*\(/i,
    /\bnew\s+Schema\s*\(/i
  ];
  
  return sanitizationPatterns.some(pattern => pattern.test(code));
}

/**
 * Get NoSQL injection remediation based on file type
 */
function getNoSqlRemediation(filePath: string): string {
  if (/\.(js|ts|jsx|tsx)$/i.test(filePath)) {
    // JavaScript/TypeScript remediation (Node.js with MongoDB)
    return `Prevent NoSQL injection by validating input and using proper query structures:

\`\`\`javascript
const { MongoClient, ObjectId } = require('mongodb');
// or import { MongoClient, ObjectId } from 'mongodb';
const express = require('express');
const { check, validationResult } = require('express-validator');

const app = express();
app.use(express.json());

// VULNERABLE CODE
app.get('/users', async (req, res) => {
  const client = await MongoClient.connect(uri);
  const db = client.db('mydb');
  
  // Direct use of user input in query
  const query = { username: req.query.username };
  
  const users = await db.collection('users').find(query).toArray();
  res.json(users);
  client.close();
});

// SECURE CODE - Approach 1: Input validation
app.get('/users', [
  check('username').isAlphanumeric().withMessage('Username must be alphanumeric')
], async (req, res) => {
  // Check validation results
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }
  
  const client = await MongoClient.connect(uri);
  const db = client.db('mydb');
  
  // After validation, user input is safer to use
  const query = { username: req.query.username };
  
  const users = await db.collection('users').find(query).toArray();
  res.json(users);
  client.close();
});

// SECURE CODE - Approach 2: Type conversion for IDs
app.get('/user/:id', async (req, res) => {
  try {
    const client = await MongoClient.connect(uri);
    const db = client.db('mydb');
    
    // Convert string ID to ObjectId
    let id;
    try {
      id = new ObjectId(req.params.id);
    } catch (err) {
      return res.status(400).json({ error: 'Invalid ID format' });
    }
    
    const user = await db.collection('users').findOne({ _id: id });
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    res.json(user);
    client.close();
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// SECURE CODE - Approach 3: Whitelist approach for query operators
app.get('/search', async (req, res) => {
  const client = await MongoClient.connect(uri);
  const db = client.db('mydb');
  
  // Build query with whitelisted fields only
  const query = {};
  const allowedFields = ['name', 'age', 'city'];
  
  for (const field of allowedFields) {
    if (req.query[field]) {
      // Simple equality only, no operators
      query[field] = req.query[field];
    }
  }
  
  // For operators, explicitly construct them
  if (req.query.minAge) {
    query.age = query.age || {};
    query.age.$gte = parseInt(req.query.minAge) || 0;
  }
  
  if (req.query.maxAge) {
    query.age = query.age || {};
    query.age.$lte = parseInt(req.query.maxAge) || 150;
  }
  
  const users = await db.collection('users').find(query).toArray();
  res.json(users);
  client.close();
});

// SECURE CODE - Approach 4: Schema validation with Mongoose
const mongoose = require('mongoose');
const Schema = mongoose.Schema;

// Define schema with validation
const userSchema = new Schema({
  username: { 
    type: String, 
    required: true, 
    match: /^[a-zA-Z0-9]+$/ 
  },
  email: {
    type: String,
    required: true,
    match: /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/
  },
  age: {
    type: Number,
    min: 0,
    max: 120
  }
});

const User = mongoose.model('User', userSchema);

app.get('/mongoose-users', async (req, res) => {
  try {
    // Using Mongoose model with built-in validation
    const users = await User.find({ 
      username: req.query.username 
    });
    
    res.json(users);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});
\`\`\`

Best practices for preventing NoSQL injection:
1. Validate all input data using libraries like express-validator or joi
2. Use strong typing and type conversion (e.g., ObjectId for MongoDB IDs)
3. Use schema validation with ODMs like Mongoose
4. Implement a whitelist approach for query fields and operators
5. Avoid directly interpolating user input into query objects
6. Apply the principle of least privilege for database users
7. Add input validation at multiple layers (client, API, database)
8. Consider using parameterized functions instead of dynamic objects`;
  } else if (/\.py$/i.test(filePath)) {
    // Python remediation
    return `Prevent NoSQL injection by validating input and using proper query structures:

\`\`\`python
from pymongo import MongoClient
from bson.objectid import ObjectId
from flask import Flask, request, jsonify
import re

app = Flask(__name__)
client = MongoClient("mongodb://localhost:27017/")
db = client["mydb"]

# VULNERABLE CODE
@app.route("/users")
def get_users():
    # Direct use of user input in query
    username = request.args.get("username")
    query = {"username": username}
    
    users = list(db.users.find(query))
    return jsonify([serialize_user(user) for user in users])

# Helper function to serialize MongoDB documents
def serialize_user(user):
    user["_id"] = str(user["_id"])
    return user

# SECURE CODE - Approach 1: Input validation
@app.route("/users_secure")
def get_users_secure():
    username = request.args.get("username")
    
    # Input validation
    if not username or not re.match(r'^[a-zA-Z0-9]+$', username):
        return jsonify({"error": "Invalid username format"}), 400
    
    query = {"username": username}
    users = list(db.users.find(query))
    return jsonify([serialize_user(user) for user in users])

# SECURE CODE - Approach 2: Type conversion for IDs
@app.route("/user/<user_id>")
def get_user(user_id):
    try:
        # Convert string ID to ObjectId
        object_id = ObjectId(user_id)
    except:
        return jsonify({"error": "Invalid ID format"}), 400
    
    user = db.users.find_one({"_id": object_id})
    if not user:
        return jsonify({"error": "User not found"}), 404
    
    return jsonify(serialize_user(user))

# SECURE CODE - Approach 3: Whitelist approach for query operators
@app.route("/search")
def search_users():
    # Build query with whitelisted fields only
    query = {}
    allowed_fields = ["name", "age", "city"]
    
    for field in allowed_fields:
        if field in request.args:
            query[field] = request.args.get(field)
    
    # For operators, explicitly construct them
    if "min_age" in request.args:
        try:
            min_age = int(request.args.get("min_age"))
            query["age"] = query.get("age", {})
            if isinstance(query["age"], dict):
                query["age"]["$gte"] = min_age
            else:
                # If age is already set as a direct value, create a new condition
                exact_age = query["age"]
                query["age"] = {"$gte": min_age, "$eq": exact_age}
        except ValueError:
            pass
    
    if "max_age" in request.args:
        try:
            max_age = int(request.args.get("max_age"))
            query["age"] = query.get("age", {})
            if isinstance(query["age"], dict):
                query["age"]["$lte"] = max_age
            else:
                # If age is already set as a direct value, create a new condition
                exact_age = query["age"]
                query["age"] = {"$lte": max_age, "$eq": exact_age}
        except ValueError:
            pass
    
    users = list(db.users.find(query))
    return jsonify([serialize_user(user) for user in users])

# SECURE CODE - Approach 4: Using a validation library
from marshmallow import Schema, fields, validate, ValidationError

class UserQuerySchema(Schema):
    username = fields.Str(validate=validate.Regexp(r'^[a-zA-Z0-9]+$'))
    min_age = fields.Integer(validate=validate.Range(min=0, max=120))
    max_age = fields.Integer(validate=validate.Range(min=0, max=120))
    city = fields.Str(validate=validate.Length(min=1, max=100))

@app.route("/validated_search")
def validated_search():
    schema = UserQuerySchema()
    try:
        # Validate input against schema
        validated_data = schema.load(request.args)
    except ValidationError as err:
        return jsonify({"errors": err.messages}), 400
    
    # Build query from validated data
    query = {}
    if "username" in validated_data:
        query["username"] = validated_data["username"]
    
    if "city" in validated_data:
        query["city"] = validated_data["city"]
    
    if "min_age" in validated_data or "max_age" in validated_data:
        query["age"] = {}
        if "min_age" in validated_data:
            query["age"]["$gte"] = validated_data["min_age"]
        if "max_age" in validated_data:
            query["age"]["$lte"] = validated_data["max_age"]
    
    users = list(db.users.find(query))
    return jsonify([serialize_user(user) for user in users])
\`\`\`

Best practices for preventing NoSQL injection in Python:
1. Validate all input using regex, type checking, or validation libraries
2. Use proper type conversion (e.g., ObjectId for MongoDB IDs)
3. Implement whitelisting for query fields and operators
4. Use validation libraries like Marshmallow or Pydantic
5. Avoid string concatenation or direct interpolation in queries
6. Apply the principle of least privilege for database users
7. Consider using an ODM like MongoEngine with schema validation
8. Add input validation at multiple layers (client, API, database)`;
  } else {
    // Generic remediation
    return `Prevent NoSQL Injection by following these best practices:

1. Input Validation and Sanitization:
   - Implement strict input validation for all user-supplied data
   - Validate data types, formats, ranges, and patterns
   - Apply whitelisting for allowed characters and values
   - Use language-specific validation libraries

2. Query Construction:
   - Use parameterized queries or typed parameters when available
   - Apply a whitelist approach for query fields and operators
   - Avoid directly embedding user input in query objects
   - Convert string IDs to native database ID objects (e.g., ObjectId)

3. Database Security:
   - Apply the principle of least privilege for database users
   - Use schema validation when available
   - Implement proper error handling without information leakage
   - Consider using ODMs/ORMs with built-in security features

4. Implementation Techniques:
   - For MongoDB, convert string IDs to ObjectId
   - For key-value stores, validate keys before access
   - For document databases, validate document structure
   - For graph databases, validate node and relationship parameters

Example secure pattern (pseudocode):
\`\`\`
function safeQuery(userInput):
    // Step 1: Input validation
    if (!isValidInput(userInput)):
        throw ValidationError
    
    // Step 2: Build query with validated input
    query = {}
    if (userInput.id):
        query.id = convertToObjectId(userInput.id)
    
    if (userInput.name && isValidName(userInput.name)):
        query.name = userInput.name
    
    // Step 3: Apply any necessary transformations for operators
    if (userInput.minAge && isValidAge(userInput.minAge)):
        query.age = query.age || {}
        query.age.$gte = convertToInteger(userInput.minAge)
    
    // Step 4: Execute the secure query
    return database.collection('users').find(query)
\`\`\`

Always refer to database-specific documentation for secure query patterns, as implementation details vary significantly between NoSQL database types.`;
  }
}

/**
 * Phase 1: Basic NoSQL Injection Detection
 */
async function detectBasicNoSqlInjection(
  lines: string[],
  filePath: string,
  content: string
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  console.log(`  → Scanning ${lines.length} lines for basic NoSQL patterns...`);
  
  let patternsMatched = 0;
  
  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const line = lines[i];
    
    // Skip comments and empty lines
    if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
      continue;
    }
    
    // Check for NoSQL database operations with potential user input
    if (hasNoSqlOperationWithUserInput(line)) {
      patternsMatched++;
      console.log(`    🔍 Line ${lineNumber}: NoSQL operation with user input detected`);
      console.log(`       Code: ${line.trim().substring(0, 80)}${line.trim().length > 80 ? '...' : ''}`);
      
      // Get context around the vulnerable line
      const contextLines = getContextLines(lines, i, 5);
      const vulnerableCode = contextLines.join('\n');
      
      // Check if there is proper input validation or sanitization
      if (!hasNoSqlSanitization(vulnerableCode)) {
        console.log(`       ⚠️  NO SANITIZATION FOUND - vulnerability confirmed`);
        
        // Default vulnerability that will be reported
        const defaultVulnerability = {
          repositoryId: 0,
          type: 'NoSQL Injection',
          severity: 'high' as const,
          path: filePath,
          lineStart: Math.max(1, lineNumber - 5),
          lineEnd: Math.min(lines.length, lineNumber + 5),
          vulnerableCode,
          remediation: getNoSqlRemediation(filePath),
          description: 'NoSQL injection vulnerability detected. User input appears to be used directly in NoSQL database operations without proper validation or sanitization, allowing attackers to manipulate queries.',
          references: 'OWASP: NoSQL Injection\nCWE-943: Improper Neutralization of Special Elements in Data Query Logic\nMITRE ATT&CK: T1190 - Exploit Public-Facing Application',
          status: 'open' as const
        };
        
        // AI enhancement
        console.log(`       🤖 Requesting AI analysis...`);
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'nosql-injection',
            `NoSQL injection at line ${lineNumber}. Checking for proper input validation and sanitization.`
          );
          
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `NoSQL injection vulnerability: ${aiAnalysis.explanation}`;
            console.log(`       ✓ AI confirmed (confidence: ${Math.round(aiAnalysis.confidence * 100)}%)`);
          } else if (aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            console.log(`       ℹ️  AI provided remediation`);
          }
        } catch (error) {
          console.error(`       ✗ AI analysis failed:`, error);
        }
        
        vulnerabilities.push(defaultVulnerability);
        console.log(`       📝 Vulnerability recorded\n`);
      } else {
        console.log(`       ✓ Protected by sanitization - safe\n`);
      }
    }
  }
  
  console.log(`  ✓ Matched ${patternsMatched} patterns`);
  return vulnerabilities;
}

/**
 * Phase 2: Operator Injection Detection
 * Detects MongoDB operator injection ($ne, $gt, $regex, etc.)
 */
async function detectOperatorInjection(
  lines: string[],
  filePath: string,
  content: string
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  console.log(`  → Checking for MongoDB operator injection vulnerabilities...`);
  
  const operatorPatterns = [
    {
      regex: /\{\s*\$ne\s*:/i,
      operator: '$ne',
      severity: 'critical',
      description: 'MongoDB $ne (not equal) operator injection vulnerability'
    },
    {
      regex: /\{\s*\$gt\s*:/i,
      operator: '$gt',
      severity: 'high',
      description: 'MongoDB $gt (greater than) operator injection vulnerability'
    },
    {
      regex: /\{\s*\$lt\s*:/i,
      operator: '$lt',
      severity: 'high',
      description: 'MongoDB $lt (less than) operator injection vulnerability'
    },
    {
      regex: /\{\s*\$regex\s*:/i,
      operator: '$regex',
      severity: 'high',
      description: 'MongoDB $regex operator injection vulnerability - can lead to ReDoS'
    },
    {
      regex: /\{\s*\$or\s*:/i,
      operator: '$or',
      severity: 'critical',
      description: 'MongoDB $or operator injection vulnerability - can bypass authentication'
    },
    {
      regex: /\{\s*\$nin\s*:/i,
      operator: '$nin',
      severity: 'high',
      description: 'MongoDB $nin (not in) operator injection vulnerability'
    }
  ];
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;
    
    for (const pattern of operatorPatterns) {
      if (pattern.regex.test(line)) {
        // Check if this is near user input
        const contextLines = getContextLines(lines, i, 7);
        const contextCode = contextLines.join('\n');
        
        if (/req\.|request\.|params|query|body|user|input/i.test(contextCode)) {
          console.log(`    ⚠️  Line ${lineNumber}: ${pattern.operator} operator with user input`);
          
          if (!hasNoSqlSanitization(contextCode)) {
            const startLine = Math.max(0, i - 5);
            const endLine = Math.min(lines.length - 1, i + 5);
            const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
            
            const defaultVulnerability = {
              repositoryId: 0,
              type: `NoSQL Injection (${pattern.operator})`,
              severity: pattern.severity as any,
              path: filePath,
              lineStart: startLine + 1,
              lineEnd: endLine + 1,
              vulnerableCode,
              remediation: getNoSqlRemediation(filePath),
              description: `${pattern.description}. Attackers can inject MongoDB operators through user input to manipulate query logic.`,
              references: 'OWASP: NoSQL Injection\nCWE-943: Improper Neutralization of Special Elements in Data Query Logic\nMongoDB Operator Injection',
              status: 'open' as const
            };
            
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'nosql-injection',
                `MongoDB ${pattern.operator} operator injection detected. Analyze for proper input validation.`
              );
              
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `${pattern.description}: ${aiAnalysis.explanation}`;
                console.log(`       ✓ AI confirmed (confidence: ${Math.round(aiAnalysis.confidence * 100)}%)`);
              }
            } catch (error) {
              console.error(`       ✗ AI analysis failed:`, error);
            }
            
            vulnerabilities.push(defaultVulnerability);
            break;
          } else {
            console.log(`       ✓ Protected by sanitization`);
          }
        }
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Phase 3: $where Clause Injection Detection
 * JavaScript injection via MongoDB $where
 */
async function detectWhereClauseInjection(
  lines: string[],
  filePath: string,
  content: string
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  console.log(`  → Analyzing $where clause usage for injection risks...`);
  
  const wherePattern = /\$where\s*:\s*['"`]/i;
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;
    
    if (wherePattern.test(line)) {
      console.log(`    ⚠️  Line ${lineNumber}: $where clause detected`);
      
      const contextLines = getContextLines(lines, i, 7);
      const contextCode = contextLines.join('\n');
      
      // Check for user input in $where clause
      if (/\$\{|concat|req\.|params|query|body|user|input/i.test(contextCode)) {
        console.log(`       ⚠️  User input detected in $where clause - CRITICAL`);
        
        const startLine = Math.max(0, i - 5);
        const endLine = Math.min(lines.length - 1, i + 5);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        const defaultVulnerability = {
          repositoryId: 0,
          type: 'NoSQL Injection ($where JavaScript)',
          severity: 'critical' as const,
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          remediation: `MongoDB $where clause with user input is extremely dangerous. Replace with safe alternatives:

\`\`\`javascript
// VULNERABLE CODE:
const username = req.query.username;
db.collection('users').find({
  $where: \`this.username == '\${username}'\`  // JavaScript injection!
});

// SECURE CODE - Use standard query operators:
const username = req.query.username;
db.collection('users').find({
  username: username  // Safe - uses BSON matching
});

// If you must use $where, use $function with proper validation (MongoDB 4.4+):
db.collection('users').find({
  $expr: {
    $function: {
      body: function(username) {
        return this.username === username;
      },
      args: [req.query.username],  // Passed as argument
      lang: "js"
    }
  }
});
\`\`\`

Best practice: Avoid $where entirely and use standard query operators.`,
          description: 'Critical MongoDB $where clause injection vulnerability. User input is used in JavaScript code executed by MongoDB, allowing arbitrary JavaScript injection and potential server compromise.',
          references: 'OWASP: NoSQL Injection\nCWE-943: Improper Neutralization\nMongoDB Security: $where operator',
          status: 'open' as const
        };
        
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'nosql-injection',
            'Critical: MongoDB $where clause with user input - JavaScript injection risk'
          );
          
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `Critical $where injection: ${aiAnalysis.explanation}`;
            console.log(`       ✓ AI confirmed (confidence: ${Math.round(aiAnalysis.confidence * 100)}%)`);
          }
        } catch (error) {
          console.error(`       ✗ AI analysis failed:`, error);
        }
        
        vulnerabilities.push(defaultVulnerability);
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Phase 4: Authentication Bypass Pattern Detection
 */
async function detectAuthBypassPatterns(
  lines: string[],
  filePath: string,
  content: string
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  console.log(`  → Checking for authentication bypass patterns...`);
  
  // Look for login/auth functions
  const authPatterns = /login|auth|signin|authenticate|verify.*password/i;
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;
    
    if (authPatterns.test(line) && /find|findOne/i.test(line)) {
      // Get larger context for auth functions
      const contextStart = Math.max(0, i - 10);
      const contextEnd = Math.min(lines.length - 1, i + 10);
      const contextLines = lines.slice(contextStart, contextEnd + 1);
      const contextCode = contextLines.join('\n');
      
      // Check if password field is vulnerable to operator injection
      if (/password\s*:\s*(req\.|request\.|params|query|body)/i.test(contextCode) &&
          !hasNoSqlSanitization(contextCode)) {
        console.log(`    ⚠️  Line ${lineNumber}: Authentication bypass vulnerability`);
        
        const vulnerableCode = contextCode;
        
        const defaultVulnerability = {
          repositoryId: 0,
          type: 'NoSQL Injection (Authentication Bypass)',
          severity: 'critical' as const,
          path: filePath,
          lineStart: contextStart + 1,
          lineEnd: contextEnd + 1,
          vulnerableCode,
          remediation: `Prevent authentication bypass via operator injection:

\`\`\`javascript
// VULNERABLE CODE:
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  // Direct use - attacker can send {"password": {"$ne": null}}
  const user = await User.findOne({ username, password });
  if (user) {
    // Login success - BYPASSED!
  }
});

// SECURE CODE:
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  
  // Validate input types
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Invalid input' });
  }
  
  // Find user by username only
  const user = await User.findOne({ username: username });
  
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  // Compare hashed password securely
  const bcrypt = require('bcrypt');
  const isValid = await bcrypt.compare(password, user.hashedPassword);
  
  if (!isValid) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  // Login success
  res.json({ token: generateToken(user.id) });
});
\`\`\``,
          description: 'Critical authentication bypass vulnerability. Attackers can inject NoSQL operators like {"$ne": null} to bypass password checks and gain unauthorized access.',
          references: 'OWASP: NoSQL Injection\nCWE-287: Improper Authentication\nNoSQL Injection Authentication Bypass',
          status: 'open' as const
        };
        
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'nosql-injection',
            'Authentication bypass via NoSQL operator injection. Check password field handling.'
          );
          
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `Authentication bypass: ${aiAnalysis.explanation}`;
            console.log(`       ✓ AI confirmed (confidence: ${Math.round(aiAnalysis.confidence * 100)}%)`);
          }
        } catch (error) {
          console.error(`       ✗ AI analysis failed:`, error);
        }
        
        vulnerabilities.push(defaultVulnerability);
      }
    }
  }
  
  return vulnerabilities;
}

/**
 * Phase 5: Advanced NoSQL Injection Detection
 * Includes JSON.parse vulnerabilities, aggregation pipeline injection, etc.
 */
async function detectAdvancedNoSqlInjection(
  lines: string[],
  filePath: string,
  content: string
): Promise<InsertVulnerability[]> {
  const vulnerabilities: InsertVulnerability[] = [];
  console.log(`  → Scanning for advanced NoSQL injection vectors...`);
  
  // JSON.parse with user input
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;
    
    if (/JSON\.parse\s*\(/i.test(line) && /req\.|params|query|body/i.test(line)) {
      console.log(`    ⚠️  Line ${lineNumber}: JSON.parse with user input`);
      
      const contextLines = getContextLines(lines, i, 7);
      const contextCode = contextLines.join('\n');
      
      if (/find|findOne|update|delete|insert|aggregate/i.test(contextCode)) {
        const startLine = Math.max(0, i - 5);
        const endLine = Math.min(lines.length - 1, i + 5);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        const defaultVulnerability = {
          repositoryId: 0,
          type: 'NoSQL Injection (JSON Parsing)',
          severity: 'critical' as const,
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          remediation: getNoSqlRemediation(filePath),
          description: 'NoSQL injection via JSON.parse. Attackers can inject malicious JSON containing NoSQL operators that get parsed and executed.',
          references: 'OWASP: NoSQL Injection\nCWE-943\nJSON Injection',
          status: 'open' as const
        };
        
        try {
          const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
            vulnerableCode,
            filePath,
            'nosql-injection',
            'JSON.parse with user input used in database query - operator injection risk'
          );
          
          if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
            defaultVulnerability.remediation = aiAnalysis.remediation;
            defaultVulnerability.description = `JSON parsing injection: ${aiAnalysis.explanation}`;
          }
        } catch (error) {
          console.error(`       ✗ AI analysis failed:`, error);
        }
        
        vulnerabilities.push(defaultVulnerability);
      }
    }
  }
  
  return vulnerabilities;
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