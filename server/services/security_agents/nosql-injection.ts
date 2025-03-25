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
  description: 'Identifies NoSQL injection vulnerabilities where user input can be used to manipulate database queries',
  
  async analyzeFile(filePath: string, content: string): Promise<InsertVulnerability[]> {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that are unlikely to contain NoSQL injection issues
    if (!isRelevantFile(filePath, content)) {
      return vulnerabilities;
    }

    // Get all lines of the file
    const lines = content.split('\n');
    
    // Check for NoSQL operations with user input
    for (let i = 0; i < lines.length; i++) {
      const lineNumber = i + 1;
      const line = lines[i];
      
      // Skip comments and empty lines
      if (/^\s*(\/\/|#|\/\*|\*|<!--)/.test(line) || line.trim() === '') {
        continue;
      }
      
      // Check for NoSQL database operations with potential user input
      if (hasNoSqlOperationWithUserInput(line)) {
        // Get context around the vulnerable line
        const contextLines = getContextLines(lines, i, 5);
        const vulnerableCode = contextLines.join('\n');
        
        // Check if there is proper input validation or sanitization
        if (!hasNoSqlSanitization(vulnerableCode)) {
          try {
            // Use AI to validate vulnerability and provide additional context
            const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
              vulnerableCode,
              filePath,
              'nosql-injection',
              'Checking for NoSQL injection vulnerabilities'
            );
            
            if (aiAnalysis.isVulnerable) {
              vulnerabilities.push({
                repositoryId: 0, // Will be set by the caller
                type: 'NoSQL Injection',
                severity: 'high',
                path: filePath,
                lineStart: Math.max(1, lineNumber - 5),
                lineEnd: Math.min(lines.length, lineNumber + 5),
                vulnerableCode,
                remediation: aiAnalysis.remediation || getNoSqlRemediation(filePath),
                description: `NoSQL injection vulnerability detected. ${aiAnalysis.explanation}`,
                references: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection',
                status: 'open'
              });
            }
          } catch (error) {
            console.error(`Error analyzing NoSQL injection with AI for ${filePath}:`, error);
            
            // Fallback to pattern-based detection
            vulnerabilities.push({
              repositoryId: 0, // Will be set by the caller
              type: 'NoSQL Injection',
              severity: 'high',
              path: filePath,
              lineStart: Math.max(1, lineNumber - 5),
              lineEnd: Math.min(lines.length, lineNumber + 5),
              vulnerableCode,
              remediation: getNoSqlRemediation(filePath),
              description: 'Potential NoSQL injection vulnerability detected. User input appears to be used directly in NoSQL database operations without proper validation or sanitization.',
              references: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection',
              status: 'open'
            });
          }
        }
      }
    }
    
    return vulnerabilities;
  }
};

/**
 * Check if file is relevant for NoSQL injection analysis
 */
function isRelevantFile(filePath: string, content: string): boolean {
  // Check file extension
  const isRelevantExtension = /\.(js|ts|jsx|tsx|py|php|rb|java)$/i.test(filePath);
  
  // Skip test files and documentation
  const isTestFile = /(\btest\b|spec|\.test\.|\.spec\.|_test\.|_spec\.)/i.test(filePath);
  const isDocFile = /\.(md|txt|json|yml|yaml|css|scss|html)$/i.test(filePath);
  
  // Only process relevant files that aren't tests or documentation
  if (!isRelevantExtension || isTestFile || isDocFile) {
    return false;
  }
  
  // Check for NoSQL database related content
  return hasNoSqlContent(content);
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