import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';

/**
 * JwtSecurityAgent
 * Detects insecure JWT implementation and usage
 */
export const JwtSecurityAgent: AnalysisAgent = {
  name: "JwtSecurityAgent",
  description: "Detects insecure JWT implementation and usage",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip files that don't contain JWT-related code
    if (!hasJwtContent(content)) {
      return vulnerabilities;
    }
    
    const lines = content.split('\n');
    
    // Check for common JWT security issues
    const vulnChecks = [
      {
        name: "JWT Without Signature Verification",
        check: (code: string) => {
          return (
            (code.includes('jwt.decode') || code.includes('decode(') || code.includes('atob(')) &&
            !(code.includes('jwt.verify') || code.includes('verify('))
          );
        },
        severity: "critical",
        description: "The application decodes JWT tokens without verifying their signatures, which allows attackers to forge tokens and impersonate other users.",
        remediation: getJwtSignatureVerificationRemediation
      },
      {
        name: "JWT Using 'none' Algorithm",
        check: (code: string) => {
          return (
            code.includes("algorithm: 'none'") || 
            code.includes('algorithm: "none"') ||
            code.includes("alg: 'none'") || 
            code.includes('alg: "none"')
          );
        },
        severity: "critical",
        description: "The application accepts JWTs signed with the 'none' algorithm, allowing attackers to bypass signature verification entirely.",
        remediation: getJwtNoneAlgorithmRemediation
      },
      {
        name: "JWT With Weak Secret Key",
        check: (code: string) => {
          // Look for short, hardcoded secrets
          const secretPatterns = [
            /secret\s*[:=]\s*["']([\w\d\s!@#$%^&*()_\-+=]{1,32})["']/i,
            /secret\s*:\s*["']([\w\d\s!@#$%^&*()_\-+=]{1,32})["']/i,
            /secret\s*=\s*["']([\w\d\s!@#$%^&*()_\-+=]{1,32})["']/i,
            /key\s*[:=]\s*["']([\w\d\s!@#$%^&*()_\-+=]{1,32})["']/i
          ];
          
          for (const pattern of secretPatterns) {
            const match = code.match(pattern);
            if (match && match[1] && match[1].length < 32) {
              return true;
            }
          }
          
          return false;
        },
        severity: "high",
        description: "The application uses a weak or short secret key for JWT signing, making it vulnerable to brute-force attacks.",
        remediation: getJwtWeakSecretRemediation
      },
      {
        name: "JWT Without Expiration",
        check: (code: string) => {
          return (
            code.includes('jwt.sign') &&
            !code.includes('exp') &&
            !code.includes('expiresIn')
          );
        },
        severity: "moderate",
        description: "The application issues JWT tokens without an expiration claim, creating permanent tokens that remain valid indefinitely.",
        remediation: getJwtExpirationRemediation
      },
      {
        name: "JWT Unsafe Deserialization",
        check: (code: string) => {
          return (
            code.includes('jwt') && 
            (code.includes('eval(') || code.includes('new Function('))
          );
        },
        severity: "critical",
        description: "The application performs unsafe operations on JWT payload data, potentially leading to code execution vulnerabilities.",
        remediation: getJwtDeserializationRemediation
      },
      {
        name: "JWT Using Weak Algorithm",
        check: (code: string) => {
          return (
            code.includes("HS256") ||
            code.includes("alg: 'HS256'") || 
            code.includes('alg: "HS256"') ||
            code.includes("algorithm: 'HS256'") ||
            code.includes('algorithm: "HS256"')
          );
        },
        severity: "moderate",
        description: "The application uses a weak hashing algorithm (HS256) for JWT signatures. While still in use, stronger alternatives like RS256, ES256, or EdDSA provide better security.",
        remediation: getJwtWeakAlgorithmRemediation
      }
    ];
    
    // Find context for each vulnerability
    for (const check of vulnChecks) {
      const codeText = lines.join('\n');
      if (check.check(codeText)) {
        // Find a relevant line for the vulnerability
        let vulnerableLine = 0;
        const searchKeywords = ['jwt', 'sign', 'verify', 'decode', 'JsonWebToken', 'token'];
        
        for (let i = 0; i < lines.length; i++) {
          for (const keyword of searchKeywords) {
            if (lines[i].includes(keyword)) {
              vulnerableLine = i;
              break;
            }
          }
          if (vulnerableLine > 0) break;
        }
        
        const startLine = Math.max(0, vulnerableLine - 5);
        const endLine = Math.min(lines.length - 1, vulnerableLine + 5);
        const vulnerableCode = lines.slice(startLine, endLine + 1).join('\n');
        
        vulnerabilities.push({
          repositoryId: 0, // Placeholder, will be set later
          type: `JWT Security - ${check.name}`,
          severity: check.severity as any,
          path: filePath,
          lineStart: startLine + 1,
          lineEnd: endLine + 1,
          vulnerableCode,
          remediation: check.remediation(filePath),
          description: check.description,
          references: "OWASP: JSON Web Token Best Practices\nCWE-345: Insufficient Verification of Data Authenticity\nMITRE ATT&CK: T1111 - Two-Factor Authentication Interception\nRFC 7519: JSON Web Token (JWT) Standard",
          status: "open"
        });
      }
    }
    
    return vulnerabilities;
  }
};

/**
 * Check if file has JWT-related content
 */
function hasJwtContent(content: string): boolean {
  const jwtKeywords = [
    'jwt',
    'jsonwebtoken',
    'jose',
    'auth0',
    'token',
    'Bearer',
    'Authorization',
    'atob(',
    'decode(',
    'verify(',
    'sign('
  ];
  
  for (const keyword of jwtKeywords) {
    if (content.toLowerCase().includes(keyword.toLowerCase())) {
      return true;
    }
  }
  
  return false;
}

/**
 * Get remediation for missing JWT signature verification
 */
function getJwtSignatureVerificationRemediation(filePath: string): string {
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return `Implement proper JWT signature verification:

\`\`\`javascript
// VULNERABLE CODE:
const jwt = require('jsonwebtoken');
// or import * as jwt from 'jsonwebtoken';

app.get('/api/protected', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  // Just decoding without verification
  const decodedToken = jwt.decode(token);
  
  // Use payload without verification
  const userId = decodedToken.userId;
  // ...
});

// SECURE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET; // Store secrets in environment variables

app.get('/api/protected', (req, res) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    
    if (!token) {
      return res.status(401).json({ message: 'No token provided' });
    }
    
    // Verify token signature and get decoded payload
    const decodedToken = jwt.verify(token, JWT_SECRET);
    
    // Now safe to use the payload
    const userId = decodedToken.userId;
    // ...
    
    res.json({ data: 'Protected data' });
  } catch (err) {
    if (err instanceof jwt.JsonWebTokenError) {
      return res.status(401).json({ message: 'Invalid token' });
    }
    if (err instanceof jwt.TokenExpiredError) {
      return res.status(401).json({ message: 'Token expired' });
    }
    
    return res.status(500).json({ message: 'Server error' });
  }
});
\`\`\`

Additional security measures:
1. Use environment variables for JWT secrets
2. Implement proper error handling for different JWT verification errors
3. Include token expiration and regularly rotate tokens
4. Consider using a JWT middleware for consistent verification
5. Add claims like 'iss' (issuer) and 'aud' (audience) and verify them`;
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return `Implement proper JWT signature verification in Python:

\`\`\`python
# VULNERABLE CODE:
import jwt
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/api/protected')
def protected():
    auth_header = request.headers.get('Authorization')
    if auth_header:
        token = auth_header.split(' ')[1]
        # Just decoding without verification
        decoded_token = jwt.decode(token, options={"verify_signature": False})
        
        # Use payload without verification
        user_id = decoded_token['user_id']
        # ...
    # ...

# SECURE CODE:
import jwt
import os
from flask import Flask, request, jsonify

app = Flask(__name__)
JWT_SECRET = os.environ.get('JWT_SECRET')

@app.route('/api/protected')
def protected():
    auth_header = request.headers.get('Authorization')
    if not auth_header:
        return jsonify({'message': 'No token provided'}), 401
        
    try:
        token = auth_header.split(' ')[1]
        
        # Verify token signature and get decoded payload
        decoded_token = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        
        # Now safe to use the payload
        user_id = decoded_token['user_id']
        # ...
        
        return jsonify({'data': 'Protected data'})
    except jwt.ExpiredSignatureError:
        return jsonify({'message': 'Token expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid token'}), 401
    except Exception as e:
        return jsonify({'message': 'Server error'}), 500
\`\`\`

Additional security measures:
1. Store JWT secrets in environment variables
2. Implement proper error handling for different JWT verification errors
3. Include token expiration and regularly rotate tokens
4. Add claims like 'iss' (issuer) and 'aud' (audience) and verify them
5. Consider using a dedicated authentication library or middleware`;
  }
  
  // Generic remediation
  return `Implement proper JWT signature verification:

\`\`\`
// VULNERABLE APPROACH:
1. Extracting token from Authorization header
2. Decoding token without verification (jwt.decode or equivalent)
3. Trusting payload data without signature validation

// SECURE APPROACH:
1. Extract token from Authorization header
2. Verify token signature (jwt.verify or equivalent with proper secret)
3. Handle specific JWT errors (expired, invalid signature, etc.)
4. Only after verification, trust the payload data
\`\`\`

Core principles for JWT signature verification:
1. Always use the verification function (not just decode)
2. Store JWT secrets securely (environment variables, secret management)
3. Use strong, unique secrets for token signing
4. Implement proper error handling for different verification scenarios
5. Add expiration times to tokens
6. Consider additional claims like issuer and audience for verification`;
}

/**
 * Get remediation for JWT 'none' algorithm vulnerability
 */
function getJwtNoneAlgorithmRemediation(filePath: string): string {
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return `Prevent accepting JWTs with 'none' algorithm:

\`\`\`javascript
// VULNERABLE CODE:
const jwt = require('jsonwebtoken');

app.get('/api/protected', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  // No algorithm specified, could accept 'none' algorithm
  const decodedToken = jwt.verify(token, JWT_SECRET);
  
  // ...
});

// SECURE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

app.get('/api/protected', (req, res) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    
    if (!token) {
      return res.status(401).json({ message: 'No token provided' });
    }
    
    // Explicitly specify the expected algorithm(s)
    const decodedToken = jwt.verify(token, JWT_SECRET, { 
      algorithms: ['HS256', 'RS256'] // Explicitly state accepted algorithms
    });
    
    // ...
    
    res.json({ data: 'Protected data' });
  } catch (err) {
    // Handle errors
    return res.status(401).json({ message: 'Invalid token' });
  }
});

// For signing, also explicitly specify the algorithm
const signToken = (payload) => {
  return jwt.sign(payload, JWT_SECRET, { 
    algorithm: 'HS256',  // Explicitly specify algorithm
    expiresIn: '1h'
  });
};
\`\`\`

Additional security measures:
1. Always explicitly specify the algorithm(s) when verifying tokens
2. Check token header's 'alg' field before verification
3. Consider using asymmetric algorithms (RS256, ES256) instead of symmetric ones
4. Implement proper error handling for different JWT verification errors
5. Keep JWT libraries updated to patch known vulnerabilities`;
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return `Prevent accepting JWTs with 'none' algorithm in Python:

\`\`\`python
# VULNERABLE CODE:
import jwt
from flask import Flask, request, jsonify

app = Flask(__name__)
JWT_SECRET = os.environ.get('JWT_SECRET')

@app.route('/api/protected')
def protected():
    auth_header = request.headers.get('Authorization')
    if auth_header:
        token = auth_header.split(' ')[1]
        # No algorithm specified, could accept 'none' algorithm
        decoded_token = jwt.decode(token, JWT_SECRET)
        
        # ...
    # ...

# SECURE CODE:
import jwt
import os
from flask import Flask, request, jsonify

app = Flask(__name__)
JWT_SECRET = os.environ.get('JWT_SECRET')

@app.route('/api/protected')
def protected():
    auth_header = request.headers.get('Authorization')
    if not auth_header:
        return jsonify({'message': 'No token provided'}), 401
        
    try:
        token = auth_header.split(' ')[1]
        
        # Explicitly specify the expected algorithm(s)
        decoded_token = jwt.decode(
            token, 
            JWT_SECRET, 
            algorithms=['HS256']  # Explicitly state accepted algorithms
        )
        
        # ...
        
        return jsonify({'data': 'Protected data'})
    except jwt.ExpiredSignatureError:
        return jsonify({'message': 'Token expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid token'}), 401
    except Exception as e:
        return jsonify({'message': 'Server error'}), 500

# For signing, also explicitly specify the algorithm
def create_token(payload):
    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm='HS256'  # Explicitly specify algorithm
    )
\`\`\`

Additional security measures:
1. Always explicitly specify the algorithm(s) when verifying tokens
2. Check token header's 'alg' field before verification
3. Consider using asymmetric algorithms (RS256, ES256) instead of symmetric ones
4. Implement proper error handling for different JWT verification errors
5. Keep JWT libraries updated to patch known vulnerabilities`;
  }
  
  // Generic remediation
  return `Prevent accepting JWTs with 'none' algorithm:

\`\`\`
// VULNERABLE APPROACH:
1. Verifying tokens without specifying expected algorithms
2. Using libraries with older versions vulnerable to 'none' algorithm attacks
3. Not checking the algorithm before verification

// SECURE APPROACH:
1. Always explicitly specify allowed algorithm(s) during verification
2. Never accept tokens with 'none' algorithm
3. Validate the token's 'alg' header field before verification
4. Keep JWT libraries updated
\`\`\`

Core principles for preventing 'none' algorithm attacks:
1. Always explicitly specify the allowed algorithms when verifying tokens
2. Use recent versions of JWT libraries that reject 'none' algorithm by default
3. Consider using asymmetric algorithms (RS256, ES256) instead of symmetric ones
4. Implement proper error handling for algorithm-related validation
5. Validate the token structure before attempting verification`;
}

/**
 * Get remediation for JWT weak secret vulnerability
 */
function getJwtWeakSecretRemediation(filePath: string): string {
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return `Use strong JWT secrets:

\`\`\`javascript
// VULNERABLE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = 'mysecret'; // Weak, short secret

// SECURE CODE:
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

// Option 1: Use environment variables for secrets
const JWT_SECRET = process.env.JWT_SECRET;
// Make sure the environment variable contains a strong secret
// At least 32 characters, random, with mixed character types

// Option 2: Generate a strong random secret
function generateStrongSecret() {
  return crypto.randomBytes(64).toString('hex');
  // Output will be a 128-character hex string
}

// In a setup/init script, generate and save the secret
// Then load from secure storage in the main application

// Option 3: For asymmetric algorithms, use key pairs
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem'
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem'
  }
});

// Sign with private key
const token = jwt.sign(payload, privateKey, { algorithm: 'RS256' });

// Verify with public key
const decoded = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
\`\`\`

Additional security measures:
1. Use environment variables or secure vaults for storing secrets
2. For production, use secrets with at least 32 bytes of entropy (64+ hex chars)
3. Consider using asymmetric key pairs (RS256, ES256) instead of shared secrets
4. Implement key rotation policies to regularly change secrets
5. Never hardcode secrets in source code
6. Use different secrets for different environments and applications`;
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return `Use strong JWT secrets in Python:

\`\`\`python
# VULNERABLE CODE:
import jwt
import os

JWT_SECRET = "mysecret"  # Weak, short secret

# SECURE CODE:
import jwt
import os
import secrets

# Option 1: Use environment variables for secrets
JWT_SECRET = os.environ.get('JWT_SECRET')
# Make sure the environment variable contains a strong secret
# At least 32 characters, random, with mixed character types

# Option 2: Generate a strong random secret
def generate_strong_secret():
    return secrets.token_hex(32)
    # Output will be a 64-character hex string

# In a setup/init script, generate and save the secret
# Then load from secure storage in the main application

# Option 3: For asymmetric algorithms, use key pairs
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# Generate RSA key pair
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

# Serialize private key for storage
pem_private = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

# Serialize public key for token verification
public_key = private_key.public_key()
pem_public = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# Sign with private key
token = jwt.encode(payload, pem_private, algorithm='RS256')

# Verify with public key
decoded = jwt.decode(token, pem_public, algorithms=['RS256'])
\`\`\`

Additional security measures:
1. Use environment variables or secure vaults for storing secrets
2. For production, use secrets with at least 32 bytes of entropy (64+ hex chars)
3. Consider using asymmetric key pairs (RS256, ES256) instead of shared secrets
4. Implement key rotation policies to regularly change secrets
5. Never hardcode secrets in source code
6. Use different secrets for different environments and applications`;
  }
  
  // Generic remediation
  return `Use strong JWT secrets:

\`\`\`
// VULNERABLE APPROACH:
1. Using short, simple, or hardcoded JWT secrets
2. Using the same secret across different environments or applications
3. Not rotating secrets regularly

// SECURE APPROACH:
1. Generate cryptographically strong random secrets
2. Use at least 32 bytes (256 bits) of entropy for secrets
3. Store secrets securely in environment variables or secret management systems
4. Consider using asymmetric keys instead of shared secrets
5. Implement regular key rotation
\`\`\`

Core principles for JWT secret security:
1. Length: Use secrets with at least 32 bytes (256 bits) of entropy
2. Randomness: Generate truly random secrets using cryptographic functions
3. Storage: Store secrets securely, never in code or version control
4. Isolation: Use different secrets for different environments and applications
5. Rotation: Change secrets periodically and after suspected compromises
6. Asymmetric keys: Consider using key pairs (public/private) instead of shared secrets`;
}

/**
 * Get remediation for JWT missing expiration vulnerability
 */
function getJwtExpirationRemediation(filePath: string): string {
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return `Add token expiration to JWTs:

\`\`\`javascript
// VULNERABLE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

// Create token without expiration
const token = jwt.sign({ userId: user.id }, JWT_SECRET);

// SECURE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

// Method 1: Using the expiresIn option
const token = jwt.sign(
  { userId: user.id }, 
  JWT_SECRET, 
  { expiresIn: '1h' }  // Token expires in 1 hour
);

// Method 2: Setting exp claim explicitly
const token = jwt.sign(
  { 
    userId: user.id,
    exp: Math.floor(Date.now() / 1000) + (60 * 60) // 1 hour from now
  }, 
  JWT_SECRET
);

// Refresh token approach
const generateTokens = (userId) => {
  const accessToken = jwt.sign(
    { userId, type: 'access' },
    JWT_SECRET,
    { expiresIn: '15m' }  // Short-lived access token
  );
  
  const refreshToken = jwt.sign(
    { userId, type: 'refresh' },
    REFRESH_SECRET,  // Use a different secret for refresh tokens
    { expiresIn: '7d' }  // Longer-lived refresh token
  );
  
  return { accessToken, refreshToken };
};

// Token refresh endpoint
app.post('/api/refresh-token', (req, res) => {
  const { refreshToken } = req.body;
  
  if (!refreshToken) {
    return res.status(400).json({ message: 'Refresh token required' });
  }
  
  try {
    // Verify refresh token
    const decoded = jwt.verify(refreshToken, REFRESH_SECRET);
    
    // Check token type
    if (decoded.type !== 'refresh') {
      return res.status(401).json({ message: 'Invalid token type' });
    }
    
    // Generate new tokens
    const tokens = generateTokens(decoded.userId);
    
    res.json(tokens);
  } catch (err) {
    return res.status(401).json({ message: 'Invalid refresh token' });
  }
});
\`\`\`

Additional security measures:
1. Use short expiration times for access tokens (15-60 minutes)
2. Implement a refresh token system for better user experience
3. Add token revocation capabilities for logout and security incidents
4. Consider using a token blacklist for revoked tokens
5. Add other standard claims like 'iat' (issued at), 'iss' (issuer), and 'sub' (subject)
6. Implement token rotation with each refresh to prevent token reuse`;
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return `Add token expiration to JWTs in Python:

\`\`\`python
# VULNERABLE CODE:
import jwt
import os

JWT_SECRET = os.environ.get('JWT_SECRET')

# Create token without expiration
token = jwt.encode({'user_id': user.id}, JWT_SECRET, algorithm='HS256')

# SECURE CODE:
import jwt
import os
import datetime

JWT_SECRET = os.environ.get('JWT_SECRET')

# Method 1: Setting exp claim explicitly
payload = {
    'user_id': user.id,
    'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)  # 1 hour from now
}
token = jwt.encode(payload, JWT_SECRET, algorithm='HS256')

# Refresh token approach
def generate_tokens(user_id):
    access_payload = {
        'user_id': user_id,
        'type': 'access',
        'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=15)  # Short-lived access token
    }
    
    refresh_payload = {
        'user_id': user_id,
        'type': 'refresh',
        'exp': datetime.datetime.utcnow() + datetime.timedelta(days=7)  # Longer-lived refresh token
    }
    
    access_token = jwt.encode(access_payload, JWT_SECRET, algorithm='HS256')
    refresh_token = jwt.encode(refresh_payload, REFRESH_SECRET, algorithm='HS256')  # Use different secret
    
    return access_token, refresh_token

# Token refresh endpoint
@app.route('/api/refresh-token', methods=['POST'])
def refresh_token():
    data = request.json
    refresh_token = data.get('refresh_token')
    
    if not refresh_token:
        return jsonify({'message': 'Refresh token required'}), 400
    
    try:
        # Verify refresh token
        decoded = jwt.decode(refresh_token, REFRESH_SECRET, algorithms=['HS256'])
        
        # Check token type
        if decoded.get('type') != 'refresh':
            return jsonify({'message': 'Invalid token type'}), 401
        
        # Generate new tokens
        access_token, new_refresh_token = generate_tokens(decoded['user_id'])
        
        return jsonify({
            'access_token': access_token,
            'refresh_token': new_refresh_token
        })
    except jwt.ExpiredSignatureError:
        return jsonify({'message': 'Refresh token expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid refresh token'}), 401
\`\`\`

Additional security measures:
1. Use short expiration times for access tokens (15-60 minutes)
2. Implement a refresh token system for better user experience
3. Add token revocation capabilities for logout and security incidents
4. Consider using a token blacklist for revoked tokens
5. Add other standard claims like 'iat' (issued at), 'iss' (issuer), and 'sub' (subject)
6. Implement token rotation with each refresh to prevent token reuse`;
  }
  
  // Generic remediation
  return `Add token expiration to JWTs:

\`\`\`
// VULNERABLE APPROACH:
1. Creating tokens without an expiration time
2. Using extremely long expiration times (months/years)
3. Not implementing token refresh mechanisms

// SECURE APPROACH:
1. Always include expiration ('exp') claim in JWTs
2. Use reasonably short expiration times (minutes to hours for access tokens)
3. Implement refresh token patterns for better user experience
4. Add token revocation capabilities
\`\`\`

Core principles for JWT expiration security:
1. Every JWT should have an expiration date via the 'exp' claim
2. Access tokens should be short-lived (15-60 minutes typically)
3. Implement a refresh token system with longer expiration for better UX
4. Use different secrets or signing keys for access and refresh tokens
5. Implement token revocation for logout and security incidents
6. Add standard time-based claims like 'iat' (issued at) and 'nbf' (not before)`;
}

/**
 * Get remediation for unsafe JWT deserialization vulnerability
 */
function getJwtDeserializationRemediation(filePath: string): string {
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return `Prevent unsafe JWT payload deserialization:

\`\`\`javascript
// VULNERABLE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

app.get('/api/execute', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  const decoded = jwt.verify(token, JWT_SECRET);
  
  // Unsafe handling of payload data
  const result = eval(decoded.command);
  // or
  const dynamicFunction = new Function(decoded.code);
  dynamicFunction();
  
  res.json({ result });
});

// SECURE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

app.get('/api/execute', (req, res) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Safe handling of payload data
    // 1. Validate data structure
    if (typeof decoded !== 'object' || decoded === null) {
      return res.status(400).json({ message: 'Invalid token payload' });
    }
    
    // 2. Validate specific properties and their types
    if (!decoded.action || typeof decoded.action !== 'string') {
      return res.status(400).json({ message: 'Invalid action in token' });
    }
    
    // 3. Use switch/case or mapping for predefined actions
    let result;
    switch (decoded.action) {
      case 'getData':
        result = getDataSafely(decoded.params);
        break;
      case 'processItem':
        result = processItemSafely(decoded.params);
        break;
      default:
        return res.status(400).json({ message: 'Unknown action' });
    }
    
    res.json({ result });
  } catch (err) {
    return res.status(401).json({ message: 'Invalid token' });
  }
});

// Helper functions with their own validation
function getDataSafely(params) {
  // Validate params
  if (!params || typeof params !== 'object') {
    throw new Error('Invalid parameters');
  }
  
  // Safe implementation
  // ...
}

function processItemSafely(params) {
  // Validate params
  if (!params || typeof params !== 'object') {
    throw new Error('Invalid parameters');
  }
  
  // Safe implementation
  // ...
}
\`\`\`

Additional security measures:
1. Never use eval(), new Function(), or similar dynamic code execution with JWT payload data
2. Always validate the structure and types of JWT payload before use
3. Use predefined actions or commands rather than executing arbitrary code
4. Apply the principle of least privilege to JWT payload handling
5. Consider using JSON Schema validation for complex payload structures
6. Implement proper error handling to avoid information leakage`;
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return `Prevent unsafe JWT payload deserialization in Python:

\`\`\`python
# VULNERABLE CODE:
import jwt
from flask import Flask, request, jsonify
import os

app = Flask(__name__)
JWT_SECRET = os.environ.get('JWT_SECRET')

@app.route('/api/execute')
def execute():
    auth_header = request.headers.get('Authorization')
    if auth_header:
        token = auth_header.split(' ')[1]
        decoded = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        
        # Unsafe handling of payload data
        result = eval(decoded['command'])
        # or
        exec(decoded['code'])
        
        return jsonify({'result': result})
    # ...

# SECURE CODE:
import jwt
from flask import Flask, request, jsonify
import os

app = Flask(__name__)
JWT_SECRET = os.environ.get('JWT_SECRET')

@app.route('/api/execute')
def execute():
    auth_header = request.headers.get('Authorization')
    if not auth_header:
        return jsonify({'message': 'No token provided'}), 401
        
    try:
        token = auth_header.split(' ')[1]
        decoded = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        
        # Safe handling of payload data
        # 1. Validate data structure
        if not isinstance(decoded, dict):
            return jsonify({'message': 'Invalid token payload'}), 400
        
        # 2. Validate specific properties and their types
        if 'action' not in decoded or not isinstance(decoded['action'], str):
            return jsonify({'message': 'Invalid action in token'}), 400
        
        # 3. Use if/elif or mapping for predefined actions
        result = None
        if decoded['action'] == 'get_data':
            result = get_data_safely(decoded.get('params', {}))
        elif decoded['action'] == 'process_item':
            result = process_item_safely(decoded.get('params', {}))
        else:
            return jsonify({'message': 'Unknown action'}), 400
        
        return jsonify({'result': result})
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid token'}), 401
    except Exception as e:
        return jsonify({'message': 'Server error'}), 500

# Helper functions with their own validation
def get_data_safely(params):
    # Validate params
    if not isinstance(params, dict):
        raise ValueError('Invalid parameters')
    
    # Safe implementation
    # ...
    return {'data': 'example'}

def process_item_safely(params):
    # Validate params
    if not isinstance(params, dict):
        raise ValueError('Invalid parameters')
    
    # Safe implementation
    # ...
    return {'status': 'success'}
\`\`\`

Additional security measures:
1. Never use eval(), exec(), or similar dynamic code execution with JWT payload data
2. Always validate the structure and types of JWT payload before use
3. Use predefined actions or commands rather than executing arbitrary code
4. Apply the principle of least privilege to JWT payload handling
5. Consider using schema validation libraries like Marshmallow or Pydantic
6. Implement proper error handling to avoid information leakage`;
  }
  
  // Generic remediation
  return `Prevent unsafe JWT payload deserialization:

\`\`\`
// VULNERABLE APPROACH:
1. Passing JWT payload data directly to eval() or similar functions
2. Executing code contained in JWT payloads
3. Not validating JWT payload structure before use

// SECURE APPROACH:
1. Never use eval() or similar dynamic code execution with JWT payload data
2. Always validate the structure and types of JWT payload properties
3. Use predefined actions or commands rather than executing arbitrary code
4. Implement explicit mappings between payload actions and server functions
\`\`\`

Core principles for safe JWT payload handling:
1. Treat JWT payload data as untrusted input, even after signature verification
2. Implement strict validation of payload structure and data types
3. Never execute code or commands contained in JWT payloads
4. Use predefined actions with server-side implementations
5. Apply the principle of least privilege to JWT payload handling
6. Implement proper error handling to avoid information leakage`;
}

/**
 * Get remediation for weak JWT algorithm vulnerability
 */
function getJwtWeakAlgorithmRemediation(filePath: string): string {
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return `Use stronger JWT signing algorithms:

\`\`\`javascript
// LESS SECURE CODE:
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

// Using HS256 (HMAC with SHA-256)
const token = jwt.sign(
  { userId: user.id }, 
  JWT_SECRET, 
  { algorithm: 'HS256' }  // HMAC with SHA-256
);

// SECURE CODE - Using asymmetric key algorithms:
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

// Option 1: RSA with SHA-256 (RS256)
// Load RSA keys (generated using OpenSSL or crypto module)
const privateKey = fs.readFileSync(path.join(__dirname, 'keys/private.key'));
const publicKey = fs.readFileSync(path.join(__dirname, 'keys/public.key'));

// Sign with private key
const token = jwt.sign(
  { userId: user.id }, 
  privateKey, 
  { 
    algorithm: 'RS256',  // RSA with SHA-256
    expiresIn: '1h'
  }
);

// Verify with public key
app.get('/api/protected', (req, res) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
    // ...
  } catch (err) {
    // ...
  }
});

// Option 2: ECDSA with SHA-256 (ES256)
// Load EC keys (generated using OpenSSL or crypto module)
const ecPrivateKey = fs.readFileSync(path.join(__dirname, 'keys/ec-private.key'));
const ecPublicKey = fs.readFileSync(path.join(__dirname, 'keys/ec-public.key'));

// Sign with EC private key
const token = jwt.sign(
  { userId: user.id }, 
  ecPrivateKey, 
  { 
    algorithm: 'ES256',  // ECDSA with SHA-256
    expiresIn: '1h'
  }
);

// Verify with EC public key
const decoded = jwt.verify(token, ecPublicKey, { algorithms: ['ES256'] });

// Option 3: If you must use HMAC, use at least HS384 or HS512
const token = jwt.sign(
  { userId: user.id }, 
  JWT_SECRET, 
  { 
    algorithm: 'HS512',  // HMAC with SHA-512
    expiresIn: '1h'
  }
);
\`\`\`

Additional security measures:
1. Prefer asymmetric key algorithms (RS256, ES256) over symmetric ones (HS256)
2. If using HMAC, prefer HS384 or HS512 over HS256
3. For asymmetric algorithms, keep private keys secure and never expose them
4. Implement proper key management and rotation policies
5. Always explicitly specify the algorithm when signing and verifying
6. Keep JWT libraries updated to patch known vulnerabilities`;
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return `Use stronger JWT signing algorithms in Python:

\`\`\`python
# LESS SECURE CODE:
import jwt
import os

JWT_SECRET = os.environ.get('JWT_SECRET')

# Using HS256 (HMAC with SHA-256)
token = jwt.encode(
    {'user_id': user.id},
    JWT_SECRET,
    algorithm='HS256'  # HMAC with SHA-256
)

# SECURE CODE - Using asymmetric key algorithms:
import jwt
import os

# Option 1: RSA with SHA-256 (RS256)
# Load RSA keys (generated using OpenSSL or cryptography module)
with open('keys/private.key', 'rb') as f:
    private_key = f.read()

with open('keys/public.key', 'rb') as f:
    public_key = f.read()

# Sign with private key
token = jwt.encode(
    {'user_id': user.id, 'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
    private_key,
    algorithm='RS256'  # RSA with SHA-256
)

# Verify with public key
@app.route('/api/protected')
def protected():
    try:
        auth_header = request.headers.get('Authorization')
        if not auth_header:
            return jsonify({'message': 'No token provided'}), 401
            
        token = auth_header.split(' ')[1]
        decoded = jwt.decode(
            token,
            public_key,
            algorithms=['RS256']
        )
        # ...
    except Exception as e:
        # ...

# Option 2: ECDSA with SHA-256 (ES256)
# Load EC keys (generated using OpenSSL or cryptography module)
with open('keys/ec-private.key', 'rb') as f:
    ec_private_key = f.read()

with open('keys/ec-public.key', 'rb') as f:
    ec_public_key = f.read()

# Sign with EC private key
token = jwt.encode(
    {'user_id': user.id, 'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
    ec_private_key,
    algorithm='ES256'  # ECDSA with SHA-256
)

# Verify with EC public key
decoded = jwt.decode(token, ec_public_key, algorithms=['ES256'])

# Option 3: If you must use HMAC, use at least HS384 or HS512
token = jwt.encode(
    {'user_id': user.id, 'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
    JWT_SECRET,
    algorithm='HS512'  # HMAC with SHA-512
)
\`\`\`

Additional security measures:
1. Prefer asymmetric key algorithms (RS256, ES256) over symmetric ones (HS256)
2. If using HMAC, prefer HS384 or HS512 over HS256
3. For asymmetric algorithms, keep private keys secure and never expose them
4. Implement proper key management and rotation policies
5. Always explicitly specify the algorithm when signing and verifying
6. Keep JWT libraries updated to patch known vulnerabilities`;
  }
  
  // Generic remediation
  return `Use stronger JWT signing algorithms:

\`\`\`
// LESS SECURE APPROACH:
1. Using HS256 (HMAC with SHA-256) algorithm
2. Using symmetric algorithms where both signing and verification use the same secret

// SECURE APPROACH:
1. Use asymmetric key algorithms (RS256, ES256) where possible
2. If using HMAC, use HS384 or HS512 for stronger hashing
3. Implement proper key management and rotation
4. Always explicitly specify the algorithm during verification
\`\`\`

Core principles for JWT algorithm security:
1. Asymmetric algorithms (RS256, ES256, EdDSA) are generally more secure than symmetric ones
2. Asymmetric algorithms provide better security by keeping the signing key (private key) separate
3. If using symmetric algorithms (HS256), ensure the secret has high entropy
4. For higher security requirements, use longer hash functions (SHA-384 or SHA-512)
5. Implement proper key management and rotation policies
6. Always explicitly specify and verify the algorithm during token validation`;
}