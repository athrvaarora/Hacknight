import { InsertVulnerability } from "@shared/schema";
import { AnalysisAgent } from '../github';
import { aiAnalyzer } from '../ai-analyzer';

/**
 * InsecureDeserializationAgent
 * Detects insecure deserialization vulnerabilities with AI-enhanced analysis
 */
export const InsecureDeserializationAgent: AnalysisAgent = {
  name: "InsecureDeserializationAgent",
  description: "Detects insecure deserialization vulnerabilities across different languages and frameworks with AI-enhanced analysis",
  analyzeFile: async (filePath: string, content: string) => {
    const vulnerabilities: InsertVulnerability[] = [];
    
    // Skip irrelevant files
    if (!isRelevantForDeserialization(filePath, content)) {
      console.log(`Insecure Deserialization Agent: Skipping ${filePath} - not relevant`);
      return vulnerabilities;
    }
    
    console.log(`Insecure Deserialization Agent: Analyzing ${filePath}`);
    
    const lines = content.split('\n');
    const deserializationChecks = getDeserializationChecks(filePath);
    
    for (const check of deserializationChecks) {
      for (let i = 0; i < lines.length; i++) {
        if (check.pattern.test(lines[i])) {
          // Get context to check for unsafe usage
          const startContext = Math.max(0, i - 5);
          const endContext = Math.min(lines.length - 1, i + 5);
          const contextCode = lines.slice(startContext, endContext + 1).join('\n');
          
          // Check if the deserialization is done safely
          if (!hasSafeDeserialization(contextCode, check.safePatterns)) {
            const vulnerableCode = lines.slice(startContext, endContext + 1).join('\n');
            
            console.log(`Insecure Deserialization Agent: Found ${check.name} at line ${i + 1} in ${filePath}`);
            
            // Default vulnerability that will be reported
            const defaultVulnerability = {
              repositoryId: 0, // Placeholder, will be set later
              type: "Insecure Deserialization",
              severity: check.severity,
              path: filePath,
              lineStart: startContext + 1,
              lineEnd: endContext + 1,
              vulnerableCode,
              remediation: getRemediationByLanguage(filePath, check.name),
              description: `Insecure deserialization vulnerability detected: ${check.name}. The application deserializes untrusted data without proper validation or type constraints, potentially allowing attackers to execute arbitrary code or manipulate application logic.`,
              references: "OWASP: A8:2017-Insecure Deserialization\nCWE-502: Deserialization of Untrusted Data\nMITRE ATT&CK: T1203 - Exploitation for Client Execution",
              status: "open" as const
            };
            
            // Try AI enhancement
            try {
              const aiAnalysis = await aiAnalyzer.analyzeCodeForVulnerability(
                vulnerableCode,
                filePath,
                'insecure-deserialization',
                `Analyzing for insecure deserialization: ${check.name}`
              );
              
              // Use AI analysis to enhance the vulnerability report if available
              if (aiAnalysis.isVulnerable && aiAnalysis.remediation) {
                defaultVulnerability.remediation = aiAnalysis.remediation;
                defaultVulnerability.description = `Insecure deserialization vulnerability: ${check.name}. ${aiAnalysis.explanation}`;
              }
            } catch (error) {
              console.error(`Insecure Deserialization Agent: AI analysis failed for ${filePath}:`, error);
            }
            
            // Always report the vulnerability if pattern matches
            vulnerabilities.push(defaultVulnerability);
            
            break;
          }
        }
      }
    }
    
    console.log(`Insecure Deserialization Agent: Found ${vulnerabilities.length} vulnerabilities in ${filePath}`);
    return vulnerabilities;
  }
};

interface DeserializationCheck {
  name: string;
  pattern: RegExp;
  safePatterns: RegExp[];
  severity: 'critical' | 'high' | 'moderate' | 'low';
}

/**
 * Check if file is relevant for deserialization analysis
 */
function isRelevantForDeserialization(filePath: string, content: string): boolean {
  const deserializationKeywords = [
    'deserialize', 
    'unserialize', 
    'unmarshal', 
    'fromJson', 
    'fromXml', 
    'parseObject', 
    'readObject', 
    'load', 
    'loads', 
    'parse', 
    'yaml', 
    'pickle', 
    'unpickle',
    'marshal',
    'ObjectInputStream',
    'readObject',
    'JSON.parse'
  ];
  
  for (const keyword of deserializationKeywords) {
    if (content.includes(keyword)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Get deserialization checks based on file type
 */
function getDeserializationChecks(filePath: string): DeserializationCheck[] {
  const checks: DeserializationCheck[] = [];
  
  // JavaScript/TypeScript specific checks
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    checks.push(
      {
        name: "JavaScript eval on JSON data",
        pattern: /eval\s*\(\s*.*JSON/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "JavaScript Object deserialization",
        pattern: /JSON\.parse\s*\(/i,
        safePatterns: [
          /JSON\.parse\s*\(\s*.*\s*,\s*function\s*\(/i,  // JSON.parse with reviver
          /validateSchema/i,
          /jsonschema/i,
          /ajv/i,
          /zod/i,
          /joi/i,
          /yup/i
        ],
        severity: 'moderate'
      },
      {
        name: "Node.js deserialization",
        pattern: /require\s*\(\s*['"]serialize-javascript['"]\)/i,
        safePatterns: [
          /serialize\(/i,
          /deserialize\(\s*.*\s*,\s*\{\s*deserializeDate/i
        ],
        severity: 'high'
      },
      {
        name: "YAML deserialization",
        pattern: /yaml\.load/i,
        safePatterns: [
          /yaml\.safeLoad/i,
          /{ schema: yaml\.Schema\.DEFAULT_SAFE_SCHEMA }/i
        ],
        severity: 'critical'
      }
    );
  }
  
  // Java specific checks
  if (/\.java$/.test(filePath)) {
    checks.push(
      {
        name: "Java ObjectInputStream",
        pattern: /ObjectInputStream|readObject/i,
        safePatterns: [
          /validateObject/i,
          /ObjectInputFilter/i,
          /setObjectInputFilter/i,
          /SerialKiller/i,
          /ValidatingObjectInputStream/i
        ],
        severity: 'critical'
      },
      {
        name: "Java XMLDecoder",
        pattern: /XMLDecoder/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "Jackson deserialization",
        pattern: /ObjectMapper|readValue/i,
        safePatterns: [
          /activateDefaultTyping\s*\(\s*.*\s*,\s*ObjectMapper\.DefaultTyping\s*\.\s*NONE/i,
          /enableDefaultTyping\s*\(\s*ObjectMapper\.DefaultTyping\s*\.\s*NONE/i,
          /setVisibility\s*\(\s*PropertyAccessor\.ALL/i,
          /addMixIn/i
        ],
        severity: 'high'
      },
      {
        name: "XStream deserialization",
        pattern: /XStream|fromXML/i,
        safePatterns: [
          /setMode\s*\(\s*XStream\.NO_REFERENCES\)/i,
          /denyTypes/i,
          /allowTypes/i,
          /processAnnotations/i
        ],
        severity: 'critical'
      }
    );
  }
  
  // Python specific checks
  if (/\.(py)$/.test(filePath)) {
    checks.push(
      {
        name: "Python pickle",
        pattern: /pickle\.loads|pickle\.load|cPickle\.loads|cPickle\.load/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "Python marshal",
        pattern: /marshal\.loads|marshal\.load/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "Python yaml.load",
        pattern: /yaml\.load(?!_safe)/i,
        safePatterns: [
          /yaml\.safe_load/i,
          /yaml\.CSafeLoader/i
        ],
        severity: 'critical'
      },
      {
        name: "Python eval on data",
        pattern: /eval\s*\(/i,
        safePatterns: [
          /ast\.literal_eval/i
        ],
        severity: 'critical'
      }
    );
  }
  
  // PHP specific checks
  if (/\.(php)$/.test(filePath)) {
    checks.push(
      {
        name: "PHP unserialize",
        pattern: /unserialize\s*\(/i,
        safePatterns: [
          /unserialize\s*\(\s*.*\s*,\s*\[\s*['"]allowed_classes['"]\s*=>\s*(false|\[\])/i
        ],
        severity: 'critical'
      },
      {
        name: "PHP eval base64",
        pattern: /eval\s*\(\s*base64_decode/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "PHP Object injection via __wakeup or __destruct",
        pattern: /function\s+__wakeup|function\s+__destruct/i,
        safePatterns: [],
        severity: 'high'
      }
    );
  }
  
  // Ruby specific checks
  if (/\.(rb)$/.test(filePath)) {
    checks.push(
      {
        name: "Ruby Marshal.load",
        pattern: /Marshal\.load/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "Ruby YAML.load",
        pattern: /YAML\.load/i,
        safePatterns: [
          /YAML\.safe_load/i
        ],
        severity: 'critical'
      },
      {
        name: "Ruby eval",
        pattern: /eval\s*\(/i,
        safePatterns: [],
        severity: 'critical'
      },
      {
        name: "Ruby deserialize JSON",
        pattern: /JSON\.parse/i,
        safePatterns: [
          /JSON\.parse\s*\(\s*.*\s*,\s*\{.*:symbolize_names\s*=>\s*false/i
        ],
        severity: 'moderate'
      }
    );
  }
  
  // Generic checks for all languages
  checks.push(
    {
      name: "Generic deserialization without validation",
      pattern: /deserialize|unserialize|fromJson|fromXml|parseObject|unmarshal/i,
      safePatterns: [
        /validate/i,
        /sanitize/i,
        /schema/i,
        /whitelist/i,
        /allowlist/i
      ],
      severity: 'high'
    }
  );
  
  return checks;
}

/**
 * Check if deserialization is done safely
 */
function hasSafeDeserialization(code: string, safePatterns: RegExp[]): boolean {
  // Check if there's any safe pattern in the code
  for (const pattern of safePatterns) {
    if (pattern.test(code)) {
      return true;
    }
  }
  
  // Check for common safe approaches
  const genericSafePatterns = [
    /instanceof\s+check/i,
    /type\s+check/i,
    /validat(e|ion)/i,
    /sanitiz(e|ation)/i,
    /whitelist/i,
    /allowlist/i
  ];
  
  for (const pattern of genericSafePatterns) {
    if (pattern.test(code)) {
      return true;
    }
  }
  
  return false;
}

/**
 * Get language-specific remediation
 */
function getRemediationByLanguage(filePath: string, vulnerabilityName: string): string {
  // Default remediation if none of the specific file types match
  let remediation = "Prevent insecure deserialization vulnerabilities:\n\n" +
    "1. Validate input data before deserialization\n" +
    "2. Use allowlists for accepted classes/types\n" +
    "3. Consider using safer data formats like JSON\n" +
    "4. Implement integrity checks like HMAC\n" +
    "5. Apply the principle of least privilege";
  
  // JavaScript/TypeScript remediation
  if (/\.(js|ts|jsx|tsx)$/.test(filePath)) {
    return "Prevent insecure deserialization in JavaScript/TypeScript:\n\n" +
      "1. Use schema validation libraries (Zod, Joi, Yup) to validate input before parsing\n" +
      "2. When using JSON.parse, use a reviver function to filter unwanted values\n" +
      "3. For YAML, always use safe loading methods (yaml.safeLoad)\n" +
      "4. Never use eval() on untrusted data\n" +
      "5. Implement allowlists for accepted objects and properties\n" +
      "6. Consider using immutable data structures";
  }
  
  // Java remediation
  if (/\.java$/.test(filePath)) {
    return "Prevent insecure deserialization in Java:\n\n" +
      "1. Use JEP 290 serialization filtering (Java 9+) to restrict deserializable classes\n" +
      "2. For Jackson, disable default typing and use activateDefaultTyping with NONE\n" +
      "3. For XStream, use setMode(XStream.NO_REFERENCES) and allowTypes/denyTypes\n" +
      "4. Consider using ValidatingObjectInputStream from Apache Commons\n" +
      "5. Use strong typing with final classes where possible\n" +
      "6. Implement deep validation on deserialized objects before use";
  }
  
  // Python remediation
  if (/\.py$/.test(filePath)) {
    return "Prevent insecure deserialization in Python:\n\n" +
      "1. Avoid using pickle, marshal, or shelve with untrusted data\n" +
      "2. Use JSON with custom encoders/decoders for complex objects\n" +
      "3. For YAML, always use yaml.safe_load instead of yaml.load\n" +
      "4. Instead of eval, use ast.literal_eval for parsing literals only\n" +
      "5. Implement schema validation with libraries like Pydantic\n" +
      "6. Apply input validation before attempting deserialization";
  }
  
  // PHP remediation
  if (/\.php$/.test(filePath)) {
    return "Prevent insecure deserialization in PHP:\n\n" +
      "1. Use unserialize with ['allowed_classes' => false] option (PHP 7.0+)\n" +
      "2. For specific classes, use ['allowed_classes' => ['SafeClass1', 'SafeClass2']]\n" +
      "3. Prefer JSON with json_decode($input, true) and validate the structure\n" +
      "4. Never use eval() or eval(base64_decode()) with untrusted input\n" +
      "5. For dynamic function calls, use whitelisted function names with call_user_func\n" +
      "6. Consider using HMAC to verify data integrity before deserialization";
  }
  
  // Ruby remediation
  if (/\.rb$/.test(filePath)) {
    return "Prevent insecure deserialization in Ruby:\n\n" +
      "1. Avoid Marshal.load and YAML.load with untrusted data\n" +
      "2. Use JSON.parse with json-schema for validation\n" +
      "3. When using YAML, use YAML.safe_load with allowed_classes whitelist\n" +
      "4. Never use eval with untrusted input\n" +
      "5. Consider MessagePack or Protocol Buffers for binary serialization\n" +
      "6. Keep Ruby and all gems updated to patch vulnerabilities";
  }
  
  // Generic remediation for other languages
  return "Prevent insecure deserialization vulnerabilities:\n\n" +
    "1. Avoid Serialization of Sensitive Data\n" +
    "   - Don't serialize sensitive information like credentials\n" +
    "   - Use non-serializable markers for sensitive fields\n\n" +
    "2. Input Validation Before Deserialization\n" +
    "   - Validate format, size, and structure before deserializing\n" +
    "   - Implement schema validation for expected data structure\n\n" +
    "3. Use Type Constraints\n" +
    "   - Enforce strict typing during deserialization\n" +
    "   - Only deserialize into specific expected types\n\n" +
    "4. Implement Integrity Checks\n" +
    "   - Use digital signatures or MAC to verify data integrity\n" +
    "   - Verify data origin before deserialization\n\n" +
    "5. Use Safer Alternatives\n" +
    "   - Use JSON or other data formats with schema validation\n" +
    "   - Avoid language-specific serialization formats\n\n" +
    "6. Additional Security Measures\n" +
    "   - Keep serialization libraries updated to latest versions\n" +
    "   - Implement proper exception handling for deserialization failures\n" +
    "   - Run with minimal required privileges";
}