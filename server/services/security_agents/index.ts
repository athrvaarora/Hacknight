import { HostHeaderInjectionAgent } from './host-header-injection';
import { DnsSecurityAgent } from './dns-security';
import { SubdomainTakeoverAgent } from './subdomain-takeover';
import { LdapInjectionAgent } from './ldap-injection';
import { TemplateInjectionAgent } from './template-injection';
import { GraphQLVulnerabilityAgent } from './graphql-vulnerability';
import { APIRateLimitAgent } from './api-rate-limit';
import { SqlInjectionAgent } from './sql-injection';
import { XssDetectionAgent } from './xss-detection';
import { InsecureDeserializationAgent } from './insecure-deserialization';
import { SsrfDetectionAgent } from './ssrf-detection';
import { JwtSecurityAgent } from './jwt-security';
import { DoSProtectionAgent } from './dos-protection';
import { WebCachePoisoningAgent } from './web-cache-poisoning';
import { HttpRequestSmugglingAgent } from './http-request-smuggling';
import { CommandInjectionAgent } from './command-injection';
import { XxeDetectionAgent } from './xxe-detection';
import { CsrfDetectionAgent } from './csrf-detection';
import { PathTraversalAgent } from './path-traversal';
import { NoSqlInjectionAgent } from './nosql-injection';
import { withComprehensiveAI } from './ai-wrapper';

/**
 * ALL SECURITY AGENTS - NOW WITH COMPREHENSIVE AI ANALYSIS
 * 
 * Each agent is wrapped with AI-powered line-by-line analysis for MAXIMUM detection.
 * The AI analyzes every single line of code with extreme thoroughness.
 * 
 * Detection Strategy:
 * 1. AI Analysis (PHASE 1): Comprehensive line-by-line security audit
 * 2. Pattern Matching (PHASE 2): Traditional regex-based detection
 * 3. Deduplication: Combines results, removes duplicates
 * 
 * Result: Best of both worlds - AI finds subtle issues, patterns ensure coverage
 */
export const securityAgents = [
  // API & Web Security
  withComprehensiveAI(APIRateLimitAgent, ['API Rate Limiting', 'DoS Protection', 'Throttling', 'Resource Management']),
  withComprehensiveAI(CsrfDetectionAgent, ['CSRF', 'Cross-Site Request Forgery', 'Anti-CSRF Tokens']),
  withComprehensiveAI(GraphQLVulnerabilityAgent, ['GraphQL Security', 'Query Complexity', 'Authorization']),
  withComprehensiveAI(JwtSecurityAgent, ['JWT Security', 'Authentication', 'Token Validation']),
  
  // Injection Vulnerabilities
  withComprehensiveAI(SqlInjectionAgent, ['SQL Injection', 'Database Security', 'Parameterized Queries']),
  withComprehensiveAI(NoSqlInjectionAgent, ['NoSQL Injection', 'MongoDB Security', 'Operator Injection']),
  withComprehensiveAI(CommandInjectionAgent, ['Command Injection', 'OS Command Execution', 'Shell Injection']),
  withComprehensiveAI(LdapInjectionAgent, ['LDAP Injection', 'Directory Traversal', 'LDAP Security']),
  withComprehensiveAI(TemplateInjectionAgent, ['Template Injection', 'SSTI', 'Expression Language Injection']),
  withComprehensiveAI(XxeDetectionAgent, ['XXE', 'XML External Entity', 'XML Security']),
  
  // XSS & Output Encoding
  withComprehensiveAI(XssDetectionAgent, ['XSS', 'Cross-Site Scripting', 'DOM XSS', 'Reflected XSS', 'Stored XSS']),
  
  // Path & Resource Access
  withComprehensiveAI(PathTraversalAgent, ['Path Traversal', 'Directory Traversal', 'File Access']),
  withComprehensiveAI(SsrfDetectionAgent, ['SSRF', 'Server-Side Request Forgery', 'URL Validation']),
  
  // Data Security
  withComprehensiveAI(InsecureDeserializationAgent, ['Insecure Deserialization', 'Object Injection', 'Serialization']),
  
  // DoS & Performance
  withComprehensiveAI(DoSProtectionAgent, ['DoS', 'Denial of Service', 'ReDoS', 'Resource Exhaustion']),
  
  // HTTP & Web Infrastructure
  withComprehensiveAI(HttpRequestSmugglingAgent, ['HTTP Request Smuggling', 'HTTP Desync', 'Content-Length']),
  withComprehensiveAI(WebCachePoisoningAgent, ['Web Cache Poisoning', 'Cache Key Manipulation', 'Unkeyed Inputs']),
  withComprehensiveAI(HostHeaderInjectionAgent, ['Host Header Injection', 'HTTP Host Header', 'Web Cache Poisoning']),
  
  // DNS & Infrastructure
  withComprehensiveAI(DnsSecurityAgent, ['DNS Security', 'DNS Rebinding', 'DNS Spoofing']),
  withComprehensiveAI(SubdomainTakeoverAgent, ['Subdomain Takeover', 'DNS Hijacking', 'Dangling DNS'])
];

console.log(`\n${'='.repeat(80)}`);
console.log(`🚀 SECURITY AGENTS INITIALIZED WITH AI ENHANCEMENT`);
console.log(`📊 Total Agents: ${securityAgents.length}`);
console.log(`🤖 AI Analysis: ENABLED (Comprehensive line-by-line audit)`);
console.log(`🔎 Pattern Matching: ENABLED (Fallback and additional detection)`);
console.log(`${'='.repeat(80)}\n`);