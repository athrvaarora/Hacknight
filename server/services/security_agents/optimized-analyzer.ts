import { InsertVulnerability } from "@shared/schema";
import { aiClientPool } from './ai-client-pool';
import { APIRateLimitAgent } from './api-rate-limit';
import { SqlInjectionAgent } from './sql-injection';
import { XssDetectionAgent } from './xss-detection';
import { CsrfDetectionAgent } from './csrf-detection';
import { CommandInjectionAgent } from './command-injection';
import { PathTraversalAgent } from './path-traversal';
import { SsrfDetectionAgent } from './ssrf-detection';
import { InsecureDeserializationAgent } from './insecure-deserialization';
import { JwtSecurityAgent } from './jwt-security';
import { DoSProtectionAgent } from './dos-protection';
import { NoSqlInjectionAgent } from './nosql-injection';
import { LdapInjectionAgent } from './ldap-injection';
import { TemplateInjectionAgent } from './template-injection';
import { XxeDetectionAgent } from './xxe-detection';
import { WebCachePoisoningAgent } from './web-cache-poisoning';
import { HttpRequestSmugglingAgent } from './http-request-smuggling';
import { HostHeaderInjectionAgent } from './host-header-injection';
import { DnsSecurityAgent } from './dns-security';
import { SubdomainTakeoverAgent } from './subdomain-takeover';
import { GraphQLVulnerabilityAgent } from './graphql-vulnerability';

/**
 * OPTIMIZED FILE ANALYZER
 * 
 * New Architecture:
 * 1. Read file ONCE
 * 2. Make ONE comprehensive AI call checking for ALL vulnerability types
 * 3. Run pattern-based agents in parallel (WITHOUT AI overhead)
 * 4. Combine and deduplicate results
 * 
 * Benefits:
 * - 95% reduction in AI API calls (1 call vs 20 calls per file)
 * - Better rate limit management with AI client pool
 * - Faster analysis (parallel pattern matching + single AI call)
 * - Better token efficiency (one comprehensive prompt)
 */

// All pattern-based agents (WITHOUT AI wrapper)
const patternAgents = [
  APIRateLimitAgent,
  SqlInjectionAgent,
  XssDetectionAgent,
  CsrfDetectionAgent,
  CommandInjectionAgent,
  PathTraversalAgent,
  SsrfDetectionAgent,
  InsecureDeserializationAgent,
  JwtSecurityAgent,
  DoSProtectionAgent,
  NoSqlInjectionAgent,
  LdapInjectionAgent,
  TemplateInjectionAgent,
  XxeDetectionAgent,
  WebCachePoisoningAgent,
  HttpRequestSmugglingAgent,
  HostHeaderInjectionAgent,
  DnsSecurityAgent,
  SubdomainTakeoverAgent,
  GraphQLVulnerabilityAgent
];

// All vulnerability types to check in one AI pass
const ALL_VULNERABILITY_TYPES = [
  'SQL Injection',
  'NoSQL Injection',
  'XSS (Cross-Site Scripting)',
  'CSRF (Cross-Site Request Forgery)',
  'Command Injection',
  'Path Traversal',
  'SSRF (Server-Side Request Forgery)',
  'Insecure Deserialization',
  'JWT Security',
  'API Rate Limiting',
  'DoS (Denial of Service)',
  'ReDoS (Regular Expression DoS)',
  'LDAP Injection',
  'Template Injection (SSTI)',
  'XXE (XML External Entity)',
  'Web Cache Poisoning',
  'HTTP Request Smuggling',
  'Host Header Injection',
  'DNS Security',
  'Subdomain Takeover',
  'GraphQL Vulnerabilities',
  'Authentication Bypass',
  'Authorization Issues',
  'Sensitive Data Exposure',
  'Cryptographic Failures',
  'Security Misconfiguration',
  'Broken Access Control'
];

/**
 * Analyze a file with optimized single-pass AI + parallel pattern matching
 */
export async function analyzeFileOptimized(
  filePath: string,
  content: string,
  repositoryId: number
): Promise<InsertVulnerability[]> {
  console.log(`\n${'='.repeat(80)}`);
  console.log(`🔍 OPTIMIZED ANALYSIS: ${filePath}`);
  console.log(`📝 Size: ${content.length} bytes, ${content.split('\n').length} lines`);
  console.log(`${'='.repeat(80)}`);

  const allVulnerabilities: InsertVulnerability[] = [];

  // PHASE 1: Single comprehensive AI analysis for ALL vulnerability types
  console.log(`\n🤖 [PHASE 1/2] Comprehensive AI Analysis (ALL ${ALL_VULNERABILITY_TYPES.length} vulnerability types)...`);
  try {
    const aiResults = await aiClientPool.analyzeFile(
      filePath,
      content,
      ALL_VULNERABILITY_TYPES
    );

    console.log(`📊 AI Security Score: ${aiResults.securityScore}/100`);
    console.log(`🎯 AI found ${aiResults.vulnerabilities.length} vulnerabilities`);

    if (aiResults.vulnerabilities.length > 0) {
      for (const aiVuln of aiResults.vulnerabilities) {
        console.log(`   ✓ ${aiVuln.type} (${aiVuln.severity}) at lines ${aiVuln.lineStart}-${aiVuln.lineEnd}`);

        allVulnerabilities.push({
          repositoryId,
          type: `${aiVuln.type}`,
          severity: aiVuln.severity,
          path: filePath,
          lineStart: aiVuln.lineStart,
          lineEnd: aiVuln.lineEnd,
          vulnerableCode: aiVuln.vulnerableCode,
          remediation: `🤖 **AI-GENERATED SECURE CODE:**\n\`\`\`\n${aiVuln.remediation}\n\`\`\`\n\n💡 This fix maintains your logic while addressing the security issue.`,
          description: `🤖 **AI ANALYSIS**\n\n**Confidence:** ${Math.round(aiVuln.confidence * 100)}%\n**Security Score:** ${aiResults.securityScore}/100\n\n${aiVuln.description}\n\n**Overall Assessment:** ${aiResults.overallAssessment}`,
          references: getReferencesForType(aiVuln.type),
          status: "open"
        });
      }
    }
  } catch (error) {
    console.error(`⚠️  AI analysis failed: ${error instanceof Error ? error.message : error}`);
  }

  // PHASE 2: Parallel pattern-based detection (fast, no AI calls)
  console.log(`\n🔎 [PHASE 2/2] Pattern-Based Detection (${patternAgents.length} agents in parallel)...`);
  try {
    const patternPromises = patternAgents.map(async (agent) => {
      try {
        const vulns = await agent.analyzeFile(filePath, content);
        return vulns.map(v => ({ ...v, repositoryId }));
      } catch (error) {
        console.error(`Error in ${agent.name}:`, error);
        return [];
      }
    });

    const patternResults = await Promise.all(patternPromises);
    let patternVulnCount = 0;
    let duplicateCount = 0;

    for (const result of patternResults) {
      for (const patternVuln of result) {
        // Check if AI already detected this vulnerability
        const alreadyDetectedByAI = allVulnerabilities.some(aiVuln =>
          Math.abs(aiVuln.lineStart - patternVuln.lineStart) <= 3 &&
          Math.abs(aiVuln.lineEnd - patternVuln.lineEnd) <= 3 &&
          normalizeType(aiVuln.type).includes(normalizeType(patternVuln.type))
        );

        if (!alreadyDetectedByAI) {
          allVulnerabilities.push({
            ...patternVuln,
            type: `${patternVuln.type} (Pattern-Detected)`
          });
          patternVulnCount++;
        } else {
          duplicateCount++;
        }
      }
    }

    console.log(`🎯 Pattern matching: ${patternVulnCount} unique, ${duplicateCount} duplicates filtered`);
  } catch (error) {
    console.error(`⚠️  Pattern analysis failed:`, error);
  }

  // FINAL SUMMARY
  console.log(`\n${'='.repeat(80)}`);
  console.log(`✅ ANALYSIS COMPLETE: ${filePath}`);
  console.log(`📊 Total Vulnerabilities: ${allVulnerabilities.length}`);

  if (allVulnerabilities.length > 0) {
    const aiDetected = allVulnerabilities.filter(v => !v.type.includes('Pattern-Detected')).length;
    const patternDetected = allVulnerabilities.filter(v => v.type.includes('Pattern-Detected')).length;
    console.log(`   - AI-Detected: ${aiDetected}`);
    console.log(`   - Pattern-Detected: ${patternDetected}`);

    const critical = allVulnerabilities.filter(v => v.severity === 'critical').length;
    const high = allVulnerabilities.filter(v => v.severity === 'high').length;
    const moderate = allVulnerabilities.filter(v => v.severity === 'moderate').length;
    const low = allVulnerabilities.filter(v => v.severity === 'low').length;
    console.log(`   - Severity: Critical(${critical}), High(${high}), Moderate(${moderate}), Low(${low})`);
  }
  console.log(`${'='.repeat(80)}\n`);

  return allVulnerabilities;
}

/**
 * Normalize vulnerability type for comparison
 */
function normalizeType(type: string): string {
  return type.toLowerCase().replace(/[^a-z]/g, '');
}

/**
 * Get OWASP/CWE references for a vulnerability type
 */
function getReferencesForType(type: string): string {
  const typeLC = type.toLowerCase();

  if (typeLC.includes('sql')) {
    return "OWASP Top 10: A03:2021 - Injection\nCWE-89: SQL Injection";
  }
  if (typeLC.includes('nosql')) {
    return "OWASP Top 10: A03:2021 - Injection\nCWE-943: NoSQL Injection";
  }
  if (typeLC.includes('xss') || typeLC.includes('cross-site scripting')) {
    return "OWASP Top 10: A03:2021 - Injection\nCWE-79: Cross-site Scripting";
  }
  if (typeLC.includes('csrf')) {
    return "OWASP Top 10: A01:2021 - Broken Access Control\nCWE-352: CSRF";
  }
  if (typeLC.includes('command injection')) {
    return "OWASP Top 10: A03:2021 - Injection\nCWE-78: OS Command Injection";
  }
  if (typeLC.includes('path traversal')) {
    return "OWASP Top 10: A01:2021 - Broken Access Control\nCWE-22: Path Traversal";
  }
  if (typeLC.includes('ssrf')) {
    return "OWASP Top 10: A10:2021 - SSRF\nCWE-918: Server-Side Request Forgery";
  }
  if (typeLC.includes('deserial')) {
    return "OWASP Top 10: A08:2021 - Software Integrity Failures\nCWE-502: Deserialization";
  }
  if (typeLC.includes('jwt') || typeLC.includes('auth')) {
    return "OWASP Top 10: A07:2021 - Authentication Failures\nCWE-287: Improper Authentication";
  }
  if (typeLC.includes('rate limit') || typeLC.includes('dos')) {
    return "OWASP API Top 10: API4:2019 - Rate Limiting\nCWE-770: Resource Allocation";
  }
  if (typeLC.includes('xxe')) {
    return "OWASP Top 10: A05:2021 - Security Misconfiguration\nCWE-611: XXE";
  }

  return "OWASP Top 10: https://owasp.org/www-project-top-ten/\nCWE: Common Weakness Enumeration";
}

console.log(`\n${'='.repeat(80)}`);
console.log(`🚀 OPTIMIZED ANALYZER INITIALIZED`);
console.log(`📊 Pattern Agents: ${patternAgents.length}`);
console.log(`🤖 AI Analysis: ONE comprehensive call per file (${ALL_VULNERABILITY_TYPES.length} vulnerability types)`);
console.log(`⚡ Efficiency: ~95% reduction in AI API calls`);
console.log(`${'='.repeat(80)}\n`);
