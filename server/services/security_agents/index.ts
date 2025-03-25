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

export const securityAgents = [
  HostHeaderInjectionAgent,
  DnsSecurityAgent,
  SubdomainTakeoverAgent,
  LdapInjectionAgent,
  TemplateInjectionAgent,
  GraphQLVulnerabilityAgent,
  APIRateLimitAgent,
  SqlInjectionAgent,
  XssDetectionAgent,
  InsecureDeserializationAgent,
  SsrfDetectionAgent,
  JwtSecurityAgent,
  DoSProtectionAgent,
  WebCachePoisoningAgent,
  HttpRequestSmugglingAgent,
  CommandInjectionAgent,
  XxeDetectionAgent,
  CsrfDetectionAgent,
  PathTraversalAgent,
  NoSqlInjectionAgent
];