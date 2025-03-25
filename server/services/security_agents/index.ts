import { HostHeaderInjectionAgent } from './host-header-injection';
import { DnsSecurityAgent } from './dns-security';
import { SubdomainTakeoverAgent } from './subdomain-takeover';
import { LdapInjectionAgent } from './ldap-injection';
import { TemplateInjectionAgent } from './template-injection';
import { GraphQLVulnerabilityAgent } from './graphql-vulnerability';
import { APIRateLimitAgent } from './api-rate-limit';

export const securityAgents = [
  HostHeaderInjectionAgent,
  DnsSecurityAgent,
  SubdomainTakeoverAgent,
  LdapInjectionAgent,
  TemplateInjectionAgent,
  GraphQLVulnerabilityAgent,
  APIRateLimitAgent
];