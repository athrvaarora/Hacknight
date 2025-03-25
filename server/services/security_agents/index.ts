import { HostHeaderInjectionAgent } from './host-header-injection';

// Export all security agents
export const securityAgents = [
  HostHeaderInjectionAgent
  // More agents will be added here
];

// Also export individual agents for direct use
export { HostHeaderInjectionAgent };