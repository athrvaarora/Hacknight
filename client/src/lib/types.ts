// Repository types
export interface Repository {
  id: number;
  url: string;
  name: string;
  owner: string;
  description: string | null;
  status: 'pending' | 'analyzing' | 'complete' | 'failed';
  createdAt: string;
}

// Vulnerability types
export interface Vulnerability {
  id: number;
  repositoryId: number;
  type: string;
  severity: 'critical' | 'moderate' | 'low';
  path: string;
  lineStart: number;
  lineEnd: number;
  vulnerableCode: string;
  remediation: string;
  description: string;
  references: string | null;
  status: 'open' | 'in-progress' | 'fixed';
}

// Sandbox types
export interface SandboxDeployment {
  id: number;
  repositoryId: number;
  status: 'pending' | 'running' | 'stopped' | 'failed';
  logs: string | null;
  startedAt: string;
  completedAt: string | null;
}

// Stats types
export interface VulnerabilityStats {
  total: number;
  severity: {
    critical: number;
    moderate: number;
    low: number;
  };
  types: Record<string, number>;
}

// Form types
export interface GitHubRepoFormData {
  url: string;
}

// Attack simulation types
export interface AttackSimulationResult {
  success: boolean;
  results: string;
  vulnerability: Vulnerability;
}
