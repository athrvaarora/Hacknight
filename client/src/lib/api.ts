import { apiRequest } from "./queryClient";
import type { 
  Repository, 
  Vulnerability, 
  SandboxDeployment, 
  VulnerabilityStats,
  GitHubRepoFormData,
  AttackSimulationResult
} from "./types";

// Repository APIs
export async function fetchAllRepositories(): Promise<Repository[]> {
  const response = await apiRequest("GET", "/api/repositories");
  return response.json();
}

export async function fetchRepository(id: number): Promise<Repository> {
  const response = await apiRequest("GET", `/api/repositories/${id}`);
  return response.json();
}

export async function submitRepository(data: GitHubRepoFormData): Promise<Repository> {
  const response = await apiRequest("POST", "/api/repositories", data);
  return response.json();
}

// Vulnerability APIs
export async function fetchVulnerabilities(repositoryId: number): Promise<Vulnerability[]> {
  const response = await apiRequest("GET", `/api/repositories/${repositoryId}/vulnerabilities`);
  return response.json();
}

export async function updateVulnerabilityStatus(id: number, status: 'open' | 'in-progress' | 'fixed'): Promise<Vulnerability> {
  const response = await apiRequest("PATCH", `/api/vulnerabilities/${id}`, { status });
  return response.json();
}

// Sandbox APIs
export async function fetchSandboxDeployment(repositoryId: number): Promise<SandboxDeployment> {
  const response = await apiRequest("GET", `/api/repositories/${repositoryId}/sandbox`);
  return response.json();
}

export async function simulateAttack(sandboxId: number, vulnerabilityId: number): Promise<AttackSimulationResult> {
  const response = await apiRequest("POST", `/api/sandbox/${sandboxId}/attack/${vulnerabilityId}`);
  return response.json();
}

// Stats APIs
export async function fetchVulnerabilityStats(): Promise<VulnerabilityStats> {
  const response = await apiRequest("GET", "/api/stats/vulnerabilities");
  return response.json();
}
