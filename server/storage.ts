import { 
  users, type User, type InsertUser, 
  repositories, type Repository, type InsertRepository,
  vulnerabilities, type Vulnerability, type InsertVulnerability,
  sandboxDeployments, type SandboxDeployment, type InsertSandboxDeployment
} from "@shared/schema";

// modify the interface with any CRUD methods
// you might need

export interface IStorage {
  // User methods
  getUser(id: number): Promise<User | undefined>;
  getUserByUsername(username: string): Promise<User | undefined>;
  createUser(user: InsertUser): Promise<User>;
  
  // Repository methods
  getRepository(id: number): Promise<Repository | undefined>;
  getAllRepositories(): Promise<Repository[]>;
  createRepository(repository: InsertRepository): Promise<Repository>;
  updateRepository(id: number, data: Partial<Repository>): Promise<Repository | undefined>;
  
  // Vulnerability methods
  getVulnerability(id: number): Promise<Vulnerability | undefined>;
  getAllVulnerabilities(): Promise<Vulnerability[]>;
  getVulnerabilitiesByRepository(repositoryId: number): Promise<Vulnerability[]>;
  createVulnerability(vulnerability: InsertVulnerability): Promise<Vulnerability>;
  updateVulnerability(id: number, data: Partial<Vulnerability>): Promise<Vulnerability | undefined>;
  
  // Sandbox methods
  getSandbox(id: number): Promise<SandboxDeployment | undefined>;
  getSandboxByRepository(repositoryId: number): Promise<SandboxDeployment | undefined>;
  createSandboxDeployment(deployment: InsertSandboxDeployment): Promise<SandboxDeployment>;
  updateSandboxDeployment(id: number, data: Partial<SandboxDeployment>): Promise<SandboxDeployment | undefined>;
}

export class MemStorage implements IStorage {
  private users: Map<number, User>;
  private repositories: Map<number, Repository>;
  private vulnerabilities: Map<number, Vulnerability>;
  private sandboxDeployments: Map<number, SandboxDeployment>;
  
  private userCurrentId: number;
  private repoCurrentId: number;
  private vulnCurrentId: number;
  private sandboxCurrentId: number;

  constructor() {
    this.users = new Map();
    this.repositories = new Map();
    this.vulnerabilities = new Map();
    this.sandboxDeployments = new Map();
    
    this.userCurrentId = 1;
    this.repoCurrentId = 1;
    this.vulnCurrentId = 1;
    this.sandboxCurrentId = 1;
  }

  // User methods
  async getUser(id: number): Promise<User | undefined> {
    return this.users.get(id);
  }

  async getUserByUsername(username: string): Promise<User | undefined> {
    return Array.from(this.users.values()).find(
      (user) => user.username === username,
    );
  }

  async createUser(insertUser: InsertUser): Promise<User> {
    const id = this.userCurrentId++;
    const user: User = { ...insertUser, id };
    this.users.set(id, user);
    return user;
  }
  
  // Repository methods
  async getRepository(id: number): Promise<Repository | undefined> {
    return this.repositories.get(id);
  }
  
  async getAllRepositories(): Promise<Repository[]> {
    return Array.from(this.repositories.values()).sort((a, b) => 
      new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
  }
  
  async createRepository(insertRepo: InsertRepository): Promise<Repository> {
    const id = this.repoCurrentId++;
    const now = new Date();
    const repository: Repository = { 
      id,
      url: insertRepo.url,
      name: insertRepo.name,
      owner: insertRepo.owner,
      description: insertRepo.description || null,
      status: "pending",
      createdAt: now
    };
    this.repositories.set(id, repository);
    return repository;
  }
  
  async updateRepository(id: number, data: Partial<Repository>): Promise<Repository | undefined> {
    const repository = this.repositories.get(id);
    if (!repository) return undefined;
    
    const updatedRepo: Repository = { ...repository, ...data };
    this.repositories.set(id, updatedRepo);
    return updatedRepo;
  }
  
  // Vulnerability methods
  async getVulnerability(id: number): Promise<Vulnerability | undefined> {
    return this.vulnerabilities.get(id);
  }
  
  async getAllVulnerabilities(): Promise<Vulnerability[]> {
    return Array.from(this.vulnerabilities.values());
  }
  
  async getVulnerabilitiesByRepository(repositoryId: number): Promise<Vulnerability[]> {
    return Array.from(this.vulnerabilities.values())
      .filter(vuln => vuln.repositoryId === repositoryId);
  }
  
  async createVulnerability(insertVuln: InsertVulnerability): Promise<Vulnerability> {
    const id = this.vulnCurrentId++;
    const vulnerability: Vulnerability = { 
      id,
      repositoryId: insertVuln.repositoryId,
      type: insertVuln.type,
      severity: insertVuln.severity,
      path: insertVuln.path,
      lineStart: insertVuln.lineStart,
      lineEnd: insertVuln.lineEnd,
      vulnerableCode: insertVuln.vulnerableCode,
      remediation: insertVuln.remediation,
      description: insertVuln.description,
      references: insertVuln.references || null,
      status: "open"
    };
    this.vulnerabilities.set(id, vulnerability);
    return vulnerability;
  }
  
  async updateVulnerability(id: number, data: Partial<Vulnerability>): Promise<Vulnerability | undefined> {
    const vulnerability = this.vulnerabilities.get(id);
    if (!vulnerability) return undefined;
    
    const updatedVuln: Vulnerability = { ...vulnerability, ...data };
    this.vulnerabilities.set(id, updatedVuln);
    return updatedVuln;
  }
  
  // Sandbox methods
  async getSandbox(id: number): Promise<SandboxDeployment | undefined> {
    return this.sandboxDeployments.get(id);
  }
  
  async getSandboxByRepository(repositoryId: number): Promise<SandboxDeployment | undefined> {
    return Array.from(this.sandboxDeployments.values())
      .find(sandbox => sandbox.repositoryId === repositoryId);
  }
  
  async createSandboxDeployment(insertDeployment: InsertSandboxDeployment): Promise<SandboxDeployment> {
    const id = this.sandboxCurrentId++;
    const now = new Date();
    const deployment: SandboxDeployment = { 
      id,
      repositoryId: insertDeployment.repositoryId,
      status: insertDeployment.status || "pending",
      logs: insertDeployment.logs || null,
      startedAt: now,
      completedAt: null
    };
    this.sandboxDeployments.set(id, deployment);
    return deployment;
  }
  
  async updateSandboxDeployment(id: number, data: Partial<SandboxDeployment>): Promise<SandboxDeployment | undefined> {
    const deployment = this.sandboxDeployments.get(id);
    if (!deployment) return undefined;
    
    const updatedDeployment: SandboxDeployment = { ...deployment, ...data };
    this.sandboxDeployments.set(id, updatedDeployment);
    return updatedDeployment;
  }
}

export const storage = new MemStorage();
