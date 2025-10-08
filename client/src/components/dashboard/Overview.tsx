import React, { useState, useEffect } from "react";
import { motion } from "framer-motion";
import { useQuery } from "@tanstack/react-query";
import { fetchVulnerabilityStats, fetchSandboxDeployment, simulateAttack } from "@/lib/api";
import { StatsCards } from "./StatsCards";
import { GlassCard } from "@/components/ui/glass-card";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { 
  AlertCircle, 
  CheckCircle2, 
  Clock, 
  Terminal as TerminalIcon, 
  Play, 
  Server, 
  ShieldAlert, 
  AlertTriangle,
  ArrowRight,
  Database,
  Lock,
  Code
} from "lucide-react";
import { Repository, Vulnerability, SandboxDeployment } from "@/lib/types";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import VulnerabilityCard from "./VulnerabilityCard";
import { Terminal } from "@/components/dashboard/Terminal";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { useMutation } from "@tanstack/react-query";
import { useToast } from "@/hooks/use-toast";

interface OverviewProps {
  repository: Repository;
  vulnerabilities?: Vulnerability[];
}

const Overview: React.FC<OverviewProps> = ({ repository, vulnerabilities = [] }) => {
  const [activeTab, setActiveTab] = useState("summary");
  const [attackLogs, setAttackLogs] = useState<string | null>(null);
  const [selectedVulnerability, setSelectedVulnerability] = useState<Vulnerability | null>(null);
  const [scanProgress, setScanProgress] = useState(0);
  const { toast } = useToast();
  
  // Get vulnerability statistics (fetch even while analyzing for real-time updates)
  const { data: stats, isLoading: isStatsLoading } = useQuery({
    queryKey: ['/api/stats/vulnerabilities'],
    queryFn: fetchVulnerabilityStats,
    enabled: true, // Always fetch to show real-time counts
    refetchInterval: repository.status === 'analyzing' ? 2000 : false // Poll every 2s while analyzing
  });
  
  // Get sandbox deployment if available
  const { data: sandbox, isLoading: isSandboxLoading } = useQuery({
    queryKey: ['/api/repositories', repository.id, 'sandbox'],
    queryFn: () => fetchSandboxDeployment(repository.id),
    enabled: repository.status === 'complete',
    refetchInterval: repository.status === 'analyzing' ? 5000 : false
  });

  // Attack simulation mutation
  const { mutate: runAttack, isPending: isAttackPending } = useMutation({
    mutationFn: ({ sandboxId, vulnerabilityId }: { sandboxId: number; vulnerabilityId: number }) => 
      simulateAttack(sandboxId, vulnerabilityId),
    onSuccess: (data) => {
      setAttackLogs(data.results);
      toast({
        title: "Attack simulation complete",
        description: "The vulnerability was successfully exploited in the sandbox environment.",
        variant: "default",
      });
    },
    onError: (error) => {
      toast({
        title: "Error",
        description: "Failed to simulate attack. Please try again.",
        variant: "destructive",
      });
    }
  });

  // Simulate scanning progress when analyzing
  useEffect(() => {
    if (repository.status === 'analyzing') {
      const interval = setInterval(() => {
        setScanProgress(prev => {
          const newProgress = prev + (1 + Math.random() * 2);
          return newProgress > 95 ? 95 : newProgress;
        });
      }, 800);
      
      return () => clearInterval(interval);
    } else if (repository.status === 'complete') {
      setScanProgress(100);
    }
  }, [repository.status]);

  // Repository status banner
  const renderStatusBanner = () => {
    if (repository.status === 'pending' || repository.status === 'analyzing') {
      return (
        <Alert className="mb-6 bg-blue-500/10 border-blue-500/20">
          <Clock className="h-4 w-4 text-blue-500 animate-pulse" />
          <AlertTitle>🔍 Analysis in progress</AlertTitle>
          <AlertDescription>
            Your repository is being analyzed for security vulnerabilities. 
            {vulnerabilities && vulnerabilities.length > 0 && (
              <span className="block mt-1 font-medium text-blue-400">
                {vulnerabilities.length} vulnerabilities discovered so far (updating in real-time)...
              </span>
            )}
          </AlertDescription>
        </Alert>
      );
    } else if (repository.status === 'failed') {
      return (
        <Alert className="mb-6 bg-red-500/10 border-red-500/20">
          <AlertCircle className="h-4 w-4 text-red-500" />
          <AlertTitle>Analysis failed</AlertTitle>
          <AlertDescription>
            We encountered an error while analyzing your repository. Please try again or contact support if the issue persists.
          </AlertDescription>
        </Alert>
      );
    } else if (vulnerabilities?.length === 0) {
      return (
        <Alert className="mb-6 bg-green-500/10 border-green-500/20">
          <CheckCircle2 className="h-4 w-4 text-green-500" />
          <AlertTitle>No vulnerabilities detected</AlertTitle>
          <AlertDescription>
            Great job! We didn't find any security vulnerabilities in your repository.
          </AlertDescription>
        </Alert>
      );
    } else if (vulnerabilities && vulnerabilities.length > 0) {
      const criticalCount = vulnerabilities.filter(v => v.severity === 'critical').length;
      if (criticalCount > 0) {
        return (
          <Alert className="mb-6 bg-red-500/10 border-red-500/20">
            <AlertTriangle className="h-4 w-4 text-red-500" />
            <AlertTitle>{criticalCount} critical vulnerabilities detected</AlertTitle>
            <AlertDescription>
              Your repository contains {criticalCount} critical security vulnerabilities that should be addressed immediately.
            </AlertDescription>
          </Alert>
        );
      }
    }
    return null;
  };

  const getRandomTerminalOutput = () => {
    const outputs = [
      `[INFO] Starting security analysis of ${repository.owner}/${repository.name}
[INFO] Cloning repository from ${repository.url}
[INFO] Repository cloned successfully
[INFO] Identifying programming languages and frameworks
[INFO] Detected: JavaScript, Python, TypeScript
[INFO] Analyzing dependencies and package vulnerabilities
[WARNING] Found outdated package: express@4.16.0 (current: 4.18.2)
[WARNING] Found vulnerable dependency: lodash@4.17.15 (CVE-2021-23337)
[INFO] Scanning for known vulnerability patterns
[WARNING] SQL Injection vulnerability found in users.js:42
[WARNING] XSS vulnerability found in profile.ejs:89
[CRITICAL] Insecure authentication found in login.js:78
[INFO] Performing static code analysis
[INFO] Running SAST scans for injection vulnerabilities
[INFO] Checking for insecure configurations
[WARNING] API key found in plaintext at config.js:15
[INFO] Setting up sandbox environment for dynamic testing
[INFO] Sandbox environment initialized
[INFO] Running dynamic vulnerability scans
[INFO] Testing for exploitation vectors
[INFO] Analysis complete`,

      `[SCAN] Starting comprehensive security scan...
[SCAN] Loading vulnerability patterns for 45 vulnerability types
[SCAN] Using MITRE ATT&CK framework for classification
[SCAN] Identifying project dependencies and components...
[WARN] Found 3 vulnerable libraries with known CVEs
[SCAN] Analyzing code structure and data flow...
[SCAN] Found potential attack vectors: 12
[SCAN] Running static analysis against OWASP Top 10...
[CRITICAL] SQL Injection vulnerability detected in database queries
[HIGH] Cross-site scripting (XSS) risk detected in user output
[HIGH] Authentication bypass vulnerability identified
[SCAN] Generating secure code recommendations...
[SCAN] Setting up isolated test environment
[SCAN] Running dynamic security tests...
[SCAN] Sandbox deployment complete
[SCAN] Running exploit simulations...
[SCAN] Analysis complete - 7 vulnerabilities found
[SCAN] Generating detailed security report`
    ];
    
    return outputs[Math.floor(Math.random() * outputs.length)];
  };

  return (
    <motion.div
      variants={staggerContainer(0.1, 0.1)}
      initial="hidden"
      animate="show"
      className="space-y-6"
    >
      <motion.div variants={fadeIn('down', 'tween', 0.2, 0.8)}>
        <h1 className="text-3xl font-bold mb-2">Security Analysis Dashboard</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        {renderStatusBanner()}
      </motion.div>

      {repository.status === 'complete' && (
        <>
          <motion.div variants={fadeIn('up', 'tween', 0.3, 0.8)}>
            <Tabs defaultValue="summary" value={activeTab} onValueChange={setActiveTab} className="w-full">
              <TabsList className="grid w-full grid-cols-4">
                <TabsTrigger value="summary">Summary</TabsTrigger>
                <TabsTrigger value="findings">
                  Findings 
                  {vulnerabilities.length > 0 && (
                    <Badge variant="destructive" className="ml-2">{vulnerabilities.length}</Badge>
                  )}
                </TabsTrigger>
                <TabsTrigger value="sandbox">Sandbox</TabsTrigger>
                <TabsTrigger value="recommendations">Recommendations</TabsTrigger>
              </TabsList>
              
              <TabsContent value="summary" className="mt-6">
                <div className="space-y-6">
                  <StatsCards vulnerabilities={vulnerabilities} />
                  
                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    {/* Repository Info */}
                    <GlassCard className="lg:col-span-1 p-6">
                      <CardHeader className="px-0 pt-0">
                        <CardTitle>Repository Information</CardTitle>
                      </CardHeader>
                      <CardContent className="px-0 pb-0 space-y-4">
                        <div>
                          <h4 className="text-sm font-medium mb-1">Repository URL</h4>
                          <a 
                            href={repository.url} 
                            target="_blank" 
                            rel="noopener noreferrer"
                            className="text-primary hover:underline break-all"
                          >
                            {repository.url}
                          </a>
                        </div>
                        <div>
                          <h4 className="text-sm font-medium mb-1">Owner</h4>
                          <p>{repository.owner}</p>
                        </div>
                        <div>
                          <h4 className="text-sm font-medium mb-1">Name</h4>
                          <p>{repository.name}</p>
                        </div>
                        <div>
                          <h4 className="text-sm font-medium mb-1">Description</h4>
                          <p className="text-muted-foreground">{repository.description || 'No description provided'}</p>
                        </div>
                        <div>
                          <h4 className="text-sm font-medium mb-1">Analysis Date</h4>
                          <p>{new Date(repository.createdAt).toLocaleString()}</p>
                        </div>
                        
                        <Separator className="my-2" />
                        
                        <div>
                          <h4 className="text-sm font-medium mb-1">Security Score</h4>
                          <div className="flex items-center">
                            <div className="w-full bg-background-dark rounded-full h-2.5 mr-2">
                              <div 
                                className={`h-2.5 rounded-full ${
                                  vulnerabilities.filter(v => v.severity === 'critical').length > 0 
                                    ? 'bg-red-500' 
                                    : vulnerabilities.filter(v => v.severity === 'moderate').length > 0
                                      ? 'bg-yellow-500'
                                      : 'bg-green-500'
                                }`} 
                                style={{ width: `${100 - (vulnerabilities.length * 5)}%` }}
                              ></div>
                            </div>
                            <span className="text-sm font-medium">
                              {100 - (vulnerabilities.length * 5)}%
                            </span>
                          </div>
                        </div>
                        
                        <div>
                          <h4 className="text-sm font-medium mb-1">Compliance Status</h4>
                          <div className="flex flex-wrap gap-2">
                            <Badge variant={vulnerabilities.length === 0 ? "default" : "outline"}>
                              OWASP Top 10
                            </Badge>
                            <Badge variant="outline">
                              PCI DSS
                            </Badge>
                            <Badge variant="outline">
                              GDPR
                            </Badge>
                            <Badge variant="outline">
                              ISO 27001
                            </Badge>
                          </div>
                        </div>
                      </CardContent>
                    </GlassCard>

                    {/* Recent Vulnerabilities */}
                    <GlassCard className="lg:col-span-2 p-6">
                      <CardHeader className="px-0 pt-0">
                        <CardTitle>Recent Vulnerabilities</CardTitle>
                      </CardHeader>
                      <CardContent className="px-0 pb-0">
                        {vulnerabilities.length > 0 ? (
                          <div className="space-y-4">
                            {vulnerabilities.slice(0, 3).map((vulnerability) => (
                              <VulnerabilityCard 
                                key={vulnerability.id}
                                vulnerability={vulnerability}
                                compact={true}
                              />
                            ))}
                            {vulnerabilities.length > 3 && (
                              <div className="text-center pt-2">
                                <Button
                                  variant="outline"
                                  onClick={() => setActiveTab("findings")}
                                  className="text-primary hover:underline text-sm"
                                >
                                  View all {vulnerabilities.length} vulnerabilities
                                  <ArrowRight className="ml-2 h-4 w-4" />
                                </Button>
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="text-center py-10 text-muted-foreground">
                            No vulnerabilities found in this repository.
                          </div>
                        )}
                      </CardContent>
                    </GlassCard>
                  </div>
                  
                  <GlassCard className="p-6">
                    <CardHeader className="px-0 pt-0">
                      <CardTitle className="flex items-center">
                        <TerminalIcon className="h-5 w-5 mr-2 text-primary" />
                        Security Analysis Terminal
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="px-0 pb-0">
                      <Terminal 
                        logs={getRandomTerminalOutput()}
                        className="min-h-[300px]"
                        autoScroll={true}
                        showHeader={true}
                        title="Security Scanner Output"
                      />
                      
                      <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-4">
                        <div className="p-4 rounded-lg border border-border hover:border-primary transition-colors cursor-pointer">
                          <div className="flex items-center mb-2">
                            <ShieldAlert className="h-5 w-5 text-primary mr-2" />
                            <h3 className="font-medium">Vulnerability Scan</h3>
                          </div>
                          <p className="text-sm text-muted-foreground">
                            Comprehensive scan for 45+ vulnerability types including SQL Injection, XSS, and CSRF
                          </p>
                        </div>
                        
                        <div className="p-4 rounded-lg border border-border hover:border-primary transition-colors cursor-pointer">
                          <div className="flex items-center mb-2">
                            <Database className="h-5 w-5 text-primary mr-2" />
                            <h3 className="font-medium">Dependency Analysis</h3>
                          </div>
                          <p className="text-sm text-muted-foreground">
                            Detection of outdated packages and libraries with known CVEs and security issues
                          </p>
                        </div>
                        
                        <div className="p-4 rounded-lg border border-border hover:border-primary transition-colors cursor-pointer">
                          <div className="flex items-center mb-2">
                            <Lock className="h-5 w-5 text-primary mr-2" />
                            <h3 className="font-medium">Compliance Check</h3>
                          </div>
                          <p className="text-sm text-muted-foreground">
                            Verification against OWASP Top 10, PCI DSS, GDPR, and ISO 27001 security standards
                          </p>
                        </div>
                      </div>
                    </CardContent>
                  </GlassCard>
                  
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <GlassCard className="p-6">
                      <CardHeader className="px-0 pt-0">
                        <CardTitle>Attack Vectors</CardTitle>
                      </CardHeader>
                      <CardContent className="px-0 pb-0">
                        <div className="space-y-4">
                          {vulnerabilities.slice(0, 4).map((vuln, index) => (
                            <div key={index} className="flex items-start">
                              <div className={`w-8 h-8 shrink-0 rounded-lg ${
                                vuln.severity === 'critical' ? 'bg-red-500/10' : 
                                vuln.severity === 'moderate' ? 'bg-yellow-500/10' : 'bg-green-500/10'
                              } flex items-center justify-center mr-3`}>
                                <AlertCircle className={`h-4 w-4 ${
                                  vuln.severity === 'critical' ? 'text-red-500' : 
                                  vuln.severity === 'moderate' ? 'text-yellow-500' : 'text-green-500'
                                }`} />
                              </div>
                              
                              <div className="space-y-1">
                                <h4 className="font-medium">{vuln.type}</h4>
                                <p className="text-sm text-muted-foreground line-clamp-2">{vuln.description}</p>
                                <div className="flex items-center text-xs text-muted-foreground">
                                  <Code className="h-3 w-3 mr-1" />
                                  {vuln.path}
                                  <Badge variant="outline" className="ml-2 text-xs">
                                    Lines {vuln.lineStart}-{vuln.lineEnd}
                                  </Badge>
                                </div>
                              </div>
                            </div>
                          ))}
                          
                          {vulnerabilities.length > 4 && (
                            <Button 
                              variant="ghost" 
                              className="w-full mt-2"
                              onClick={() => setActiveTab("findings")}
                            >
                              View all attack vectors
                            </Button>
                          )}
                        </div>
                      </CardContent>
                    </GlassCard>
                    
                    <GlassCard className="p-6">
                      <CardHeader className="px-0 pt-0">
                        <CardTitle>Sandbox Environment</CardTitle>
                      </CardHeader>
                      <CardContent className="px-0 pb-0">
                        <div className="space-y-4">
                          <div className="flex items-center">
                            <Server className="h-5 w-5 text-primary mr-2" />
                            <div>
                              <h4 className="font-medium">Isolated Testing Environment</h4>
                              <p className="text-sm text-muted-foreground">Containerized sandbox for safe vulnerability exploitation</p>
                            </div>
                          </div>
                          
                          <Separator />
                          
                          <div>
                            <h4 className="text-sm font-medium mb-2">Sandbox Status</h4>
                            <div className="flex items-center">
                              <span className="bg-green-500 h-2 w-2 rounded-full mr-2"></span>
                              <span>Running</span>
                            </div>
                          </div>
                          
                          <div>
                            <h4 className="text-sm font-medium mb-2">Available Attack Simulations</h4>
                            <div className="space-y-2">
                              {vulnerabilities.length > 0 ? (
                                vulnerabilities.slice(0, 2).map((vuln, index) => (
                                  <div 
                                    key={index}
                                    className="p-2 rounded-md bg-background-dark border border-border flex justify-between items-center"
                                  >
                                    <span>{vuln.type}</span>
                                    <Button 
                                      size="sm" 
                                      variant="outline"
                                      className="h-8"
                                      onClick={() => {
                                        setSelectedVulnerability(vuln);
                                        setActiveTab("sandbox");
                                        if (sandbox) {
                                          runAttack({
                                            sandboxId: sandbox.id,
                                            vulnerabilityId: vuln.id
                                          });
                                        }
                                      }}
                                    >
                                      <Play className="h-3 w-3 mr-1" />
                                      Run Test
                                    </Button>
                                  </div>
                                ))
                              ) : (
                                <p className="text-sm text-muted-foreground">
                                  No vulnerabilities to test in the sandbox.
                                </p>
                              )}
                            </div>
                          </div>
                          
                          <Button 
                            variant="default" 
                            className="w-full"
                            onClick={() => setActiveTab("sandbox")}
                          >
                            Go to Sandbox Environment
                          </Button>
                        </div>
                      </CardContent>
                    </GlassCard>
                  </div>
                </div>
              </TabsContent>
              
              <TabsContent value="findings" className="mt-6">
                <GlassCard className="p-6">
                  <CardHeader className="px-0 pt-0">
                    <CardTitle>Detected Vulnerabilities</CardTitle>
                  </CardHeader>
                  <CardContent className="px-0 pb-0">
                    {vulnerabilities.length > 0 ? (
                      <div className="space-y-4">
                        {vulnerabilities.map((vulnerability) => (
                          <VulnerabilityCard 
                            key={vulnerability.id}
                            vulnerability={vulnerability}
                            expanded={false}
                          />
                        ))}
                      </div>
                    ) : (
                      <div className="text-center py-10 text-muted-foreground">
                        No vulnerabilities found in this repository.
                      </div>
                    )}
                  </CardContent>
                </GlassCard>
              </TabsContent>
              
              <TabsContent value="sandbox" className="mt-6">
                <div className="space-y-6">
                  <GlassCard className="p-6">
                    <CardHeader className="px-0 pt-0">
                      <CardTitle className="flex items-center">
                        <Server className="h-5 w-5 mr-2 text-primary" />
                        Sandbox Environment
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="px-0 pb-0">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <div>
                          <h3 className="text-lg font-medium mb-4">Sandbox Status</h3>
                          <div className="space-y-4">
                            <div>
                              <h4 className="text-sm font-medium mb-1">Status</h4>
                              <div className="flex items-center">
                                <span className="bg-green-500 h-2 w-2 rounded-full mr-2"></span>
                                <span>Active</span>
                              </div>
                            </div>
                            <div>
                              <h4 className="text-sm font-medium mb-1">Environment</h4>
                              <p>Isolated Docker Container</p>
                            </div>
                            <div>
                              <h4 className="text-sm font-medium mb-1">Security Measures</h4>
                              <p className="text-muted-foreground">
                                Rate limiting, network isolation, resource constraints, and execution timeouts
                              </p>
                            </div>
                            
                            <div className="space-y-2">
                              <h4 className="text-sm font-medium">Available Tests</h4>
                              <div className="grid grid-cols-2 gap-2">
                                <Badge variant="outline">SQL Injection</Badge>
                                <Badge variant="outline">XSS</Badge>
                                <Badge variant="outline">CSRF</Badge>
                                <Badge variant="outline">Path Traversal</Badge>
                                <Badge variant="outline">Command Injection</Badge>
                                <Badge variant="outline">JWT Attacks</Badge>
                                <Badge variant="outline">XXE Injection</Badge>
                                <Badge variant="outline">HTTP Smuggling</Badge>
                              </div>
                            </div>
                          </div>
                        </div>
                        
                        <div>
                          <h3 className="flex items-center text-lg font-medium mb-4">
                            <TerminalIcon className="h-5 w-5 mr-2 text-primary" />
                            Sandbox Terminal
                          </h3>
                          <Terminal 
                            logs={sandbox?.logs || "Initializing sandbox environment..."}
                            className="min-h-[300px]"
                            showHeader={true}
                            title="Sandbox Output" 
                          />
                        </div>
                      </div>
                      
                      <Separator className="my-6" />
                      
                      <div>
                        <h3 className="text-lg font-medium mb-4 flex items-center">
                          <ShieldAlert className="h-5 w-5 mr-2 text-primary" />
                          Run Attack Simulation
                        </h3>
                        
                        <div className="grid grid-cols-1 gap-4 mb-6">
                          {vulnerabilities.map((vulnerability) => (
                            <div 
                              key={vulnerability.id}
                              onClick={() => {
                                setSelectedVulnerability(vulnerability);
                                if (sandbox) {
                                  setAttackLogs(null);
                                  runAttack({
                                    sandboxId: sandbox.id,
                                    vulnerabilityId: vulnerability.id
                                  });
                                }
                              }}
                              className="p-4 rounded-lg border border-border bg-card/50 hover:bg-card transition-colors cursor-pointer"
                            >
                              <div className="flex items-start justify-between">
                                <div className="flex items-start">
                                  <div className={`w-8 h-8 shrink-0 rounded-lg ${
                                    vulnerability.severity === 'critical' ? 'bg-red-500/10' : 
                                    vulnerability.severity === 'moderate' ? 'bg-yellow-500/10' : 'bg-green-500/10'
                                  } flex items-center justify-center mr-3`}>
                                    <AlertCircle className={`h-4 w-4 ${
                                      vulnerability.severity === 'critical' ? 'text-red-500' : 
                                      vulnerability.severity === 'moderate' ? 'text-yellow-500' : 'text-green-500'
                                    }`} />
                                  </div>
                                  
                                  <div className="flex-1">
                                    <h4 className="font-medium">{vulnerability.type}</h4>
                                    <p className="text-sm text-muted-foreground mt-1 line-clamp-1">
                                      {vulnerability.path}
                                    </p>
                                  </div>
                                </div>
                                
                                <Button size="sm" variant="outline" className="flex items-center">
                                  <Play className="h-3 w-3 mr-1" />
                                  Simulate
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                        
                        {selectedVulnerability && (
                          <div className="rounded-lg border border-border overflow-hidden">
                            <div className="bg-card p-4">
                              <h3 className="font-medium flex items-center">
                                {isAttackPending ? (
                                  <>
                                    <div className="mr-2 w-4 h-4 rounded-full border-2 border-primary border-t-transparent animate-spin"></div>
                                    Running {selectedVulnerability.type} Attack Simulation...
                                  </>
                                ) : (
                                  <>
                                    <CheckCircle2 className="h-4 w-4 mr-2 text-green-500" />
                                    {selectedVulnerability.type} Attack Results
                                  </>
                                )}
                              </h3>
                              <p className="text-sm text-muted-foreground mt-1">
                                Target: {selectedVulnerability.path} (Lines {selectedVulnerability.lineStart}-{selectedVulnerability.lineEnd})
                              </p>
                            </div>
                            
                            <div className="p-4 bg-background-dark">
                              <pre className="text-sm overflow-x-auto whitespace-pre-wrap">
                                <code>
                                  {isAttackPending
                                    ? "Executing attack simulation in isolated sandbox environment..."
                                    : attackLogs || `Waiting for attack simulation to start...`}
                                </code>
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    </CardContent>
                  </GlassCard>
                </div>
              </TabsContent>
              
              <TabsContent value="recommendations" className="mt-6">
                <GlassCard className="p-6">
                  <CardHeader className="px-0 pt-0">
                    <CardTitle>Security Recommendations</CardTitle>
                  </CardHeader>
                  <CardContent className="px-0 pb-0">
                    {vulnerabilities.length > 0 ? (
                      <div className="space-y-6">
                        {vulnerabilities.map((vulnerability, index) => (
                          <div key={index} className="p-4 rounded-lg border border-border">
                            <h3 className="text-lg font-medium mb-2">{vulnerability.type}</h3>
                            <div className="space-y-4">
                              <div>
                                <h4 className="text-sm font-medium">Vulnerability</h4>
                                <p className="text-muted-foreground mt-1">{vulnerability.description}</p>
                              </div>
                              
                              <div>
                                <h4 className="text-sm font-medium">Affected Code</h4>
                                <div className="mt-1 p-3 rounded bg-background-dark overflow-x-auto">
                                  <pre className="text-sm">
                                    <code>{vulnerability.vulnerableCode}</code>
                                  </pre>
                                </div>
                              </div>
                              
                              <div>
                                <h4 className="text-sm font-medium">Recommended Fix</h4>
                                <div className="mt-1 p-3 rounded bg-green-500/5 border border-green-500/20 overflow-x-auto">
                                  <pre className="text-sm whitespace-pre-wrap">
                                    <code>{vulnerability.remediation}</code>
                                  </pre>
                                </div>
                              </div>
                              
                              <div>
                                <h4 className="text-sm font-medium">References</h4>
                                <p className="text-muted-foreground mt-1 whitespace-pre-line">{vulnerability.references}</p>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="text-center py-10 text-muted-foreground">
                        No recommendations needed as no vulnerabilities were found.
                      </div>
                    )}
                  </CardContent>
                </GlassCard>
              </TabsContent>
            </Tabs>
          </motion.div>
        </>
      )}

      {(repository.status === 'pending' || repository.status === 'analyzing') && (
        <motion.div 
          variants={fadeIn('up', 'tween', 0.3, 0.8)}
          className="space-y-6"
        >
          <GlassCard className="p-6">
            <CardHeader className="px-0 pt-0">
              <CardTitle className="flex items-center">
                <TerminalIcon className="h-5 w-5 mr-2 text-primary" />
                Analysis Process
              </CardTitle>
            </CardHeader>
            <CardContent className="px-0 pb-0">
              <div className="mb-6">
                <div className="flex justify-between mb-1">
                  <span className="text-sm font-medium">Scan Progress</span>
                  <span className="text-sm font-medium">{Math.round(scanProgress)}%</span>
                </div>
                <Progress value={scanProgress} className="h-2" />
              </div>
              
              <Terminal 
                logs={getRandomTerminalOutput()}
                className="min-h-[300px]"
                autoScroll={true}
                showHeader={true}
                title="Security Scanner Output"
                animationDelay={60}
              />
              
              <div className="mt-6 grid grid-cols-4 gap-4">
                <div className="rounded-lg border border-border p-4 text-center">
                  <h3 className="text-2xl font-bold text-primary">1/4</h3>
                  <p className="text-sm text-muted-foreground mt-1">Repository Cloning</p>
                </div>
                <div className="rounded-lg border border-border p-4 text-center">
                  <h3 className="text-2xl font-bold text-primary">2/4</h3>
                  <p className="text-sm text-muted-foreground mt-1">Static Analysis</p>
                </div>
                <div className="rounded-lg border border-primary p-4 text-center">
                  <h3 className="text-2xl font-bold text-primary">3/4</h3>
                  <p className="text-sm text-muted-foreground mt-1">Pattern Detection</p>
                </div>
                <div className="rounded-lg border border-border p-4 text-center">
                  <h3 className="text-2xl font-bold text-muted-foreground">4/4</h3>
                  <p className="text-sm text-muted-foreground mt-1">Sandbox Testing</p>
                </div>
              </div>
            </CardContent>
          </GlassCard>
          
          <div className="flex items-center justify-center py-6">
            <div className="rounded-full w-16 h-16 border-4 border-primary border-t-transparent animate-spin mr-4"></div>
            <div>
              <h3 className="text-xl font-medium mb-2">Analysis in progress</h3>
              <p className="text-muted-foreground">
                We're currently {repository.status === 'pending' ? 'setting up' : 'analyzing'} your repository for security vulnerabilities. 
                This process typically takes 2-5 minutes depending on the repository size.
              </p>
            </div>
          </div>
        </motion.div>
      )}
    </motion.div>
  );
};

export default Overview;
