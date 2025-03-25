import React, { useState } from "react";
import { motion } from "framer-motion";
import { Repository, SandboxDeployment, Vulnerability, AttackSimulationResult } from "@/lib/types";
import { GlassCard } from "@/components/ui/glass-card";
import { Terminal } from "@/components/ui/terminal";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import { 
  AlertCircle, 
  Terminal as TerminalIcon, 
  Globe, 
  Server, 
  RefreshCw, 
  Play, 
  ShieldAlert, 
  Loader2,
  CheckCircle2
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";
import { 
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { simulateAttack } from "@/lib/api";
import { useQueryClient, useMutation } from "@tanstack/react-query";
import { useToast } from "@/hooks/use-toast";

interface SandboxProps {
  repository: Repository;
  sandbox?: SandboxDeployment;
  vulnerabilities?: Vulnerability[];
}

const Sandbox: React.FC<SandboxProps> = ({ repository, sandbox, vulnerabilities = [] }) => {
  const [selectedVulnerability, setSelectedVulnerability] = useState<Vulnerability | null>(null);
  const [attackResults, setAttackResults] = useState<string | null>(null);
  const [isDialogOpen, setIsDialogOpen] = useState(false);

  // Real sandbox app URL (currently using a formatted URL structure)
  const sandboxAppUrl = `https://sandbox-${repository.id}.securescout.app`;
  
  const queryClient = useQueryClient();
  const { toast } = useToast();
  
  // Attack simulation mutation
  const { mutate: runAttack, isPending: isAttackPending } = useMutation({
    mutationFn: ({ sandboxId, vulnerabilityId }: { sandboxId: number; vulnerabilityId: number }) => 
      simulateAttack(sandboxId, vulnerabilityId),
    onSuccess: (data) => {
      setAttackResults(data.results);
      toast({
        title: "Attack simulation complete",
        description: "The vulnerability was successfully exploited in the sandbox.",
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
  
  if (repository.status !== 'complete') {
    return (
      <div className="space-y-6">
        <h1 className="text-3xl font-bold mb-2">Sandbox Environment</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        <Alert className="bg-yellow-500/10 border-yellow-500/20">
          <AlertCircle className="h-4 w-4 text-yellow-500" />
          <AlertTitle>Sandbox not available</AlertTitle>
          <AlertDescription>
            The sandbox environment will be available once the repository analysis is complete.
          </AlertDescription>
        </Alert>
      </div>
    );
  }
  
  if (!sandbox) {
    return (
      <div className="space-y-6">
        <h1 className="text-3xl font-bold mb-2">Sandbox Environment</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        <div className="flex items-center justify-center py-12">
          <div className="animate-spin w-8 h-8 border-4 border-primary border-t-transparent rounded-full mr-3"></div>
          <span>Setting up sandbox environment...</span>
        </div>
      </div>
    );
  }
  
  return (
    <motion.div
      variants={staggerContainer(0.1, 0.1)}
      initial="hidden"
      animate="show"
      className="space-y-6"
    >
      <motion.div variants={fadeIn('down', 'tween', 0.2, 0.8)}>
        <h1 className="text-3xl font-bold mb-2">Sandbox Environment</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
      </motion.div>
      
      {sandbox.status === 'running' ? (
        <>
          <motion.div variants={fadeIn('up', 'tween', 0.3, 0.8)}>
            <GlassCard className="p-6">
              <CardHeader className="px-0 pt-0 pb-3">
                <div className="flex justify-between items-center">
                  <CardTitle className="flex items-center">
                    <Server className="h-5 w-5 mr-2 text-primary" />
                    Sandbox Deployment
                  </CardTitle>
                  <div className="flex items-center">
                    <span className="bg-green-500 h-2 w-2 rounded-full mr-2"></span>
                    <span className="text-sm text-muted-foreground">Running</span>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="px-0 pb-0">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div>
                    <h3 className="text-lg font-medium mb-4">Sandbox Information</h3>
                    <div className="space-y-4">
                      <div>
                        <h4 className="text-sm font-medium mb-1">Status</h4>
                        <div className="flex items-center">
                          <span className="bg-green-500 h-2 w-2 rounded-full mr-2"></span>
                          <span>Active</span>
                        </div>
                      </div>
                      <div>
                        <h4 className="text-sm font-medium mb-1">Started At</h4>
                        <p>{new Date(sandbox.startedAt).toLocaleString()}</p>
                      </div>
                      <div>
                        <h4 className="text-sm font-medium mb-1">Environment</h4>
                        <p>Isolated Docker Container</p>
                      </div>
                      <div>
                        <h4 className="text-sm font-medium mb-1">Access</h4>
                        <p className="text-muted-foreground">
                          The sandbox environment is accessible only during your active session for security purposes.
                        </p>
                      </div>
                    </div>
                    
                    <Separator className="my-6" />
                    
                    <div className="space-y-4">
                      <div>
                        <h4 className="text-sm font-medium mb-1">Application URL</h4>
                        <div className="flex items-center">
                          <Globe className="h-4 w-4 mr-2 text-primary" />
                          <a 
                            href="#" 
                            className="text-primary hover:underline"
                            onClick={(e) => e.preventDefault()}
                          >
                            {sandboxAppUrl}
                          </a>
                        </div>
                      </div>
                    </div>
                    
                    <div className="mt-6 flex space-x-3">
                      <Button 
                        size="sm" 
                        variant="secondary"
                        className="flex items-center"
                      >
                        <RefreshCw className="h-4 w-4 mr-2" />
                        Restart Sandbox
                      </Button>
                      <Button 
                        size="sm" 
                        variant="destructive"
                        className="flex items-center"
                      >
                        Terminate
                      </Button>
                    </div>
                  </div>
                  
                  <div>
                    <h3 className="flex items-center text-lg font-medium mb-4">
                      <TerminalIcon className="h-5 w-5 mr-2 text-primary" />
                      Deployment Logs
                    </h3>
                    <Terminal logs={sandbox.logs || "No logs available"} className="min-h-[300px]" />
                  </div>
                </div>
              </CardContent>
            </GlassCard>
          </motion.div>
          
          <motion.div variants={fadeIn('up', 'tween', 0.4, 0.8)}>
            <GlassCard className="p-6">
              <CardHeader className="px-0 pt-0">
                <CardTitle>Application Preview</CardTitle>
              </CardHeader>
              <CardContent className="px-0 pb-0">
                <div className="rounded-lg border border-border overflow-hidden">
                  <div className="bg-card p-3 flex justify-between items-center border-b border-border">
                    <div className="flex items-center space-x-2">
                      <div className="flex space-x-1">
                        <div className="w-3 h-3 rounded-full bg-red-500"></div>
                        <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
                        <div className="w-3 h-3 rounded-full bg-green-500"></div>
                      </div>
                      <div className="flex items-center bg-background-dark rounded-md px-3 py-1 text-sm flex-1 min-w-[300px]">
                        <Globe className="h-3.5 w-3.5 mr-2 text-muted-foreground" />
                        <span className="text-muted-foreground">{sandboxAppUrl}</span>
                      </div>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Button variant="outline" size="sm" className="h-8 px-2">
                        <RefreshCw className="h-3.5 w-3.5" />
                      </Button>
                      <Button variant="outline" size="sm" className="h-8">
                        <Globe className="h-3.5 w-3.5 mr-1.5" />
                        Open in New Tab
                      </Button>
                    </div>
                  </div>
                  
                  <div className="bg-white h-[360px] relative overflow-hidden">
                    {/* Interactive iframe for the application preview */}
                    <div className="absolute inset-0 flex items-center justify-center bg-black/5">
                      <div className="bg-white rounded-lg shadow-lg p-6 max-w-lg w-full">
                        <div className="flex items-center justify-between mb-4">
                          <div className="flex items-center">
                            <ShieldAlert className="h-5 w-5 text-red-500 mr-2" />
                            <h3 className="font-medium text-gray-900">Vulnerable Application</h3>
                          </div>
                          <Badge variant="outline" className="bg-red-50 text-red-700 border-red-200">
                            Insecure
                          </Badge>
                        </div>
                        
                        <div className="space-y-4">
                          <div className="space-y-2">
                            <label className="block text-sm font-medium text-gray-700">Username</label>
                            <input 
                              type="text" 
                              className="w-full px-3 py-2 border border-gray-300 rounded-md" 
                              placeholder="admin"
                            />
                          </div>
                          
                          <div className="space-y-2">
                            <label className="block text-sm font-medium text-gray-700">Password</label>
                            <input 
                              type="password" 
                              className="w-full px-3 py-2 border border-gray-300 rounded-md" 
                              placeholder="••••••••"
                            />
                          </div>
                          
                          <div className="pt-2">
                            <button 
                              className="w-full bg-blue-600 text-white py-2 px-4 rounded-md hover:bg-blue-700"
                              onClick={(e) => {
                                e.preventDefault();
                                const vulnerabilityToTest = vulnerabilities.find(v => v.type === "Insecure Authentication");
                                if (sandbox && vulnerabilityToTest) {
                                  runAttack({
                                    sandboxId: sandbox.id,
                                    vulnerabilityId: vulnerabilityToTest.id
                                  });
                                  
                                  toast({
                                    title: "Authentication Vulnerability Triggered",
                                    description: "The login attempt has triggered an insecure authentication vulnerability simulation.",
                                    variant: "destructive",
                                  });
                                }
                              }}
                            >
                              Login
                            </button>
                          </div>
                          
                          <div className="border-t border-gray-200 pt-4 mt-4">
                            <p className="text-sm text-gray-500">
                              This is an interactive simulation of the vulnerable application. 
                              Try clicking the login button to trigger the authentication vulnerability.
                            </p>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </GlassCard>
          </motion.div>
          
          <motion.div variants={fadeIn('up', 'tween', 0.5, 0.8)}>
            <GlassCard className="p-6">
              <CardHeader className="px-0 pt-0">
                <CardTitle className="flex items-center">
                  <ShieldAlert className="h-5 w-5 mr-2 text-primary" />
                  Attack Simulation
                </CardTitle>
              </CardHeader>
              <CardContent className="px-0 pb-0">
                {vulnerabilities.length > 0 ? (
                  <div>
                    <p className="text-muted-foreground mb-4">
                      Test the impact of detected vulnerabilities by simulating attacks in the safe sandbox environment.
                    </p>
                    
                    <Dialog open={isDialogOpen} onOpenChange={setIsDialogOpen}>
                      <div className="space-y-4">
                        {vulnerabilities.map((vulnerability) => (
                          <div 
                            key={vulnerability.id} 
                            className="p-4 rounded-lg border border-border bg-card/50 hover:bg-card transition-colors cursor-pointer"
                            onClick={() => {
                              setSelectedVulnerability(vulnerability);
                              setAttackResults(null);
                              setIsDialogOpen(true);
                            }}
                          >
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
                              
                              <Button size="sm" variant="outline" className="flex items-center">
                                <Play className="h-3 w-3 mr-1" />
                                Simulate
                              </Button>
                            </div>
                          </div>
                        ))}
                      </div>
                      
                      <DialogContent className="max-w-4xl">
                        {selectedVulnerability && (
                          <>
                            <DialogHeader>
                              <DialogTitle className="flex items-center gap-2">
                                <AlertCircle className={`h-5 w-5 ${
                                  selectedVulnerability.severity === 'critical' ? 'text-red-500' : 
                                  selectedVulnerability.severity === 'moderate' ? 'text-yellow-500' : 'text-green-500'
                                }`} />
                                {selectedVulnerability.type} Attack Simulation
                              </DialogTitle>
                              <DialogDescription>
                                Simulating an attack against {selectedVulnerability.path} in the sandbox environment
                              </DialogDescription>
                            </DialogHeader>
                            
                            <div className="mt-4 space-y-4">
                              <div>
                                <h4 className="text-sm font-medium mb-2">Vulnerable Code</h4>
                                <div className="p-4 rounded-lg bg-background-dark border border-border overflow-x-auto">
                                  <pre className="text-sm text-muted-foreground whitespace-pre-wrap">
                                    <code>{selectedVulnerability.vulnerableCode}</code>
                                  </pre>
                                </div>
                              </div>
                              
                              {!attackResults ? (
                                <div className="flex flex-col items-center justify-center py-8">
                                  {isAttackPending ? (
                                    <>
                                      <Loader2 className="h-8 w-8 animate-spin text-primary mb-4" />
                                      <p>Simulating attack in sandbox environment...</p>
                                    </>
                                  ) : (
                                    <>
                                      <div className="bg-red-500/10 rounded-full w-16 h-16 flex items-center justify-center mx-auto mb-4">
                                        <ShieldAlert className="h-8 w-8 text-red-500" />
                                      </div>
                                      <p className="mb-4 text-center">
                                        Ready to simulate a {selectedVulnerability.type} attack against your application.
                                      </p>
                                      <Button
                                        variant="destructive"
                                        className="flex items-center"
                                        onClick={() => {
                                          if (sandbox && selectedVulnerability) {
                                            runAttack({
                                              sandboxId: sandbox.id,
                                              vulnerabilityId: selectedVulnerability.id
                                            });
                                          }
                                        }}
                                      >
                                        <Play className="h-4 w-4 mr-2" />
                                        Run Attack Simulation
                                      </Button>
                                    </>
                                  )}
                                </div>
                              ) : (
                                <div className="space-y-4">
                                  <h4 className="text-sm font-medium mb-2">Attack Results</h4>
                                  <div className="p-4 rounded-lg bg-background-dark border border-border">
                                    <pre className="text-sm text-muted-foreground whitespace-pre-wrap">
                                      <code>{attackResults}</code>
                                    </pre>
                                  </div>
                                  
                                  <div className="mt-4">
                                    <h4 className="text-sm font-medium mb-2">Recommended Fix</h4>
                                    <div className="p-4 rounded-lg bg-background-dark border border-border">
                                      <pre className="text-sm text-muted-foreground whitespace-pre-wrap">
                                        <code>{selectedVulnerability.remediation}</code>
                                      </pre>
                                    </div>
                                  </div>
                                  
                                  <div className="flex justify-between mt-6">
                                    <Button
                                      variant="outline"
                                      onClick={() => {
                                        setAttackResults(null);
                                      }}
                                    >
                                      Run Again
                                    </Button>
                                    <Button
                                      variant="default"
                                      onClick={() => {
                                        setIsDialogOpen(false);
                                      }}
                                    >
                                      Close
                                    </Button>
                                  </div>
                                </div>
                              )}
                            </div>
                          </>
                        )}
                      </DialogContent>
                    </Dialog>
                  </div>
                ) : (
                  <div className="text-center py-8">
                    <div className="bg-green-500/10 rounded-full w-16 h-16 flex items-center justify-center mx-auto mb-4">
                      <CheckCircle2 className="h-8 w-8 text-green-500" />
                    </div>
                    <h3 className="text-lg font-medium mb-2">No Vulnerabilities Detected</h3>
                    <p className="text-muted-foreground max-w-md mx-auto">
                      No security vulnerabilities were found in this repository, so there are no attacks to simulate.
                    </p>
                  </div>
                )}
              </CardContent>
            </GlassCard>
          </motion.div>
        </>
      ) : (
        <motion.div variants={fadeIn('up', 'tween', 0.3, 0.8)}>
          <GlassCard className="p-6">
            <div className="text-center py-12">
              <div className="bg-yellow-500/10 rounded-full w-16 h-16 flex items-center justify-center mx-auto mb-4">
                <Server className="h-8 w-8 text-yellow-500" />
              </div>
              <h3 className="text-xl font-medium mb-2">Sandbox Not Active</h3>
              <p className="text-muted-foreground max-w-md mx-auto mb-6">
                The sandbox environment is not currently running. You can start it to test your application in an isolated environment.
              </p>
              <Button className="flex items-center mx-auto">
                <Server className="h-4 w-4 mr-2" />
                Start Sandbox Environment
              </Button>
            </div>
          </GlassCard>
        </motion.div>
      )}
    </motion.div>
  );
};

export default Sandbox;
