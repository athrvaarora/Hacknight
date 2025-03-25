import React from "react";
import { motion } from "framer-motion";
import { Repository, SandboxDeployment } from "@/lib/types";
import { GlassCard } from "@/components/ui/glass-card";
import { Terminal } from "@/components/ui/terminal";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import { AlertCircle, Terminal as TerminalIcon, Globe, Server, RefreshCw } from "lucide-react";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";

interface SandboxProps {
  repository: Repository;
  sandbox?: SandboxDeployment;
}

const Sandbox: React.FC<SandboxProps> = ({ repository, sandbox }) => {
  // Mock URL for the sandbox app 
  const sandboxAppUrl = `https://sandbox-${repository.id}.securescout.app`;
  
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
                <div className="bg-background-dark rounded-lg border border-border p-2 h-[400px] flex items-center justify-center">
                  <div className="text-center">
                    <div className="bg-primary/10 rounded-full w-16 h-16 flex items-center justify-center mx-auto mb-4">
                      <Globe className="h-8 w-8 text-primary" />
                    </div>
                    <h3 className="text-lg font-medium mb-2">Application Preview</h3>
                    <p className="text-muted-foreground max-w-md mx-auto mb-4">
                      Your application is running in our secure sandbox environment. 
                      Due to security measures, the preview is only available in an actual deployment.
                    </p>
                    <Button variant="outline" className="flex items-center mx-auto">
                      <Globe className="h-4 w-4 mr-2" />
                      Open in New Tab
                    </Button>
                  </div>
                </div>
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
