import React from "react";
import { motion } from "framer-motion";
import { Repository, Vulnerability } from "@/lib/types";
import { GlassCard } from "@/components/ui/glass-card";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import { CodeDisplay } from "@/components/ui/code-display";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { AlertCircle } from "lucide-react";

interface CodeAnalysisProps {
  repository: Repository;
  vulnerabilities?: Vulnerability[];
}

const CodeAnalysis: React.FC<CodeAnalysisProps> = ({ repository, vulnerabilities = [] }) => {
  // Group vulnerabilities by file path
  const vulnerabilitiesByFile = React.useMemo(() => {
    const grouped: Record<string, Vulnerability[]> = {};
    
    vulnerabilities.forEach(vuln => {
      if (!grouped[vuln.path]) {
        grouped[vuln.path] = [];
      }
      grouped[vuln.path].push(vuln);
    });
    
    return grouped;
  }, [vulnerabilities]);
  
  // Get all unique file paths
  const filePaths = Object.keys(vulnerabilitiesByFile);
  
  if (repository.status !== 'complete') {
    return (
      <div className="space-y-6">
        <h1 className="text-3xl font-bold mb-2">Code Analysis</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        <Alert className="bg-yellow-500/10 border-yellow-500/20">
          <AlertCircle className="h-4 w-4 text-yellow-500" />
          <AlertTitle>Analysis not complete</AlertTitle>
          <AlertDescription>
            The code analysis will be available once the repository analysis is complete.
          </AlertDescription>
        </Alert>
      </div>
    );
  }
  
  if (vulnerabilities.length === 0) {
    return (
      <div className="space-y-6">
        <h1 className="text-3xl font-bold mb-2">Code Analysis</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        <GlassCard className="p-6">
          <div className="text-center py-12">
            <div className="bg-green-500/10 rounded-full w-16 h-16 flex items-center justify-center mx-auto mb-4">
              <svg className="h-8 w-8 text-green-500" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
              </svg>
            </div>
            <h3 className="text-xl font-medium mb-2">No vulnerabilities detected</h3>
            <p className="text-muted-foreground max-w-md mx-auto">
              Great job! We didn't find any security vulnerabilities in your repository. Your code appears to be following security best practices.
            </p>
          </div>
        </GlassCard>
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
        <h1 className="text-3xl font-bold mb-2">Code Analysis</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
      </motion.div>
      
      <motion.div variants={fadeIn('up', 'tween', 0.3, 0.8)}>
        <GlassCard className="p-6">
          <CardHeader className="px-0 pt-0">
            <CardTitle>Vulnerable Files</CardTitle>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            <Tabs defaultValue={filePaths[0]} className="w-full">
              <TabsList className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-4 h-auto mb-6">
                {filePaths.map(path => (
                  <TabsTrigger key={path} value={path} className="whitespace-nowrap text-ellipsis overflow-hidden">
                    {path.split('/').pop()}
                  </TabsTrigger>
                ))}
              </TabsList>
              
              {filePaths.map(path => (
                <TabsContent key={path} value={path} className="space-y-6">
                  <div className="bg-muted rounded-lg p-4">
                    <h3 className="text-lg font-medium mb-2">File: {path}</h3>
                    <p className="text-muted-foreground text-sm mb-4">
                      This file contains {vulnerabilitiesByFile[path].length} vulnerability {vulnerabilitiesByFile[path].length === 1 ? 'issue' : 'issues'}.
                    </p>
                    
                    {vulnerabilitiesByFile[path].map((vuln, index) => (
                      <div key={vuln.id} className={`${index > 0 ? 'border-t border-border pt-4 mt-4' : ''}`}>
                        <h4 className="flex items-center mb-2">
                          <span className={`inline-block w-3 h-3 rounded-full mr-2 ${
                            vuln.severity === 'critical' ? 'bg-destructive' : 
                            vuln.severity === 'moderate' ? 'bg-yellow-500' : 'bg-green-500'
                          }`}></span>
                          <span className="font-medium">{vuln.type}</span>
                          <span className={`ml-2 text-xs px-2 py-0.5 rounded-full ${
                            vuln.severity === 'critical' ? 'bg-destructive/10 text-destructive' : 
                            vuln.severity === 'moderate' ? 'bg-yellow-500/10 text-yellow-500' : 'bg-green-500/10 text-green-500'
                          }`}>
                            {vuln.severity}
                          </span>
                        </h4>
                        
                        <div className="space-y-4">
                          <CodeDisplay
                            code={vuln.vulnerableCode}
                            filename={path}
                            lineStart={vuln.lineStart}
                            lineEnd={vuln.lineEnd}
                            highlightLines={Array.from({ length: vuln.lineEnd - vuln.lineStart + 1 }, (_, i) => vuln.lineStart + i)}
                            className="mb-4"
                          />
                          
                          <div>
                            <h5 className="text-sm font-medium mb-1">Issue Description</h5>
                            <p className="text-sm text-muted-foreground">{vuln.description}</p>
                          </div>
                          
                          <div>
                            <h5 className="text-sm font-medium mb-1">Recommended Fix</h5>
                            <CodeDisplay
                              code={vuln.remediation}
                              filename="Secure Implementation"
                              lineStart={vuln.lineStart}
                              language="javascript"
                              className="mb-2"
                            />
                            <div className="flex justify-end">
                              <button className="text-xs text-primary hover:underline">
                                Copy to clipboard
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </TabsContent>
              ))}
            </Tabs>
          </CardContent>
        </GlassCard>
      </motion.div>
      
      <motion.div variants={fadeIn('up', 'tween', 0.4, 0.8)}>
        <GlassCard className="p-6">
          <CardHeader className="px-0 pt-0">
            <CardTitle>Vulnerability Summary</CardTitle>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            <div className="space-y-4">
              <p className="text-muted-foreground">
                We detected <strong className="text-foreground">{vulnerabilities.length}</strong> vulnerabilities across <strong className="text-foreground">{filePaths.length}</strong> files in your repository.
              </p>
              
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="bg-destructive/10 rounded-lg p-4">
                  <div className="flex justify-between items-center mb-2">
                    <h4 className="font-medium">Critical</h4>
                    <span className="text-xl font-bold text-destructive">
                      {vulnerabilities.filter(v => v.severity === 'critical').length}
                    </span>
                  </div>
                  <p className="text-sm text-muted-foreground">
                    Critical vulnerabilities require immediate attention
                  </p>
                </div>
                
                <div className="bg-yellow-500/10 rounded-lg p-4">
                  <div className="flex justify-between items-center mb-2">
                    <h4 className="font-medium">Moderate</h4>
                    <span className="text-xl font-bold text-yellow-500">
                      {vulnerabilities.filter(v => v.severity === 'moderate').length}
                    </span>
                  </div>
                  <p className="text-sm text-muted-foreground">
                    Moderate vulnerabilities should be addressed soon
                  </p>
                </div>
                
                <div className="bg-green-500/10 rounded-lg p-4">
                  <div className="flex justify-between items-center mb-2">
                    <h4 className="font-medium">Low</h4>
                    <span className="text-xl font-bold text-green-500">
                      {vulnerabilities.filter(v => v.severity === 'low').length}
                    </span>
                  </div>
                  <p className="text-sm text-muted-foreground">
                    Low severity issues to fix when possible
                  </p>
                </div>
              </div>
            </div>
          </CardContent>
        </GlassCard>
      </motion.div>
    </motion.div>
  );
};

export default CodeAnalysis;
