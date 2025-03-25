import React from "react";
import { motion } from "framer-motion";
import { useQuery } from "@tanstack/react-query";
import { fetchVulnerabilityStats } from "@/lib/api";
import { StatsCards } from "./StatsCards";
import { GlassCard } from "@/components/ui/glass-card";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { AlertCircle, CheckCircle2, Clock } from "lucide-react";
import { Repository, Vulnerability } from "@/lib/types";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import VulnerabilityCard from "./VulnerabilityCard";

interface OverviewProps {
  repository: Repository;
  vulnerabilities?: Vulnerability[];
}

const Overview: React.FC<OverviewProps> = ({ repository, vulnerabilities = [] }) => {
  // Get vulnerability statistics
  const { data: stats, isLoading: isStatsLoading } = useQuery({
    queryKey: ['/api/stats/vulnerabilities'],
    queryFn: fetchVulnerabilityStats,
    enabled: repository.status === 'complete'
  });

  // Repository status banner
  const renderStatusBanner = () => {
    if (repository.status === 'pending' || repository.status === 'analyzing') {
      return (
        <Alert className="mb-6 bg-yellow-500/10 border-yellow-500/20">
          <Clock className="h-4 w-4 text-yellow-500" />
          <AlertTitle>Analysis in progress</AlertTitle>
          <AlertDescription>
            Your repository is currently being {repository.status === 'pending' ? 'prepared' : 'analyzed'} for security vulnerabilities. This may take a few minutes.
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
    }
    return null;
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
            <StatsCards vulnerabilities={vulnerabilities} />
          </motion.div>

          <motion.div variants={fadeIn('up', 'tween', 0.4, 0.8)} className="grid grid-cols-1 lg:grid-cols-3 gap-6">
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
                        <button
                          onClick={() => document.getElementById('vulnerabilities-tab')?.click()}
                          className="text-primary hover:underline text-sm"
                        >
                          View all {vulnerabilities.length} vulnerabilities
                        </button>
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
          </motion.div>
        </>
      )}

      {(repository.status === 'pending' || repository.status === 'analyzing') && (
        <motion.div 
          variants={fadeIn('up', 'tween', 0.3, 0.8)}
          className="flex flex-col items-center justify-center py-16"
        >
          <div className="rounded-full w-16 h-16 border-4 border-primary border-t-transparent animate-spin mb-4"></div>
          <h3 className="text-xl font-medium mb-2">Analysis in progress</h3>
          <p className="text-muted-foreground text-center max-w-md">
            We're currently {repository.status === 'pending' ? 'setting up' : 'analyzing'} your repository for security vulnerabilities. 
            This process typically takes 2-5 minutes depending on the repository size.
          </p>
        </motion.div>
      )}
    </motion.div>
  );
};

export default Overview;
