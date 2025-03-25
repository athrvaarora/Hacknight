import React, { useState } from 'react';
import { useParams, useLocation } from 'wouter';
import { useQuery } from '@tanstack/react-query';
import SideNav from '@/components/dashboard/SideNav';
import Overview from '@/components/dashboard/Overview';
import CodeAnalysis from '@/components/dashboard/CodeAnalysis';
import Sandbox from '@/components/dashboard/Sandbox';
import Vulnerabilities from '@/components/dashboard/Vulnerabilities';
import RepositoryForm from '@/components/dashboard/RepositoryForm';
import { fetchRepository, fetchVulnerabilities, fetchSandboxDeployment } from '@/lib/api';

type DashboardTab = 'overview' | 'codeAnalysis' | 'sandbox' | 'vulnerabilities';

const Dashboard: React.FC = () => {
  const params = useParams<{ id?: string }>();
  const repositoryId = params.id ? parseInt(params.id) : undefined;
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');

  // Fetch repository data if ID is provided
  const { data: repository, isLoading: isRepoLoading } = useQuery({
    queryKey: ['/api/repositories', repositoryId],
    queryFn: () => fetchRepository(repositoryId!),
    enabled: !!repositoryId,
    refetchInterval: (data) => data?.status === 'analyzing' ? 2000 : false,
  });

  // Fetch vulnerabilities
  const { data: vulnerabilities, isLoading: isVulnLoading } = useQuery({
    queryKey: ['/api/repositories', repositoryId, 'vulnerabilities'],
    queryFn: () => fetchVulnerabilities(repositoryId!),
    enabled: !!repositoryId,
    refetchInterval: 2000, // Regular refresh interval for new vulnerabilities
  });

  // Fetch sandbox deployment
  const { data: sandbox, isLoading: isSandboxLoading } = useQuery({
    queryKey: ['/api/repositories', repositoryId, 'sandbox'],
    queryFn: () => fetchSandboxDeployment(repositoryId!),
    enabled: !!repositoryId && repository?.status === 'complete'
  });

  const renderContent = () => {
    // If no repository is selected, show the repository form
    if (!repositoryId) {
      return <RepositoryForm />;
    }

    if (isRepoLoading) {
      return (
        <div className="flex items-center justify-center h-[80vh]">
          <div className="animate-spin w-8 h-8 border-4 border-primary border-t-transparent rounded-full"></div>
          <span className="ml-2 text-muted-foreground">Loading repository data...</span>
        </div>
      );
    }

    switch (activeTab) {
      case 'overview':
        return <Overview repository={repository!} vulnerabilities={vulnerabilities} />;
      case 'codeAnalysis':
        return <CodeAnalysis repository={repository!} vulnerabilities={vulnerabilities} />;
      case 'sandbox':
        return <Sandbox repository={repository!} sandbox={sandbox} vulnerabilities={vulnerabilities} />;
      case 'vulnerabilities':
        return <Vulnerabilities repository={repository!} vulnerabilities={vulnerabilities} />;
      default:
        return <Overview repository={repository!} vulnerabilities={vulnerabilities} />;
    }
  };

  return (
    <div className="min-h-screen bg-background flex">
      <SideNav activeTab={activeTab} setActiveTab={setActiveTab} repository={repository} />
      <div className="flex-1 p-6 overflow-y-auto">
        <div className="max-w-7xl mx-auto">
          {renderContent()}
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
