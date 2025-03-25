import React from "react";
import { Link, useLocation } from "wouter";
import { 
  ShieldCheck, 
  BarChart, 
  Code, 
  Package, 
  AlertTriangle, 
  FileText,
  Home,
  LogOut
} from "lucide-react";
import type { Repository } from "@/lib/types";

interface SideNavProps {
  activeTab: 'overview' | 'codeAnalysis' | 'sandbox' | 'vulnerabilities';
  setActiveTab: (tab: 'overview' | 'codeAnalysis' | 'sandbox' | 'vulnerabilities') => void;
  repository?: Repository;
}

const SideNav: React.FC<SideNavProps> = ({ activeTab, setActiveTab, repository }) => {
  const [location, setLocation] = useLocation();
  
  return (
    <div className="w-64 bg-background-dark border-r border-white/10 h-screen sticky top-0 overflow-y-auto">
      <div className="p-4">
        <div className="flex items-center space-x-3 mb-8 py-2">
          <ShieldCheck className="h-8 w-8 text-primary" />
          <span className="text-lg font-heading font-semibold">SecureScout</span>
        </div>
        
        <div className="mb-6">
          <Link href="/">
            <a className="flex items-center space-x-2 text-sm text-muted-foreground hover:text-foreground p-2 rounded transition-colors">
              <Home className="h-4 w-4" />
              <span>Back to Home</span>
            </a>
          </Link>
        </div>
        
        {repository && (
          <>
            <div className="mb-4">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted-foreground mb-2">Repository</h3>
              <div className="px-2 py-3 bg-background/30 rounded-lg">
                <div className="flex items-center space-x-2">
                  <div className="w-8 h-8 bg-primary/10 rounded-md flex items-center justify-center">
                    <Code className="h-4 w-4 text-primary" />
                  </div>
                  <div className="overflow-hidden">
                    <p className="text-sm font-medium truncate">{repository?.name}</p>
                    <p className="text-xs text-muted-foreground truncate">{repository?.owner}</p>
                  </div>
                </div>
                <div className="mt-2 flex items-center">
                  <span className={`text-xs px-2 py-1 rounded-full ${
                    repository.status === 'complete' 
                      ? 'bg-green-500/10 text-green-500' 
                      : repository.status === 'analyzing' 
                        ? 'bg-yellow-500/10 text-yellow-500'
                        : repository.status === 'failed'
                          ? 'bg-red-500/10 text-red-500'
                          : 'bg-blue-500/10 text-blue-500'
                  }`}>
                    {repository.status.charAt(0).toUpperCase() + repository.status.slice(1)}
                  </span>
                </div>
              </div>
            </div>
            
            <div className="mb-8">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted-foreground mb-2">Analysis</h3>
              <nav className="space-y-1">
                <NavItem
                  icon={<BarChart className="h-5 w-5" />}
                  label="Overview"
                  isActive={activeTab === 'overview'}
                  onClick={() => setActiveTab('overview')}
                />
                <NavItem
                  icon={<Code className="h-5 w-5" />}
                  label="Code Analysis"
                  isActive={activeTab === 'codeAnalysis'}
                  onClick={() => setActiveTab('codeAnalysis')}
                />
                <NavItem
                  icon={<Package className="h-5 w-5" />}
                  label="Sandbox"
                  isActive={activeTab === 'sandbox'}
                  onClick={() => setActiveTab('sandbox')}
                />
                <NavItem
                  icon={<AlertTriangle className="h-5 w-5" />}
                  label="Vulnerabilities"
                  isActive={activeTab === 'vulnerabilities'}
                  onClick={() => setActiveTab('vulnerabilities')}
                />
              </nav>
            </div>
          </>
        )}
        
        <div className="pt-4 mt-8 border-t border-white/10">
          <Link href="/dashboard">
            <a className="flex items-center space-x-2 text-sm text-muted-foreground hover:text-foreground p-2 rounded transition-colors">
              <LogOut className="h-4 w-4" />
              <span>New Analysis</span>
            </a>
          </Link>
        </div>
      </div>
    </div>
  );
};

interface NavItemProps {
  icon: React.ReactNode;
  label: string;
  isActive: boolean;
  onClick: () => void;
}

const NavItem: React.FC<NavItemProps> = ({ 
  icon, 
  label, 
  isActive, 
  onClick 
}) => {
  return (
    <button 
      className={`flex items-center space-x-3 w-full p-2 rounded-lg text-sm transition-colors ${
        isActive 
          ? 'bg-primary/10 text-primary' 
          : 'text-muted-foreground hover:bg-white/5'
      }`}
      onClick={onClick}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
};

export default SideNav;
