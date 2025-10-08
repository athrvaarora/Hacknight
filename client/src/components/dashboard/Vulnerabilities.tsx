import React, { useState } from "react";
import { motion } from "framer-motion";
import { Repository, Vulnerability } from "@/lib/types";
import { GlassCard } from "@/components/ui/glass-card";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { 
  AlertCircle, 
  Search, 
  Filter, 
  ChevronUp, 
  ChevronDown,
  CheckCircle2
} from "lucide-react";
import VulnerabilityCard from "./VulnerabilityCard";
import { updateVulnerabilityStatus } from "@/lib/api";
import { useQueryClient, useMutation } from "@tanstack/react-query";
import { useToast } from "@/hooks/use-toast";

interface VulnerabilitiesProps {
  repository: Repository;
  vulnerabilities?: Vulnerability[];
}

const Vulnerabilities: React.FC<VulnerabilitiesProps> = ({ repository, vulnerabilities = [] }) => {
  const [searchTerm, setSearchTerm] = useState("");
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [severityFilter, setSeverityFilter] = useState<string[]>([]);
  const [statusFilter, setStatusFilter] = useState<string[]>([]);
  const [expandedVulnerability, setExpandedVulnerability] = useState<number | null>(null);
  
  const queryClient = useQueryClient();
  const { toast } = useToast();
  
  // Update vulnerability status mutation
  const { mutate: updateStatus, isPending } = useMutation({
    mutationFn: ({ id, status }: { id: number; status: 'open' | 'in-progress' | 'fixed' }) => 
      updateVulnerabilityStatus(id, status),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/repositories', repository.id, 'vulnerabilities'] });
      toast({
        title: "Status updated",
        description: "The vulnerability status has been updated successfully.",
        variant: "default",
      });
    },
    onError: (error) => {
      toast({
        title: "Error",
        description: "Failed to update vulnerability status. Please try again.",
        variant: "destructive",
      });
    }
  });
  
  // Filter vulnerabilities based on search term, severity, and status
  const filteredVulnerabilities = React.useMemo(() => {
    let filtered = [...vulnerabilities];
    
    // Apply search filter
    if (searchTerm) {
      const term = searchTerm.toLowerCase();
      filtered = filtered.filter(
        v => v.type.toLowerCase().includes(term) || 
             v.path.toLowerCase().includes(term) || 
             v.description.toLowerCase().includes(term)
      );
    }
    
    // Apply severity filter
    if (severityFilter.length > 0) {
      filtered = filtered.filter(v => severityFilter.includes(v.severity));
    }
    
    // Apply status filter
    if (statusFilter.length > 0) {
      filtered = filtered.filter(v => statusFilter.includes(v.status));
    }
    
    // Apply sorting
    filtered.sort((a, b) => {
      // Define severity order: critical > moderate > low
      const severityOrder = { critical: 3, moderate: 2, low: 1 };
      const severityA = severityOrder[a.severity as keyof typeof severityOrder];
      const severityB = severityOrder[b.severity as keyof typeof severityOrder];
      
      if (sortOrder === 'desc') {
        return severityB - severityA;
      } else {
        return severityA - severityB;
      }
    });
    
    return filtered;
  }, [vulnerabilities, searchTerm, severityFilter, statusFilter, sortOrder]);
  
  // Toggle severity filter
  const toggleSeverityFilter = (severity: string) => {
    if (severityFilter.includes(severity)) {
      setSeverityFilter(severityFilter.filter(s => s !== severity));
    } else {
      setSeverityFilter([...severityFilter, severity]);
    }
  };
  
  // Toggle status filter
  const toggleStatusFilter = (status: string) => {
    if (statusFilter.includes(status)) {
      setStatusFilter(statusFilter.filter(s => s !== status));
    } else {
      setStatusFilter([...statusFilter, status]);
    }
  };
  
  // Toggle sort order
  const toggleSortOrder = () => {
    setSortOrder(sortOrder === 'desc' ? 'asc' : 'desc');
  };
  
  // Show "no vulnerabilities" only if analysis is complete AND no vulnerabilities found
  if (repository.status === 'complete' && vulnerabilities.length === 0) {
    return (
      <div className="space-y-6">
        <h1 className="text-3xl font-bold mb-2">Vulnerabilities</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        <GlassCard className="p-6">
          <div className="text-center py-12">
            <div className="bg-green-500/10 rounded-full w-16 h-16 flex items-center justify-center mx-auto mb-4">
              <CheckCircle2 className="h-8 w-8 text-green-500" />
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
  
  // Show "analyzing" message only if no vulnerabilities found yet
  if (repository.status === 'analyzing' && vulnerabilities.length === 0) {
    return (
      <div className="space-y-6">
        <h1 className="text-3xl font-bold mb-2">Vulnerabilities</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        <Alert className="bg-blue-500/10 border-blue-500/20">
          <AlertCircle className="h-4 w-4 text-blue-500 animate-pulse" />
          <AlertTitle>Analysis in progress</AlertTitle>
          <AlertDescription>
            Scanning repository files for security vulnerabilities. Results will appear here as they're discovered.
          </AlertDescription>
        </Alert>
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
        <h1 className="text-3xl font-bold mb-2">Vulnerabilities</h1>
        <p className="text-muted-foreground mb-6">
          Repository: <span className="text-primary font-medium">{repository.owner}/{repository.name}</span>
        </p>
        
        {/* Show real-time analysis banner when still analyzing */}
        {repository.status === 'analyzing' && (
          <Alert className="bg-blue-500/10 border-blue-500/20 mb-4">
            <AlertCircle className="h-4 w-4 text-blue-500 animate-pulse" />
            <AlertTitle>🔍 Analysis in progress</AlertTitle>
            <AlertDescription>
              Vulnerabilities are appearing in real-time as files are analyzed. 
              {vulnerabilities.length > 0 && ` Found ${vulnerabilities.length} so far...`}
            </AlertDescription>
          </Alert>
        )}
      </motion.div>
      
      <motion.div variants={fadeIn('up', 'tween', 0.3, 0.8)}>
        <GlassCard className="p-6">
          <CardHeader className="px-0 pt-0">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <CardTitle>Detected Vulnerabilities</CardTitle>
              
              <div className="relative flex-1 sm:max-w-xs">
                <Search className="absolute left-2 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search vulnerabilities..."
                  className="pl-8"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                />
              </div>
            </div>
          </CardHeader>
          
          <CardContent className="px-0 pb-0">
            <div className="flex flex-wrap gap-2 mb-4">
              <Button 
                variant={sortOrder === 'desc' ? "secondary" : "outline"} 
                size="sm"
                className="flex items-center"
                onClick={toggleSortOrder}
              >
                {sortOrder === 'desc' ? (
                  <>
                    <ChevronDown className="h-4 w-4 mr-1" />
                    Severity (High to Low)
                  </>
                ) : (
                  <>
                    <ChevronUp className="h-4 w-4 mr-1" />
                    Severity (Low to High)
                  </>
                )}
              </Button>
              
              <FilterButton 
                label="Critical" 
                active={severityFilter.includes('critical')}
                color="bg-red-500/10 text-red-500 border-red-500/20"
                activeColor="bg-red-500 text-white"
                onClick={() => toggleSeverityFilter('critical')}
              />
              
              <FilterButton 
                label="Moderate" 
                active={severityFilter.includes('moderate')}
                color="bg-yellow-500/10 text-yellow-500 border-yellow-500/20"
                activeColor="bg-yellow-500 text-white"
                onClick={() => toggleSeverityFilter('moderate')}
              />
              
              <FilterButton 
                label="Low" 
                active={severityFilter.includes('low')}
                color="bg-green-500/10 text-green-500 border-green-500/20"
                activeColor="bg-green-500 text-white"
                onClick={() => toggleSeverityFilter('low')}
              />
              
              <div className="ml-auto">
                <Button 
                  variant="ghost" 
                  size="sm"
                  className="flex items-center gap-1"
                >
                  <Filter className="h-4 w-4" />
                  Status
                </Button>
                
                <FilterButton 
                  label="Open" 
                  active={statusFilter.includes('open')}
                  color="bg-blue-500/10 text-blue-500 border-blue-500/20"
                  activeColor="bg-blue-500 text-white"
                  onClick={() => toggleStatusFilter('open')}
                />
                
                <FilterButton 
                  label="In Progress" 
                  active={statusFilter.includes('in-progress')}
                  color="bg-yellow-500/10 text-yellow-500 border-yellow-500/20"
                  activeColor="bg-yellow-500 text-white"
                  onClick={() => toggleStatusFilter('in-progress')}
                />
                
                <FilterButton 
                  label="Fixed" 
                  active={statusFilter.includes('fixed')}
                  color="bg-green-500/10 text-green-500 border-green-500/20"
                  activeColor="bg-green-500 text-white"
                  onClick={() => toggleStatusFilter('fixed')}
                />
              </div>
            </div>
            
            {filteredVulnerabilities.length === 0 ? (
              <div className="text-center py-10 text-muted-foreground">
                No vulnerabilities match your search criteria.
              </div>
            ) : (
              <div className="space-y-4">
                {filteredVulnerabilities.map((vulnerability) => (
                  <VulnerabilityCard 
                    key={vulnerability.id}
                    vulnerability={vulnerability}
                    expanded={expandedVulnerability === vulnerability.id}
                    onToggleExpand={() => setExpandedVulnerability(
                      expandedVulnerability === vulnerability.id ? null : vulnerability.id
                    )}
                    onUpdateStatus={(status) => updateStatus({ id: vulnerability.id, status })}
                    isUpdating={isPending}
                  />
                ))}
              </div>
            )}
          </CardContent>
        </GlassCard>
      </motion.div>
    </motion.div>
  );
};

interface FilterButtonProps {
  label: string;
  active: boolean;
  color: string;
  activeColor: string;
  onClick: () => void;
}

const FilterButton: React.FC<FilterButtonProps> = ({ 
  label, 
  active, 
  color, 
  activeColor, 
  onClick 
}) => {
  return (
    <button
      className={`px-3 py-1 text-xs rounded-full border ${active ? activeColor : color}`}
      onClick={onClick}
    >
      {label}
    </button>
  );
};

export default Vulnerabilities;
