import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { 
  ShieldCheck, 
  PieChart, 
  Code, 
  Package, 
  AlertTriangle, 
  FileText,
  AlertCircle
} from "lucide-react";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";

const DashboardPreview: React.FC = () => {
  return (
    <section id="dashboard" className="py-24 bg-background-light">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <motion.div 
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.25 }}
          className="text-center mb-16"
        >
          <motion.h2 
            variants={textVariant(0.2)}
            className="text-3xl sm:text-4xl font-heading font-bold mb-4"
          >
            <span className="gradient-text">Interactive Dashboard</span>
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            Powerful visualization tools to help you understand and remediate security vulnerabilities.
          </motion.p>
        </motion.div>
        
        <motion.div
          variants={fadeIn('up', 'tween', 0.4, 1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.1 }}
        >
          <GlassCard className="p-6 shadow-xl overflow-hidden">
            <div className="grid grid-cols-12 gap-6">
              {/* Sidebar */}
              <div className="col-span-12 md:col-span-3 bg-background-dark rounded-lg p-4">
                <div className="flex items-center space-x-3 mb-6">
                  <div className="w-10 h-10 rounded-lg bg-primary/10 flex items-center justify-center">
                    <ShieldCheck className="h-5 w-5 text-primary" />
                  </div>
                  <div>
                    <h3 className="font-heading font-medium">Security Dashboard</h3>
                    <p className="text-xs text-muted-foreground">e-commerce-app</p>
                  </div>
                </div>
                
                <div className="space-y-2">
                  <a href="#" className="flex items-center space-x-3 p-2 rounded-lg bg-primary/10 text-primary">
                    <PieChart className="h-5 w-5" />
                    <span className="text-sm">Overview</span>
                  </a>
                  <a href="#" className="flex items-center space-x-3 p-2 rounded-lg text-muted-foreground hover:bg-white/5 transition-colors">
                    <Code className="h-5 w-5" />
                    <span className="text-sm">Code Analysis</span>
                  </a>
                  <a href="#" className="flex items-center space-x-3 p-2 rounded-lg text-muted-foreground hover:bg-white/5 transition-colors">
                    <Package className="h-5 w-5" />
                    <span className="text-sm">Sandbox</span>
                  </a>
                  <a href="#" className="flex items-center space-x-3 p-2 rounded-lg text-muted-foreground hover:bg-white/5 transition-colors">
                    <AlertTriangle className="h-5 w-5" />
                    <span className="text-sm">Vulnerabilities</span>
                  </a>
                  <a href="#" className="flex items-center space-x-3 p-2 rounded-lg text-muted-foreground hover:bg-white/5 transition-colors">
                    <FileText className="h-5 w-5" />
                    <span className="text-sm">Reports</span>
                  </a>
                </div>
              </div>
              
              {/* Main Content */}
              <div className="col-span-12 md:col-span-9 space-y-6">
                {/* Stats Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  <StatCard
                    title="Total Issues"
                    value="23"
                    change="+4 from last scan"
                    changeType="negative"
                    icon={<AlertCircle className="h-5 w-5 text-red-500" />}
                    bgColor="bg-red-500/10"
                  />
                  
                  <StatCard
                    title="Critical"
                    value="8"
                    label="High Priority"
                    changeType="negative"
                    icon={<AlertCircle className="h-5 w-5 text-red-500" />}
                    bgColor="bg-red-500/10"
                  />
                  
                  <StatCard
                    title="Moderate"
                    value="12"
                    label="Medium Priority"
                    changeType="warning"
                    icon={<AlertTriangle className="h-5 w-5 text-yellow-500" />}
                    bgColor="bg-yellow-500/10"
                  />
                  
                  <StatCard
                    title="Low"
                    value="3"
                    label="Low Priority"
                    changeType="positive"
                    icon={<AlertCircle className="h-5 w-5 text-green-500" />}
                    bgColor="bg-green-500/10"
                  />
                </div>
                
                {/* Vulnerability Chart */}
                <div className="bg-background-dark rounded-lg p-4">
                  <div className="flex items-center justify-between mb-4">
                    <h4 className="font-heading font-medium">Vulnerability Distribution</h4>
                    <div className="flex space-x-2">
                      <button className="px-2 py-1 text-xs rounded bg-primary/10 text-primary">Last 7 days</button>
                      <button className="px-2 py-1 text-xs rounded text-muted-foreground hover:bg-white/5">Last 30 days</button>
                      <button className="px-2 py-1 text-xs rounded text-muted-foreground hover:bg-white/5">All time</button>
                    </div>
                  </div>
                  
                  <div className="h-64 flex items-end space-x-2">
                    {[85, 65, 75, 90, 60, 40, 25].map((value, index) => (
                      <div key={index} className="flex-1 flex flex-col items-center">
                        <div className="w-full bg-red-500/20 rounded-t-sm" style={{ height: `${value}%` }}></div>
                        <div className="w-full bg-red-500 rounded-t-sm mt-1" style={{ height: `${100 - value}%` }}></div>
                        <span className="text-xs text-muted-foreground mt-2">
                          {['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'][index]}
                        </span>
                      </div>
                    ))}
                  </div>
                  
                  <div className="flex items-center justify-center space-x-4 mt-4">
                    <div className="flex items-center space-x-2">
                      <div className="w-3 h-3 rounded-full bg-red-500"></div>
                      <span className="text-xs text-muted-foreground">Unresolved</span>
                    </div>
                    <div className="flex items-center space-x-2">
                      <div className="w-3 h-3 rounded-full bg-primary"></div>
                      <span className="text-xs text-muted-foreground">Resolved</span>
                    </div>
                  </div>
                </div>
                
                {/* Vulnerability Table */}
                <div className="bg-background-dark rounded-lg p-4">
                  <div className="flex items-center justify-between mb-4">
                    <h4 className="font-heading font-medium">Recent Vulnerabilities</h4>
                    <button className="px-3 py-1 text-xs rounded-lg border border-primary/30 text-primary hover:bg-primary/10 transition-colors">
                      View All
                    </button>
                  </div>
                  
                  <div className="overflow-x-auto">
                    <table className="w-full">
                      <thead>
                        <tr>
                          <th className="text-left text-muted-foreground text-xs font-medium px-2 py-2">Type</th>
                          <th className="text-left text-muted-foreground text-xs font-medium px-2 py-2">Location</th>
                          <th className="text-left text-muted-foreground text-xs font-medium px-2 py-2">Severity</th>
                          <th className="text-left text-muted-foreground text-xs font-medium px-2 py-2">Status</th>
                          <th className="text-left text-muted-foreground text-xs font-medium px-2 py-2">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        <VulnerabilityRow 
                          type="SQL Injection"
                          location="routes/users.js:42"
                          severity="critical"
                          status="unresolved"
                        />
                        <VulnerabilityRow 
                          type="XSS Vulnerability"
                          location="views/profile.ejs:89"
                          severity="moderate"
                          status="fixed"
                        />
                        <VulnerabilityRow 
                          type="Insecure Authentication"
                          location="auth/login.js:78"
                          severity="critical"
                          status="in-progress"
                        />
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </div>
          </GlassCard>
        </motion.div>
      </div>
    </section>
  );
};

interface StatCardProps {
  title: string;
  value: string;
  change?: string;
  label?: string;
  changeType: 'positive' | 'negative' | 'warning';
  icon: React.ReactNode;
  bgColor: string;
}

const StatCard: React.FC<StatCardProps> = ({ 
  title, 
  value, 
  change, 
  label,
  changeType, 
  icon, 
  bgColor 
}) => {
  const colors = {
    positive: 'text-green-500 bg-green-500/10',
    negative: 'text-red-500 bg-red-500/10',
    warning: 'text-yellow-500 bg-yellow-500/10'
  };
  
  return (
    <div className="bg-background-dark rounded-lg p-4">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-muted-foreground text-sm">{title}</p>
          <h4 className="text-2xl font-semibold">{value}</h4>
        </div>
        <div className={`w-10 h-10 rounded-lg ${bgColor} flex items-center justify-center`}>
          {icon}
        </div>
      </div>
      <div className="mt-2">
        <span className={`text-xs px-2 py-1 rounded-full ${colors[changeType]}`}>
          {change || label}
        </span>
      </div>
    </div>
  );
};

interface VulnerabilityRowProps {
  type: string;
  location: string;
  severity: 'critical' | 'moderate' | 'low';
  status: 'unresolved' | 'fixed' | 'in-progress';
}

const VulnerabilityRow: React.FC<VulnerabilityRowProps> = ({ 
  type, 
  location, 
  severity, 
  status 
}) => {
  const severityColors = {
    critical: 'bg-red-500/10 text-red-500',
    moderate: 'bg-yellow-500/10 text-yellow-500',
    low: 'bg-green-500/10 text-green-500'
  };
  
  const statusColors = {
    unresolved: 'bg-yellow-500/10 text-yellow-500',
    'in-progress': 'bg-yellow-500/10 text-yellow-500',
    fixed: 'bg-green-500/10 text-green-500'
  };
  
  return (
    <tr className="border-t border-background-light">
      <td className="px-2 py-3">
        <div className="flex items-center space-x-2">
          <div className={`w-8 h-8 rounded-lg ${severity === 'critical' ? 'bg-red-500/10' : severity === 'moderate' ? 'bg-yellow-500/10' : 'bg-green-500/10'} flex items-center justify-center`}>
            <AlertTriangle className={`h-4 w-4 ${severity === 'critical' ? 'text-red-500' : severity === 'moderate' ? 'text-yellow-500' : 'text-green-500'}`} />
          </div>
          <span>{type}</span>
        </div>
      </td>
      <td className="px-2 py-3 text-sm">
        <span className="font-mono text-muted-foreground">{location}</span>
      </td>
      <td className="px-2 py-3">
        <span className={`px-2 py-1 text-xs rounded-full ${severityColors[severity]}`}>
          {severity.charAt(0).toUpperCase() + severity.slice(1)}
        </span>
      </td>
      <td className="px-2 py-3">
        <span className={`px-2 py-1 text-xs rounded-full ${statusColors[status]}`}>
          {status.charAt(0).toUpperCase() + status.slice(1).replace('-', ' ')}
        </span>
      </td>
      <td className="px-2 py-3">
        <button className="px-2 py-1 text-xs rounded bg-primary/10 text-primary">View Details</button>
      </td>
    </tr>
  );
};

export default DashboardPreview;
