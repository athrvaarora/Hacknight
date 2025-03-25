import React from "react";
import { GlassCard } from "@/components/ui/glass-card";
import { AlertTriangle, Bug, AlertCircle, CheckCircle2 } from "lucide-react";
import { Vulnerability } from "@/lib/types";

interface StatsCardsProps {
  vulnerabilities?: Vulnerability[];
}

export const StatsCards: React.FC<StatsCardsProps> = ({ vulnerabilities = [] }) => {
  // Calculate severity counts
  const counts = {
    total: vulnerabilities.length,
    critical: vulnerabilities.filter(v => v.severity === 'critical').length,
    moderate: vulnerabilities.filter(v => v.severity === 'moderate').length,
    low: vulnerabilities.filter(v => v.severity === 'low').length,
    fixed: vulnerabilities.filter(v => v.status === 'fixed').length
  };
  
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <StatCard
        title="Total Issues"
        value={counts.total}
        status={counts.total > 0 ? "negative" : "positive"}
        icon={<Bug className="h-5 w-5" />}
        bgColor="bg-primary/10"
      />
      
      <StatCard
        title="Critical"
        value={counts.critical}
        status="negative"
        icon={<AlertCircle className="h-5 w-5" />}
        bgColor="bg-red-500/10"
        textColor="text-red-500"
      />
      
      <StatCard
        title="Moderate"
        value={counts.moderate}
        status="warning"
        icon={<AlertTriangle className="h-5 w-5" />}
        bgColor="bg-yellow-500/10"
        textColor="text-yellow-500"
      />
      
      <StatCard
        title="Fixed"
        value={counts.fixed}
        status="positive"
        icon={<CheckCircle2 className="h-5 w-5" />}
        bgColor="bg-green-500/10"
        textColor="text-green-500"
      />
    </div>
  );
};

interface StatCardProps {
  title: string;
  value: number;
  status: "positive" | "negative" | "warning";
  icon: React.ReactNode;
  bgColor: string;
  textColor?: string;
}

const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  status,
  icon,
  bgColor,
  textColor = "text-primary"
}) => {
  const statusColors = {
    positive: "text-green-500",
    negative: "text-red-500",
    warning: "text-yellow-500"
  };
  
  return (
    <GlassCard className="p-4">
      <div className="flex justify-between items-center">
        <div>
          <h3 className="text-sm text-muted-foreground">{title}</h3>
          <p className="text-2xl font-bold">{value}</p>
        </div>
        <div className={`w-10 h-10 rounded-lg ${bgColor} flex items-center justify-center ${textColor}`}>
          {icon}
        </div>
      </div>
      <div className="mt-4">
        <div className={`h-1.5 w-full rounded-full bg-muted overflow-hidden`}>
          <div 
            className={`h-full rounded-full ${
              status === "positive" ? "bg-green-500" : 
              status === "negative" ? "bg-red-500" : "bg-yellow-500"
            }`}
            style={{ width: value === 0 ? "0%" : Math.min(100, (value / 10) * 100) + "%" }}
          ></div>
        </div>
      </div>
    </GlassCard>
  );
};
