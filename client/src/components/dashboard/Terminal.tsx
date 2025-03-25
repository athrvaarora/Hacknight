import React, { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";
import { motion } from "framer-motion";
import { fadeIn } from "@/lib/animation-variants";

interface TerminalProps extends React.HTMLAttributes<HTMLDivElement> {
  logs: string;
  autoScroll?: boolean;
  className?: string;
  showHeader?: boolean;
  title?: string;
  animationDelay?: number;
}

export function Terminal({ 
  logs, 
  autoScroll = true, 
  className, 
  showHeader = true,
  title = "Sandbox Terminal",
  animationDelay = 0.3,
  ...props 
}: TerminalProps) {
  const terminalRef = useRef<HTMLDivElement>(null);
  const [formattedLogs, setFormattedLogs] = useState<string[]>([]);
  
  // Process the logs
  useEffect(() => {
    if (!logs) {
      setFormattedLogs(["Terminal ready..."]);
      return;
    }
    
    // Split by newlines and filter empty lines
    const processedLogs = logs.split('\n').filter(line => line.trim() !== '');
    setFormattedLogs(processedLogs);
    
    // Scroll to bottom when logs change
    if (autoScroll && terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);
  
  return (
    <motion.div 
      variants={fadeIn('up', 'tween', animationDelay, 0.8)}
      className={cn(
        "bg-background-dark rounded-lg border border-white/10 text-foreground font-mono text-sm overflow-hidden",
        className
      )}
      {...props}
    >
      {showHeader && (
        <div className="flex items-center justify-start px-4 py-2 bg-background border-b border-white/10">
          <div className="flex space-x-2">
            <div className="w-3 h-3 rounded-full bg-red-500"></div>
            <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
            <div className="w-3 h-3 rounded-full bg-green-500"></div>
          </div>
          <div className="ml-4 text-xs text-muted-foreground">{title}</div>
        </div>
      )}
      
      <div 
        ref={terminalRef}
        className="p-4 h-[300px] overflow-auto"
      >
        {formattedLogs.length > 0 ? (
          formattedLogs.map((line, i) => (
            <div key={i} className="mb-1">
              <span className="text-primary mr-2">$</span> {line}
            </div>
          ))
        ) : (
          <div className="text-muted-foreground">Terminal ready...</div>
        )}
      </div>
    </motion.div>
  );
}

export default Terminal;
