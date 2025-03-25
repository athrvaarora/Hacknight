import React, { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";

interface TerminalProps extends React.HTMLAttributes<HTMLDivElement> {
  logs: string;
  autoScroll?: boolean;
  className?: string;
}

export function Terminal({ logs, autoScroll = true, className, ...props }: TerminalProps) {
  const terminalRef = useRef<HTMLDivElement>(null);
  const [formattedLogs, setFormattedLogs] = useState<string[]>([]);
  
  // Process the logs
  useEffect(() => {
    if (!logs) return;
    
    // Split by newlines and filter empty lines
    const processedLogs = logs.split('\n').filter(line => line.trim() !== '');
    setFormattedLogs(processedLogs);
    
    // Scroll to bottom when logs change
    if (autoScroll && terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);
  
  return (
    <div 
      className={cn(
        "bg-black rounded-lg border border-white/10 text-white font-mono text-sm overflow-hidden",
        className
      )}
      {...props}
    >
      <div className="flex items-center justify-start px-4 py-2 bg-gray-900 border-b border-white/10">
        <div className="flex space-x-2">
          <div className="w-3 h-3 rounded-full bg-red-500"></div>
          <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
          <div className="w-3 h-3 rounded-full bg-green-500"></div>
        </div>
        <div className="ml-4 text-xs text-gray-400">Sandbox Terminal</div>
      </div>
      
      <div 
        ref={terminalRef}
        className="p-4 h-[300px] overflow-auto"
      >
        {formattedLogs.length > 0 ? (
          formattedLogs.map((line, i) => (
            <div key={i} className="mb-1">
              <span className="text-green-500">$</span> {line}
            </div>
          ))
        ) : (
          <div className="text-gray-500">Terminal ready...</div>
        )}
      </div>
    </div>
  );
}
