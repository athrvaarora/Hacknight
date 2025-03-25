import React, { useEffect, useRef } from "react";
import { TerminalIcon } from "lucide-react";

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
  className = "", 
  showHeader = false,
  title = "Terminal",
  animationDelay,
  ...props 
}: TerminalProps) {
  const terminalRef = useRef<HTMLDivElement>(null);
  const [displayedLogs, setDisplayedLogs] = React.useState<string>(logs);

  // Scroll to bottom when logs change if autoScroll is true
  useEffect(() => {
    if (autoScroll && terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  // Simulate typing animation with delay
  useEffect(() => {
    if (animationDelay && logs) {
      const lines = logs.split('\n');
      let currentLines: string[] = [];
      
      const interval = setInterval(() => {
        if (currentLines.length < lines.length) {
          currentLines.push(lines[currentLines.length]);
          setDisplayedLogs(currentLines.join('\n'));
        } else {
          clearInterval(interval);
        }
      }, animationDelay);
      
      return () => clearInterval(interval);
    } else {
      setDisplayedLogs(logs);
    }
  }, [logs, animationDelay]);

  return (
    <div
      className={`rounded-lg border border-border overflow-hidden bg-background-dark ${className}`}
      {...props}
    >
      {showHeader && (
        <div className="flex items-center justify-between bg-card p-2 px-4 border-b border-border">
          <div className="flex items-center">
            <TerminalIcon className="h-4 w-4 mr-2 text-primary" />
            <span className="text-sm font-medium">{title}</span>
          </div>
          <div className="flex space-x-1">
            <div className="w-2 h-2 rounded-full bg-red-500"></div>
            <div className="w-2 h-2 rounded-full bg-yellow-500"></div>
            <div className="w-2 h-2 rounded-full bg-green-500"></div>
          </div>
        </div>
      )}
      <div
        ref={terminalRef}
        className="p-4 font-mono text-sm text-green-400 overflow-auto h-64 whitespace-pre-wrap"
        style={{ backgroundColor: "#1a1a1a" }}
      >
        {displayedLogs || "No logs available"}
      </div>
    </div>
  );
}