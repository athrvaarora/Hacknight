import React from "react";
import { cn } from "@/lib/utils";

interface CodeDisplayProps extends React.HTMLAttributes<HTMLDivElement> {
  code: string;
  className?: string;
  filename?: string;
  lineStart?: number;
  lineEnd?: number;
  highlightLines?: number[];
  language?: string;
  theme?: "dark" | "light";
}

export function CodeDisplay({ 
  code, 
  className, 
  filename, 
  lineStart = 1, 
  lineEnd, 
  highlightLines = [], 
  language = "javascript",
  theme = "dark",
  ...props 
}: CodeDisplayProps) {
  // Split code into lines
  const codeLines = code.split('\n');
  
  // Calculate line numbers
  const lineCount = codeLines.length;
  lineEnd = lineEnd || lineStart + lineCount - 1;
  
  // Determine line number padding
  const maxLineNumberDigits = String(lineEnd).length;
  
  return (
    <div className={cn(
      "rounded-lg overflow-hidden",
      theme === "dark" ? "bg-black/20" : "bg-white/10",
      className
    )} {...props}>
      {filename && (
        <div className={cn(
          "flex px-4 py-2 text-xs justify-between",
          theme === "dark" ? "bg-black/20 text-gray-400" : "bg-white/10 text-gray-600"
        )}>
          <span>{filename}</span>
          {lineStart !== lineEnd && (
            <div className="flex space-x-2">
              <span>Line {lineStart}-{lineEnd}</span>
            </div>
          )}
        </div>
      )}
      
      <div className={cn(
        "p-4 font-mono text-sm overflow-x-auto",
        theme === "dark" ? "text-gray-300" : "text-gray-800"
      )}>
        <pre>
          {codeLines.map((line, i) => {
            const lineNumber = lineStart + i;
            const isHighlighted = highlightLines.includes(lineNumber);
            
            return (
              <div 
                key={i} 
                className={cn(
                  "group", 
                  isHighlighted && (theme === "dark" ? "bg-red-500/10" : "bg-red-200/20")
                )}
              >
                <span className="code-line-number mr-4">
                  {String(lineNumber).padStart(maxLineNumberDigits)}
                </span>
                <span className={cn(
                  isHighlighted && (theme === "dark" ? "text-red-400" : "text-red-600")
                )}>
                  {line}
                </span>
              </div>
            );
          })}
        </pre>
      </div>
    </div>
  );
}
