import React from "react";
import { Card, CardContent } from "@/components/ui/card";

interface CodeSnippetDisplayProps {
  code: string;
  filename?: string;
  lineStart?: number;
  lineEnd?: number;
  highlightLines?: number[];
  severity?: 'critical' | 'moderate' | 'low';
}

const CodeSnippetDisplay: React.FC<CodeSnippetDisplayProps> = ({
  code,
  filename,
  lineStart = 1,
  lineEnd,
  highlightLines = [],
  severity = 'critical'
}) => {
  // Split into lines
  const lines = code.split('\n');
  
  // If lineEnd not provided, calculate from number of lines
  if (!lineEnd) {
    lineEnd = lineStart + lines.length - 1;
  }
  
  // Determine color based on severity
  const getSeverityColor = () => {
    switch (severity) {
      case 'critical':
        return 'text-red-500 bg-red-500/10';
      case 'moderate':
        return 'text-yellow-500 bg-yellow-500/10';
      case 'low':
        return 'text-green-500 bg-green-500/10';
      default:
        return 'text-red-500 bg-red-500/10';
    }
  };
  
  // Get padding for line numbers (for consistent alignment)
  const lineNumberPadding = String(lineEnd).length;
  
  return (
    <Card className="bg-muted border-border overflow-hidden">
      {filename && (
        <div className="flex items-center justify-between px-4 py-2 bg-background-dark border-b border-border">
          <span className="text-xs text-muted-foreground">{filename}</span>
          {lineStart !== lineEnd && (
            <span className="text-xs text-muted-foreground">Lines {lineStart}-{lineEnd}</span>
          )}
        </div>
      )}
      <CardContent className="p-0 overflow-x-auto">
        <pre className="p-4 font-mono text-sm">
          {lines.map((line, index) => {
            const lineNumber = lineStart + index;
            const isHighlighted = highlightLines.includes(lineNumber);
            
            return (
              <div 
                key={index} 
                className={`${isHighlighted ? getSeverityColor() : ''} group px-2 rounded`}
              >
                <span className="code-line-number inline-block w-10 mr-4 select-none">
                  {String(lineNumber).padStart(lineNumberPadding, ' ')}
                </span>
                <span>{line}</span>
              </div>
            );
          })}
        </pre>
      </CardContent>
    </Card>
  );
};

export default CodeSnippetDisplay;
