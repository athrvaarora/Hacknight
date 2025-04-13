import React from "react";
import { motion } from "framer-motion";
import { Code, Server, Shield, ZapOff } from "lucide-react";

export const WorkflowSteps: React.FC = () => {
  return (
    <svg
      width="100%"
      height="100%"
      viewBox="0 0 800 500"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className="w-full h-auto"
    >
      {/* Background grid */}
      <pattern
        id="workflow-grid"
        width="30"
        height="30"
        patternUnits="userSpaceOnUse"
      >
        <path
          d="M 30 0 L 0 0 0 30"
          fill="none"
          stroke="rgba(255, 255, 255, 0.05)"
          strokeWidth="1"
        />
      </pattern>
      <rect width="800" height="500" fill="url(#workflow-grid)" />

      {/* Main Workflow Path */}
      <path
        d="M 100 250 C 100 250, 300 100, 400 250 C 400 250, 500 400, 700 250"
        stroke="#4ECDC4"
        strokeWidth="6"
        strokeDasharray="15,15"
        fill="none"
      />

      {/* Step 1: Repository Analysis */}
      <g>
        <circle cx="100" cy="250" r="60" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="3" />
        <foreignObject x="70" y="220" width="60" height="60">
          <div
            style={{
              color: "#4ECDC4",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              height: "100%",
              width: "100%",
            }}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="40"
              height="40"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="m18 16 4-4-4-4" />
              <path d="m6 8-4 4 4 4" />
              <path d="m14.5 4-5 16" />
            </svg>
          </div>
        </foreignObject>
        
        <circle cx="100" cy="340" r="30" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="100" y="345" textAnchor="middle" fill="#FFFFFF" fontSize="18" fontWeight="bold">1</text>
        
        <rect x="50" y="380" width="100" height="80" rx="8" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="100" y="410" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Repository</text>
        <text x="100" y="435" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Analysis</text>
      </g>

      {/* Step 2: Sandbox Deployment */}
      <g>
        <circle cx="300" cy="150" r="60" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="3" />
        <foreignObject x="270" y="120" width="60" height="60">
          <div
            
            style={{
              color: "#4ECDC4",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              height: "100%",
              width: "100%",
            }}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="40"
              height="40"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="2" y="2" width="20" height="8" rx="2" ry="2" />
              <rect x="2" y="14" width="20" height="8" rx="2" ry="2" />
              <line x1="6" y1="6" x2="6.01" y2="6" />
              <line x1="6" y1="18" x2="6.01" y2="18" />
            </svg>
          </div>
        </foreignObject>
        
        <circle cx="300" cy="60" r="30" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="300" y="65" textAnchor="middle" fill="#FFFFFF" fontSize="18" fontWeight="bold">2</text>
        
        <rect x="250" y="10" width="100" height="80" rx="8" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="300" y="40" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Sandbox</text>
        <text x="300" y="65" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Deployment</text>
      </g>

      {/* Step 3: Vulnerability Detection */}
      <g>
        <circle cx="500" cy="350" r="60" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="3" />
        <foreignObject x="470" y="320" width="60" height="60">
          <div
            
            style={{
              color: "#4ECDC4",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              height: "100%",
              width: "100%",
            }}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="40"
              height="40"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 2a10 10 0 1 0 10 10 4 4 0 0 1-5-5 4 4 0 0 1-5-5" />
              <path d="M8.5 8.5v.01" />
              <path d="M16 15.5v.01" />
              <path d="M12 12v.01" />
              <path d="M11 17v.01" />
              <path d="M7 14v.01" />
            </svg>
          </div>
        </foreignObject>
        
        <circle cx="500" cy="440" r="30" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="500" y="445" textAnchor="middle" fill="#FFFFFF" fontSize="18" fontWeight="bold">3</text>
        
        <rect x="450" y="380" width="100" height="80" rx="8" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="500" y="410" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Vulnerability</text>
        <text x="500" y="435" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Detection</text>
      </g>

      {/* Step 4: Attack Simulation */}
      <g>
        <circle cx="700" cy="250" r="60" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="3" />
        <foreignObject x="670" y="220" width="60" height="60">
          <div
            
            style={{
              color: "#4ECDC4",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              height: "100%",
              width: "100%",
            }}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="40"
              height="40"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M11 2a2 2 0 0 0-2 2v5H4a2 2 0 0 0-2 2v2c0 1.1.9 2 2 2h5v5c0 1.1.9 2 2 2h2a2 2 0 0 0 2-2v-5h5a2 2 0 0 0 2-2v-2a2 2 0 0 0-2-2h-5V4a2 2 0 0 0-2-2h-2z" />
            </svg>
          </div>
        </foreignObject>
        
        <circle cx="700" cy="140" r="30" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="700" y="145" textAnchor="middle" fill="#FFFFFF" fontSize="18" fontWeight="bold">4</text>
        
        <rect x="650" y="80" width="100" height="80" rx="8" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="700" y="110" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Attack</text>
        <text x="700" y="135" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">Simulation</text>
      </g>

      {/* Vulnerabilities Found Panel */}
      <g>
        <rect
          x="270"
          y="200"
          width="260"
          height="100"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="400" y="225" textAnchor="middle" fill="#FFFFFF" fontSize="16" fontWeight="bold">
          Advanced Security Agents
        </text>
        
        {/* Vulnerability Types */}
        <text x="290" y="250" fill="#FFFFFF" fontSize="12">• SQL Injection</text>
        <text x="290" y="270" fill="#FFFFFF" fontSize="12">• XSS</text>
        <text x="290" y="290" fill="#FFFFFF" fontSize="12">• CSRF</text>
        
        <text x="400" y="250" fill="#FFFFFF" fontSize="12">• Command Injection</text>
        <text x="400" y="270" fill="#FFFFFF" fontSize="12">• Path Traversal</text>
        <text x="400" y="290" fill="#FFFFFF" fontSize="12">• JWT Security</text>
        
        <text x="510" y="250" fill="#FFFFFF" fontSize="12">• DoS Protection</text>
        <text x="510" y="270" fill="#FFFFFF" fontSize="12">• XXE Detection</text>
        <text x="510" y="290" fill="#FFFFFF" fontSize="12">• SSRF Detection</text>
      </g>

      {/* Icons with connection lines */}
      <line x1="100" y1="190" x2="100" y2="150" stroke="#4ECDC4" strokeWidth="2" strokeDasharray="5,5" />
      <circle cx="100" cy="140" r="40" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
      <text x="100" y="145" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">GitHub</text>
      
      <line x1="500" y1="410" x2="550" y2="430" stroke="#4ECDC4" strokeWidth="2" strokeDasharray="5,5" />
      <circle cx="570" cy="440" r="40" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
      <text x="570" y="445" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">AI</text>
      
      <line x1="700" y1="310" x2="700" y2="350" stroke="#4ECDC4" strokeWidth="2" strokeDasharray="5,5" />
      <circle cx="700" cy="370" r="40" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
      <text x="700" y="375" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">Report</text>
    </svg>
  );
};

export default WorkflowSteps;