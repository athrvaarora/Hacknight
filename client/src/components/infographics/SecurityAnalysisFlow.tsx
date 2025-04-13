import React from "react";
import { motion } from "framer-motion";

export const SecurityAnalysisFlow: React.FC = () => {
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
        id="grid"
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
      <rect width="800" height="500" fill="url(#grid)" />

      {/* Code Repository Section */}
      <g>
        <rect
          x="50"
          y="100"
          width="160"
          height="180"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="130" y="85" textAnchor="middle" fill="#FFFFFF" fontSize="16" fontWeight="bold">
          Repository
        </text>
        <line
          x1="60"
          y1="130"
          x2="200"
          y2="130"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="75" y="150" fill="#FFFFFF" fontSize="12">
          <tspan x="75" dy="0">import express from 'express';</tspan>
          <tspan x="75" dy="16">const app = express();</tspan>
          <tspan x="75" dy="16">app.get('/api', (req, res) =&gt; {'{'}</tspan>
          <tspan x="75" dy="16">  const {'{'}q{'}'} = req.query;</tspan>
          <tspan x="75" dy="16">  const sql = `SELECT * FROM</tspan>
          <tspan x="75" dy="16">  users WHERE name ='${'{'}q{'}'}'`;</tspan>
          <tspan x="75" dy="16">  // SQL Injection risk!</tspan>
          <tspan x="75" dy="16">{'}'});</tspan>
        </text>
        <circle cx="200" cy="220" r="10" fill="#FF6B6B" />
        <text x="200" y="220" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">!</text>
      </g>

      {/* Security Agents Section */}
      <g>
        <rect
          x="320"
          y="80"
          width="180"
          height="220"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="410" y="65" textAnchor="middle" fill="#FFFFFF" fontSize="16" fontWeight="bold">
          Security Agents
        </text>
        
        {/* Agent circles */}
        <circle cx="360" cy="120" r="20" fill="#4ECDC4" opacity="0.8" />
        <text x="360" y="124" textAnchor="middle" fill="#1A1C25" fontSize="12" fontWeight="bold">SQL</text>
        
        <circle cx="410" cy="120" r="20" fill="#4ECDC4" opacity="0.6" />
        <text x="410" y="124" textAnchor="middle" fill="#1A1C25" fontSize="12" fontWeight="bold">XSS</text>
        
        <circle cx="460" cy="120" r="20" fill="#4ECDC4" opacity="0.8" />
        <text x="460" y="124" textAnchor="middle" fill="#1A1C25" fontSize="12" fontWeight="bold">CSRF</text>
        
        <circle cx="360" cy="170" r="20" fill="#4ECDC4" opacity="0.7" />
        <text x="360" y="174" textAnchor="middle" fill="#1A1C25" fontSize="12" fontWeight="bold">DoS</text>
        
        <circle cx="410" cy="170" r="20" fill="#4ECDC4" opacity="0.9" />
        <text x="410" y="174" textAnchor="middle" fill="#1A1C25" fontSize="12" fontWeight="bold">JWT</text>
        
        <circle cx="460" cy="170" r="20" fill="#4ECDC4" opacity="0.7" />
        <text x="460" y="174" textAnchor="middle" fill="#1A1C25" fontSize="10" fontWeight="bold">XXE</text>
        
        <circle cx="360" cy="220" r="20" fill="#4ECDC4" opacity="0.6" />
        <text x="360" y="224" textAnchor="middle" fill="#1A1C25" fontSize="10" fontWeight="bold">SSRF</text>
        
        <circle cx="410" cy="220" r="20" fill="#4ECDC4" opacity="0.8" />
        <text x="410" y="224" textAnchor="middle" fill="#1A1C25" fontSize="10" fontWeight="bold">PATH</text>
        
        <circle cx="460" cy="220" r="20" fill="#4ECDC4" opacity="0.9" />
        <text x="460" y="224" textAnchor="middle" fill="#1A1C25" fontSize="10" fontWeight="bold">CMD</text>
        
        <circle cx="410" cy="270" r="20" fill="#4ECDC4" opacity="0.7" />
        <text x="410" y="274" textAnchor="middle" fill="#1A1C25" fontSize="8" fontWeight="bold">+12 more</text>
      </g>

      {/* AI Remediation Section */}
      <g>
        <rect
          x="610"
          y="100"
          width="160"
          height="180"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="690" y="85" textAnchor="middle" fill="#FFFFFF" fontSize="16" fontWeight="bold">
          AI Remediation
        </text>
        <line
          x1="620"
          y1="130"
          x2="760"
          y2="130"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="630" y="150" fill="#FFFFFF" fontSize="12">
          <tspan x="630" dy="0">// Use parameterized queries</tspan>
          <tspan x="630" dy="16">const pool = new Pool();</tspan>
          <tspan x="630" dy="16">app.get('/api', (req, res) =&gt; {'{'}</tspan>
          <tspan x="630" dy="16">  const {'{'}q{'}'} = req.query;</tspan>
          <tspan x="630" dy="16">  const query = {'{'}text:</tspan>
          <tspan x="630" dy="16">    'SELECT * FROM users</tspan>
          <tspan x="630" dy="16">    WHERE name = $1',</tspan>
          <tspan x="630" dy="16">    values: [q]{'}'}</tspan>
          <tspan x="630" dy="16">{'}'});</tspan>
        </text>
        <circle cx="750" cy="220" r="10" fill="#4ECDC4" />
        <text x="750" y="220" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">✓</text>
      </g>

      {/* Flow Arrows */}
      <g>
        {/* Repository to Security Agents */}
        <path
          d="M 220 190 L 310 190"
          stroke="#4ECDC4"
          strokeWidth="3"
          strokeDasharray="5,5"
        />
        <polygon
          points="310,190 300,185 300,195"
          fill="#4ECDC4"
        />
        
        {/* Security Agents to AI Remediation */}
        <path
          d="M 510 190 L 600 190"
          stroke="#4ECDC4"
          strokeWidth="3"
          strokeDasharray="5,5"
        />
        <polygon
          points="600,190 590,185 590,195"
          fill="#4ECDC4"
        />
      </g>

      {/* Status Indicators */}
      <g>
        <rect
          x="200"
          y="350"
          width="420"
          height="80"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        
        {/* Indicator 1: Scan */}
        <circle cx="260" cy="390" r="25" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="260" y="395" textAnchor="middle" fill="#4ECDC4" fontSize="14" fontWeight="bold">1</text>
        <text x="260" y="430" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">Scan</text>
        
        {/* Indicator 2: Analyze */}
        <circle cx="360" cy="390" r="25" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="360" y="395" textAnchor="middle" fill="#4ECDC4" fontSize="14" fontWeight="bold">2</text>
        <text x="360" y="430" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">Analyze</text>
        
        {/* Indicator 3: Test */}
        <circle cx="460" cy="390" r="25" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="460" y="395" textAnchor="middle" fill="#4ECDC4" fontSize="14" fontWeight="bold">3</text>
        <text x="460" y="430" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">Test</text>
        
        {/* Indicator 4: Fix */}
        <circle cx="560" cy="390" r="25" fill="#2A2D3A" stroke="#4ECDC4" strokeWidth="2" />
        <text x="560" y="395" textAnchor="middle" fill="#4ECDC4" fontSize="14" fontWeight="bold">4</text>
        <text x="560" y="430" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="bold">Fix</text>
        
        {/* Connector lines between indicators */}
        <line x1="290" y1="390" x2="330" y2="390" stroke="#4ECDC4" strokeWidth="2" />
        <line x1="390" y1="390" x2="430" y2="390" stroke="#4ECDC4" strokeWidth="2" />
        <line x1="490" y1="390" x2="530" y2="390" stroke="#4ECDC4" strokeWidth="2" />
      </g>

      {/* Stats Counter */}
      <g>
        <rect
          x="50"
          y="350"
          width="120"
          height="80"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="110" y="380" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">
          AI Agents
        </text>
        <text x="110" y="415" textAnchor="middle" fill="#4ECDC4" fontSize="24" fontWeight="bold">
          21
        </text>
      </g>

      {/* Stats Counter */}
      <g>
        <rect
          x="650"
          y="350"
          width="120"
          height="80"
          rx="10"
          fill="#2A2D3A"
          stroke="#4ECDC4"
          strokeWidth="2"
        />
        <text x="710" y="380" textAnchor="middle" fill="#FFFFFF" fontSize="14" fontWeight="bold">
          AI-Powered
        </text>
        <text x="710" y="415" textAnchor="middle" fill="#4ECDC4" fontSize="24" fontWeight="bold">
          47.6%
        </text>
      </g>
    </svg>
  );
};

export default SecurityAnalysisFlow;