import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { AlertTriangle } from "lucide-react";
import { CodeDisplay } from "@/components/ui/code-display";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";

const CodeSnippet: React.FC = () => {
  return (
    <section className="py-24 bg-background svg-bg">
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
            <span className="gradient-text">How We Identify</span> Vulnerabilities
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            Our AI agent analyzes code and identifies potential security issues with detailed explanations.
          </motion.p>
        </motion.div>
        
        <motion.div 
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.15 }}
          className="grid md:grid-cols-2 gap-12 items-start"
        >
          <motion.div variants={fadeIn('right', 'tween', 0.2, 1)}>
            <VulnerabilityCard 
              title="SQL Injection Vulnerability"
              location="routes/users.js:42"
              severity="critical"
              code={`app.get('/user/:id', (req, res) => {
  const userId = req.params.id;
  const query = \`SELECT * FROM users WHERE id = \${userId}\`;
  db.query(query, (err, result) => { ... })`}
              remediation={`app.get('/user/:id', (req, res) => {
  const userId = req.params.id;
  const query = \`SELECT * FROM users WHERE id = ?\`;
  db.query(query, [userId], (err, result) => { ... })`}
              description="This code is vulnerable to SQL injection attacks because it directly uses user input in a SQL query without proper sanitization. An attacker could manipulate the 'id' parameter to execute arbitrary SQL commands."
              references={["OWASP Top 10: A1:2017 - Injection", "CWE-89: Improper Neutralization of Special Elements"]}
            />
          </motion.div>
          
          <motion.div variants={fadeIn('left', 'tween', 0.3, 1)}>
            <VulnerabilityCard 
              title="Cross-Site Scripting (XSS)"
              location="views/profile.ejs:89"
              severity="moderate"
              code={`<div class="user-bio">
  <%- user.bio %>
</div>`}
              remediation={`<div class="user-bio">
  <%= user.bio %>
</div>`}
              description="This code is vulnerable to Cross-Site Scripting (XSS) attacks because it uses the unescaped EJS tag (<%- %>) to render user-provided content. This allows attackers to inject malicious JavaScript that will execute in other users' browsers."
              references={["OWASP Top 10: A7:2017 - Cross-Site Scripting", "CWE-79: Improper Neutralization of Input"]}
            />
          </motion.div>
        </motion.div>
      </div>
    </section>
  );
};

interface VulnerabilityCardProps {
  title: string;
  location: string;
  severity: 'critical' | 'moderate' | 'low';
  code: string;
  remediation: string;
  description: string;
  references: string[];
}

const VulnerabilityCard: React.FC<VulnerabilityCardProps> = ({
  title,
  location,
  severity,
  code,
  remediation,
  description,
  references
}) => {
  const severityColors = {
    critical: 'text-red-500 bg-red-500/10',
    moderate: 'text-yellow-500 bg-yellow-500/10',
    low: 'text-green-500 bg-green-500/10'
  };
  
  return (
    <GlassCard className="p-6 shadow-xl">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center space-x-3">
          <div className={`w-10 h-10 rounded-lg ${severityColors[severity].split(' ')[1]} flex items-center justify-center`}>
            <AlertTriangle className={`h-5 w-5 ${severityColors[severity].split(' ')[0]}`} />
          </div>
          <div>
            <h3 className="font-heading font-medium">{title}</h3>
            <p className="text-xs text-muted-foreground">{location}</p>
          </div>
        </div>
        <span className={`px-2 py-1 text-xs rounded-full ${severityColors[severity]}`}>
          {severity.charAt(0).toUpperCase() + severity.slice(1)}
        </span>
      </div>
      
      <CodeDisplay
        code={code}
        filename={location.split(':')[0]}
        lineStart={parseInt(location.split(':')[1] || '1')}
        className="mb-4"
      />
      
      <div className="mb-4">
        <h4 className="text-sm font-medium mb-2">Vulnerability Details</h4>
        <p className="text-sm text-muted-foreground">
          {description}
        </p>
      </div>
      
      <div className="mb-4">
        <h4 className="text-sm font-medium mb-2">Remediation</h4>
        <CodeDisplay
          code={remediation}
          filename="Secure Implementation"
          language="javascript"
        />
      </div>
      
      <div>
        <h4 className="text-sm font-medium mb-2">References</h4>
        <ul className="text-sm text-muted-foreground list-disc pl-5 space-y-1">
          {references.map((ref, index) => (
            <li key={index}>{ref}</li>
          ))}
        </ul>
      </div>
    </GlassCard>
  );
};

export default CodeSnippet;
