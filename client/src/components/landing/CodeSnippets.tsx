import React from "react";
import { motion } from "framer-motion";
import { fadeUp, slideInLeft, slideInRight } from "@/lib/framer-animations";
import { AlertTriangle } from "lucide-react";
import { Badge } from "@/components/ui/badge";

const CodeSnippets: React.FC = () => {
  return (
    <section className="py-24 bg-background relative overflow-hidden">
      <div className="absolute inset-0 svg-bg opacity-20"></div>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 relative z-10">
        <motion.div 
          initial="hidden"
          whileInView="visible"
          viewport={{ once: true, margin: "-100px" }}
          className="text-center mb-16"
        >
          <motion.h2 
            variants={fadeUp}
            className="text-3xl sm:text-4xl font-heading font-bold mb-4"
          >
            <span className="gradient-text">How We Identify</span> Vulnerabilities
          </motion.h2>
          <motion.p 
            variants={fadeUp}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            Our AI agent analyzes code and identifies potential security issues with detailed explanations.
          </motion.p>
        </motion.div>
        
        <div className="grid md:grid-cols-2 gap-12 items-start">
          <motion.div 
            variants={slideInLeft}
            initial="hidden"
            whileInView="visible"
            viewport={{ once: true, margin: "-100px" }}
            className="bg-white/5 backdrop-blur-sm rounded-xl p-6 shadow-xl border border-white/10"
          >
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center space-x-3">
                <div className="w-10 h-10 rounded-lg bg-red-500/10 flex items-center justify-center">
                  <AlertTriangle className="h-5 w-5 text-red-500" />
                </div>
                <div>
                  <h3 className="font-heading font-medium">SQL Injection Vulnerability</h3>
                  <p className="text-xs text-muted-foreground">routes/users.js:42</p>
                </div>
              </div>
              <Badge variant="danger">Critical</Badge>
            </div>
            
            <div className="bg-background rounded-lg overflow-hidden mb-4">
              <div className="flex px-4 py-2 bg-black/20 text-muted-foreground text-xs justify-between">
                <span>routes/users.js</span>
                <div className="flex space-x-2">
                  <span>Line 42-45</span>
                </div>
              </div>
              <div className="p-4 font-mono text-sm overflow-x-auto">
                <pre className="text-muted-foreground"><span className="text-slate-500">42</span> <span className="text-red-500">app.get('/user/:id', (req, res) => {'{'}</span>
<span className="text-slate-500">43</span>   <span className="text-red-500">const userId = req.params.id;</span>
<span className="text-slate-500">44</span>   <span className="text-red-500">const query = `SELECT * FROM users WHERE id = ${'{'}userId{'}'}`;</span>
<span className="text-slate-500">45</span>   <span className="text-red-500">db.query(query, (err, result) => {'{'} ... {'}'})</span></pre>
              </div>
            </div>
            
            <div className="mb-4">
              <h4 className="text-sm font-medium mb-2">Vulnerability Details</h4>
              <p className="text-sm text-muted-foreground">
                This code is vulnerable to SQL injection attacks because it directly uses user input in a SQL query without proper sanitization. An attacker could manipulate the 'id' parameter to execute arbitrary SQL commands.
              </p>
            </div>
            
            <div className="mb-4">
              <h4 className="text-sm font-medium mb-2">Remediation</h4>
              <div className="bg-background rounded-lg overflow-hidden">
                <div className="flex px-4 py-2 bg-black/20 text-muted-foreground text-xs justify-between">
                  <span>Secure Implementation</span>
                </div>
                <div className="p-4 font-mono text-sm overflow-x-auto">
                  <pre className="text-muted-foreground"><span className="text-slate-500">42</span> <span className="text-green-500">app.get('/user/:id', (req, res) => {'{'}</span>
<span className="text-slate-500">43</span>   <span className="text-green-500">const userId = req.params.id;</span>
<span className="text-slate-500">44</span>   <span className="text-green-500">const query = `SELECT * FROM users WHERE id = ?`;</span>
<span className="text-slate-500">45</span>   <span className="text-green-500">db.query(query, [userId], (err, result) => {'{'} ... {'}'})</span></pre>
                </div>
              </div>
            </div>
            
            <div>
              <h4 className="text-sm font-medium mb-2">References</h4>
              <ul className="text-sm text-muted-foreground list-disc pl-5 space-y-1">
                <li>OWASP Top 10: A1:2017 - Injection</li>
                <li>CWE-89: Improper Neutralization of Special Elements</li>
              </ul>
            </div>
          </motion.div>
          
          <motion.div 
            variants={slideInRight}
            initial="hidden"
            whileInView="visible"
            viewport={{ once: true, margin: "-100px" }}
            className="bg-white/5 backdrop-blur-sm rounded-xl p-6 shadow-xl border border-white/10"
          >
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center space-x-3">
                <div className="w-10 h-10 rounded-lg bg-amber-500/10 flex items-center justify-center">
                  <AlertTriangle className="h-5 w-5 text-amber-500" />
                </div>
                <div>
                  <h3 className="font-heading font-medium">Cross-Site Scripting (XSS)</h3>
                  <p className="text-xs text-muted-foreground">views/profile.ejs:89</p>
                </div>
              </div>
              <Badge variant="warning">Moderate</Badge>
            </div>
            
            <div className="bg-background rounded-lg overflow-hidden mb-4">
              <div className="flex px-4 py-2 bg-black/20 text-muted-foreground text-xs justify-between">
                <span>views/profile.ejs</span>
                <div className="flex space-x-2">
                  <span>Line 89-91</span>
                </div>
              </div>
              <div className="p-4 font-mono text-sm overflow-x-auto">
                <pre className="text-muted-foreground"><span className="text-slate-500">89</span> <span className="text-amber-500">&lt;div class="user-bio"&gt;</span>
<span className="text-slate-500">90</span>   <span className="text-amber-500">&lt;%- user.bio %&gt;</span>
<span className="text-slate-500">91</span> <span className="text-amber-500">&lt;/div&gt;</span></pre>
              </div>
            </div>
            
            <div className="mb-4">
              <h4 className="text-sm font-medium mb-2">Vulnerability Details</h4>
              <p className="text-sm text-muted-foreground">
                This code is vulnerable to Cross-Site Scripting (XSS) attacks because it uses the unescaped EJS tag (&lt;%- %&gt;) to render user-provided content. This allows attackers to inject malicious JavaScript that will execute in other users' browsers.
              </p>
            </div>
            
            <div className="mb-4">
              <h4 className="text-sm font-medium mb-2">Remediation</h4>
              <div className="bg-background rounded-lg overflow-hidden">
                <div className="flex px-4 py-2 bg-black/20 text-muted-foreground text-xs justify-between">
                  <span>Secure Implementation</span>
                </div>
                <div className="p-4 font-mono text-sm overflow-x-auto">
                  <pre className="text-muted-foreground"><span className="text-slate-500">89</span> <span className="text-green-500">&lt;div class="user-bio"&gt;</span>
<span className="text-slate-500">90</span>   <span className="text-green-500">&lt;%= user.bio %&gt;</span>
<span className="text-slate-500">91</span> <span className="text-green-500">&lt;/div&gt;</span></pre>
                </div>
              </div>
            </div>
            
            <div>
              <h4 className="text-sm font-medium mb-2">References</h4>
              <ul className="text-sm text-muted-foreground list-disc pl-5 space-y-1">
                <li>OWASP Top 10: A7:2017 - Cross-Site Scripting</li>
                <li>CWE-79: Improper Neutralization of Input</li>
              </ul>
            </div>
          </motion.div>
        </div>
      </div>
    </section>
  );
};

export default CodeSnippets;
