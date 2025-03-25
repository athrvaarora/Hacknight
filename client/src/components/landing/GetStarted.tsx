import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Check, Info } from "lucide-react";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";
import { Link } from "wouter";

const GetStarted: React.FC = () => {
  return (
    <section id="get-started" className="py-24 hero-gradient">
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
            <span className="gradient-text">Start Analyzing</span> Your Repository
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            Enter your public GitHub repository URL to begin the security analysis process.
          </motion.p>
        </motion.div>
        
        <motion.div
          variants={fadeIn('up', 'tween', 0.4, 0.75)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.25 }}
        >
          <GlassCard className="p-8 shadow-xl max-w-3xl mx-auto">
            <div className="mb-6">
              <label htmlFor="repository-url" className="block text-sm font-medium text-foreground mb-2">GitHub Repository URL</label>
              <div className="flex flex-col sm:flex-row sm:space-x-2 space-y-2 sm:space-y-0">
                <Input 
                  type="text" 
                  id="repository-url" 
                  placeholder="https://github.com/username/repository" 
                  className="flex-1 bg-background text-foreground border border-border focus:border-primary focus:ring-1 focus:ring-primary"
                />
                <Link href="/dashboard">
                  <Button className="bg-primary hover:bg-primary-dark text-background-dark font-medium px-6">
                    Analyze
                  </Button>
                </Link>
              </div>
              <p className="mt-2 text-sm text-muted-foreground">
                Only public repositories are supported at this time.
              </p>
            </div>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <FeaturePoint
                title="Automatic Deployment"
                description="Your code is automatically deployed in a secure sandbox environment."
              />
              
              <FeaturePoint
                title="AI-Powered Analysis"
                description="Our AI analyzes your code for security vulnerabilities and quality issues."
              />
              
              <FeaturePoint
                title="Real-Time Vulnerability Detection"
                description="Instant identification of security weaknesses with code snippets."
              />
              
              <FeaturePoint
                title="Comprehensive Reports"
                description="Detailed reports with actionable remediation suggestions."
              />
            </div>
            
            <div className="mt-8 pt-6 border-t border-white/10">
              <div className="flex items-center space-x-2">
                <Info className="h-5 w-5 text-muted-foreground" />
                <p className="text-sm text-muted-foreground">
                  For private repositories, you'll need to provide a GitHub access token during the analysis process.
                </p>
              </div>
            </div>
          </GlassCard>
        </motion.div>
      </div>
    </section>
  );
};

interface FeaturePointProps {
  title: string;
  description: string;
}

const FeaturePoint: React.FC<FeaturePointProps> = ({ title, description }) => {
  return (
    <div className="flex items-start space-x-3">
      <div className="flex-shrink-0 mt-1">
        <Check className="h-5 w-5 text-primary" />
      </div>
      <div>
        <h4 className="text-sm font-medium">{title}</h4>
        <p className="text-xs text-muted-foreground">
          {description}
        </p>
      </div>
    </div>
  );
};

export default GetStarted;
