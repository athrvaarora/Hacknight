import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";
import WorkflowSteps from "@/components/infographics/WorkflowSteps";

const HowItWorks: React.FC = () => {
  return (
    <section id="how-it-works" className="py-24 bg-background svg-bg">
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
            <span className="gradient-text">How It Works</span>
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            SecureScout uses advanced AI to analyze your code, deploy it in a sandbox, and identify security vulnerabilities.
          </motion.p>
        </motion.div>

        <motion.div
          variants={fadeIn('up', 'tween', 0.3, 1)}
          initial="hidden"
          whileInView="show" 
          viewport={{ once: false, amount: 0.25 }}
          className="mb-16"
        >
          <GlassCard className="p-1 shadow-lg">
            <WorkflowSteps />
          </GlassCard>
        </motion.div>
        
        <motion.div 
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.25 }}
          className="grid md:grid-cols-4 gap-6 items-start"
        >
          <motion.div
            variants={fadeIn('up', 'tween', 0.1, 0.75)}
            className="bg-background-light/10 rounded-lg p-6 backdrop-blur-sm border border-primary/20"
          >
            <div className="w-12 h-12 bg-primary rounded-full flex items-center justify-center mb-4">
              <span className="text-background-dark font-bold">1</span>
            </div>
            <h3 className="text-xl font-heading font-semibold mb-2">Repository Analysis</h3>
            <p className="text-muted-foreground">
              Provide your public GitHub repository URL. Our AI agent will clone the repository and analyze the entire codebase to understand its structure.
            </p>
          </motion.div>
          
          <motion.div
            variants={fadeIn('up', 'tween', 0.2, 0.75)}
            className="bg-background-light/10 rounded-lg p-6 backdrop-blur-sm border border-primary/20"
          >
            <div className="w-12 h-12 bg-primary rounded-full flex items-center justify-center mb-4">
              <span className="text-background-dark font-bold">2</span>
            </div>
            <h3 className="text-xl font-heading font-semibold mb-2">Sandbox Deployment</h3>
            <p className="text-muted-foreground">
              The application is automatically deployed in an isolated sandbox environment where you can see it running in real-time.
            </p>
          </motion.div>
          
          <motion.div
            variants={fadeIn('up', 'tween', 0.3, 0.75)}
            className="bg-background-light/10 rounded-lg p-6 backdrop-blur-sm border border-primary/20"
          >
            <div className="w-12 h-12 bg-primary rounded-full flex items-center justify-center mb-4">
              <span className="text-background-dark font-bold">3</span>
            </div>
            <h3 className="text-xl font-heading font-semibold mb-2">Vulnerability Detection</h3>
            <p className="text-muted-foreground">
              Our AI analyzes the codebase for potential security vulnerabilities, identifying weak points and suggesting fixes.
            </p>
          </motion.div>
          
          <motion.div
            variants={fadeIn('up', 'tween', 0.4, 0.75)}
            className="bg-background-light/10 rounded-lg p-6 backdrop-blur-sm border border-primary/20"
          >
            <div className="w-12 h-12 bg-primary rounded-full flex items-center justify-center mb-4">
              <span className="text-background-dark font-bold">4</span>
            </div>
            <h3 className="text-xl font-heading font-semibold mb-2">Attack Simulation</h3>
            <p className="text-muted-foreground">
              We run various attack simulations against the deployed application and provide a comprehensive security report with remediation suggestions.
            </p>
          </motion.div>
        </motion.div>
      </div>
    </section>
  );
};

interface StepProps {
  number: number;
  title: string;
  description: string;
  delay: number;
  isLast?: boolean;
}

const Step: React.FC<StepProps> = ({ number, title, description, delay, isLast = false }) => {
  return (
    <motion.div
      variants={fadeIn('left', 'tween', delay, 0.75)}
      className="relative pl-12"
    >
      <div className="absolute left-0 top-0 w-8 h-8 rounded-full bg-primary flex items-center justify-center">
        <span className="text-background-dark font-medium">{number}</span>
      </div>
      <div className={`${!isLast ? 'border-l-2 border-primary/30' : ''} pl-6 pb-8 ml-3 relative -top-0.5`}>
        <h3 className="text-xl font-heading font-semibold mb-2">{title}</h3>
        <p className="text-muted-foreground">
          {description}
        </p>
      </div>
    </motion.div>
  );
};

export default HowItWorks;
