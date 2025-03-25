import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";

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
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.25 }}
          className="grid md:grid-cols-2 gap-16 items-center"
        >
          <motion.div
            variants={fadeIn('right', 'tween', 0.2, 1)}
          >
            <GlassCard className="p-1 shadow-lg">
              <img 
                src="https://cdn.pixabay.com/photo/2021/08/04/13/06/software-developer-6521720_1280.jpg" 
                alt="Security testing workflow" 
                className="rounded-lg w-full h-auto"
              />
            </GlassCard>
          </motion.div>
          
          <motion.div
            variants={staggerContainer(0.1, 0.1)}
            className="space-y-8"
          >
            <Step 
              number={1}
              title="Repository Analysis"
              description="Provide your public GitHub repository URL. Our AI agent will clone the repository and analyze the entire codebase to understand its structure."
              delay={0.1}
            />
            
            <Step 
              number={2}
              title="Sandbox Deployment"
              description="The application is automatically deployed in an isolated sandbox environment where you can see it running in real-time."
              delay={0.3}
            />
            
            <Step 
              number={3}
              title="Vulnerability Detection"
              description="Our AI analyzes the codebase for potential security vulnerabilities, identifying weak points and suggesting fixes."
              delay={0.5}
            />
            
            <Step 
              number={4}
              title="Attack Simulation & Reporting"
              description="We run various attack simulations against the deployed application and provide a comprehensive security report with remediation suggestions."
              delay={0.7}
              isLast={true}
            />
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
