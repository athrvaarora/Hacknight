import React from "react";
import { motion } from "framer-motion";
import { 
  Clipboard, 
  Cloud, 
  ShieldAlert, 
  Eye, 
  Shield, 
  BarChart3
} from "lucide-react";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";
import { GlassCard } from "@/components/ui/glass-card";

const featureData = [
  {
    title: "Codebase Analysis",
    description: "AI-powered scanning of your entire repository to identify potential security vulnerabilities and code quality issues.",
    icon: <Clipboard />
  },
  {
    title: "Sandbox Deployment",
    description: "Automatically deploy your application in an isolated environment to test functionality and identify runtime vulnerabilities.",
    icon: <Cloud />
  },
  {
    title: "Vulnerability Detection",
    description: "Identify security weaknesses including SQL injection, XSS, CSRF, and other OWASP Top 10 vulnerabilities.",
    icon: <ShieldAlert />
  },
  {
    title: "Live Attack Simulation",
    description: "Run real-world attack scenarios against your deployed application to test its resilience in a safe environment.",
    icon: <Eye />
  },
  {
    title: "Remediation Suggestions",
    description: "Get detailed, actionable remediation steps for each detected vulnerability with code examples to fix the issues.",
    icon: <Shield />
  },
  {
    title: "Detailed Reports",
    description: "Comprehensive security reports with severity ratings, vulnerability descriptions, and compliance status.",
    icon: <BarChart3 />
  }
];

const Features: React.FC = () => {
  return (
    <section id="features" className="features-gradient py-24">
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
            <span className="gradient-text">Advanced Features</span> for Complete Security
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            SecureScout provides comprehensive security analysis with actionable insights to help you build more secure applications.
          </motion.p>
        </motion.div>
        
        <motion.div 
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.1 }}
          className="grid md:grid-cols-2 lg:grid-cols-3 gap-8"
        >
          {featureData.map((feature, index) => (
            <FeatureCard
              key={feature.title}
              feature={feature}
              index={index}
            />
          ))}
        </motion.div>
      </div>
    </section>
  );
};

interface FeatureCardProps {
  feature: {
    title: string;
    description: string;
    icon: React.ReactNode;
  };
  index: number;
}

const FeatureCard: React.FC<FeatureCardProps> = ({ feature, index }) => {
  return (
    <motion.div
      variants={fadeIn('up', 'spring', index * 0.1, 0.75)}
    >
      <GlassCard className="p-6 relative overflow-hidden group">
        <motion.div
          className="absolute inset-0 bg-primary/5 origin-left"
          initial={{ scaleX: 0 }}
          whileHover={{ scaleX: 1 }}
          transition={{ duration: 0.3 }}
        />
        <div className="relative z-10">
          <div className="w-12 h-12 rounded-lg bg-primary/10 flex items-center justify-center mb-4">
            <div className="text-primary">
              {feature.icon}
            </div>
          </div>
          <h3 className="text-xl font-heading font-semibold mb-2">{feature.title}</h3>
          <p className="text-muted-foreground">
            {feature.description}
          </p>
        </div>
      </GlassCard>
    </motion.div>
  );
};

export default Features;
