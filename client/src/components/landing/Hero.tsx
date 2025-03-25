import React from "react";
import { motion } from "framer-motion";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Check, ShieldCheck, Zap } from "lucide-react";
import { fadeIn, staggerContainer, textVariant, zoomIn, slideIn } from "@/lib/animation-variants";
import { GlassCard } from "@/components/ui/glass-card";

const Hero: React.FC = () => {
  return (
    <section className="hero-gradient min-h-screen pt-20 flex items-center">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16">
        <motion.div 
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.25 }}
          className="grid md:grid-cols-2 gap-12 items-center"
        >
          <motion.div variants={fadeIn('right', 'tween', 0.2, 1)} className="space-y-6">
            <motion.h1 variants={textVariant(0.3)} className="text-4xl sm:text-5xl lg:text-6xl font-heading font-bold">
              <span className="gradient-text">AI-Powered</span> Repository Security Analysis
            </motion.h1>
            <motion.p variants={textVariant(0.4)} className="text-lg sm:text-xl text-muted-foreground">
              Automatically scan your code for vulnerabilities, deploy in a sandbox environment, and get detailed remediation suggestions.
            </motion.p>
            <motion.div 
              variants={fadeIn('up', 'tween', 0.5, 1)}
              className="flex flex-col sm:flex-row space-y-4 sm:space-y-0 sm:space-x-4 pt-4"
            >
              <Link href="/dashboard">
                <Button className="px-6 py-3 h-auto bg-primary hover:bg-primary-dark text-background-dark font-medium text-center">
                  Analyze Your Repository
                </Button>
              </Link>
              <Button 
                variant="outline" 
                className="px-6 py-3 h-auto border-primary/30 hover:bg-white/5 transition-all text-foreground font-medium text-center"
                asChild
              >
                <a href="#how-it-works">See How It Works</a>
              </Button>
            </motion.div>
            <motion.div 
              variants={fadeIn('up', 'tween', 0.6, 1)}
              className="flex items-center space-x-4 pt-2"
            >
              <div className="flex -space-x-2">
                <div className="w-8 h-8 rounded-full bg-background-light flex items-center justify-center">
                  <Check className="h-4 w-4 text-primary" />
                </div>
                <div className="w-8 h-8 rounded-full bg-background-light flex items-center justify-center">
                  <Zap className="h-4 w-4 text-primary" />
                </div>
                <div className="w-8 h-8 rounded-full bg-background-light flex items-center justify-center">
                  <ShieldCheck className="h-4 w-4 text-primary" />
                </div>
              </div>
              <p className="text-sm text-muted-foreground">
                Used by <span className="font-medium text-foreground">5,000+</span> security teams worldwide
              </p>
            </motion.div>
          </motion.div>
          
          <motion.div 
            variants={zoomIn(0.4, 1)}
            className="relative"
          >
            <motion.div
              variants={floatingAnimation}
              animate="visible"
              initial="hidden"
            >
              <GlassCard className="p-1">
                <img 
                  src="https://cdn.pixabay.com/photo/2016/11/19/14/00/code-1839406_1280.jpg" 
                  alt="Code Analysis Visualization" 
                  className="rounded-lg w-full h-auto"
                />
              </GlassCard>
              
              <motion.div 
                variants={slideIn('left', 'tween', 0.5, 1)}
                className="absolute -bottom-8 -left-8 glass rounded-lg p-4 max-w-[240px] shadow-lg"
              >
                <div className="flex items-center space-x-3">
                  <div className="w-8 h-8 bg-green-500 rounded-full flex items-center justify-center">
                    <Check className="h-4 w-4 text-background-dark" />
                  </div>
                  <div>
                    <p className="text-sm font-medium">Vulnerabilities detected</p>
                    <p className="text-xs text-muted-foreground">12 issues identified</p>
                  </div>
                </div>
              </motion.div>
              
              <motion.div 
                variants={slideIn('right', 'tween', 0.7, 1)}
                className="absolute -top-6 -right-6 glass rounded-lg p-4 max-w-[240px] shadow-lg"
              >
                <div className="flex items-center space-x-3">
                  <div className="w-8 h-8 bg-primary rounded-full flex items-center justify-center">
                    <ShieldCheck className="h-4 w-4 text-background-dark" />
                  </div>
                  <div>
                    <p className="text-sm font-medium">AI-powered analysis</p>
                    <p className="text-xs text-muted-foreground">Real-time security scanning</p>
                  </div>
                </div>
              </motion.div>
            </motion.div>
          </motion.div>
        </motion.div>
        
        <motion.div 
          variants={fadeIn('up', 'tween', 0.8, 1)}
          initial="hidden"
          whileInView="show"
          className="absolute bottom-8 left-1/2 transform -translate-x-1/2 flex flex-col items-center"
        >
          <p className="text-sm text-muted-foreground mb-2">Scroll to explore</p>
          <motion.div
            animate={{ y: [0, 10, 0] }}
            transition={{ repeat: Infinity, duration: 1.5 }}
          >
            <svg className="h-6 w-6 text-primary" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 14l-7 7m0 0l-7-7m7 7V3" />
            </svg>
          </motion.div>
        </motion.div>
      </div>
    </section>
  );
};

// Animation for floating elements
const floatingAnimation = {
  hidden: { y: 0 },
  visible: {
    y: [0, -10, 0],
    transition: { 
      repeat: Infinity, 
      duration: 3,
      ease: "easeInOut"
    }
  }
};

export default Hero;
