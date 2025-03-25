import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { Button } from "@/components/ui/button";
import { Link } from "wouter";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";

const CTA: React.FC = () => {
  return (
    <section className="py-24 hero-gradient">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <motion.div
          variants={fadeIn('up', 'tween', 0.3, 0.75)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.25 }}
        >
          <GlassCard className="p-8 shadow-2xl max-w-4xl mx-auto text-center">
            <motion.h2 
              variants={textVariant(0.2)}
              className="text-3xl sm:text-4xl font-heading font-bold mb-4"
            >
              Ready to Secure Your Application?
            </motion.h2>
            <motion.p 
              variants={fadeIn('up', 'tween', 0.3, 1)}
              className="text-lg text-muted-foreground max-w-2xl mx-auto mb-8"
            >
              Start analyzing your code today and discover potential security vulnerabilities before attackers do.
            </motion.p>
            <motion.div 
              variants={staggerContainer(0.1, 0.1)}
              className="flex flex-col sm:flex-row justify-center space-y-4 sm:space-y-0 sm:space-x-4"
            >
              <Link href="/dashboard">
                <Button className="px-6 py-6 h-auto bg-primary hover:bg-primary-dark transition-colors text-background-dark font-medium">
                  Get Started for Free
                </Button>
              </Link>
              <Button 
                variant="outline" 
                className="px-6 py-6 h-auto border-primary/30 hover:bg-white/5 transition-all text-foreground font-medium"
              >
                Schedule a Demo
              </Button>
            </motion.div>
          </GlassCard>
        </motion.div>
      </div>
    </section>
  );
};

export default CTA;
