import React, { useState } from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";

const faqs = [
  {
    question: "How does SecureScout analyze my code?",
    answer: "SecureScout uses advanced AI to scan your codebase for known vulnerability patterns, insecure coding practices, and potential security issues. It analyzes your code both statically and dynamically during runtime in the sandbox environment."
  },
  {
    question: "Is my code secure when uploaded for analysis?",
    answer: "Yes, your code is processed in a secure, isolated environment. We don't store your source code beyond the analysis period, and all deployments are in ephemeral sandboxes that are destroyed after analysis is complete."
  },
  {
    question: "What programming languages are supported?",
    answer: "We currently support JavaScript/TypeScript, Python, Ruby, Java, Go, and PHP. Additional languages are being added regularly based on user demand."
  },
  {
    question: "Can SecureScout integrate with my CI/CD pipeline?",
    answer: "Yes, we provide API endpoints and webhooks that can be integrated with popular CI/CD tools like GitHub Actions, GitLab CI, Jenkins, and CircleCI. This allows you to automatically scan your code during your build process."
  },
  {
    question: "How does the sandbox environment work?",
    answer: "When you submit your repository, we build and deploy your application in an isolated container environment. This deployment is accessible only to you and allows us to test runtime behavior and simulate attacks against a live instance of your application."
  }
];

const FAQ: React.FC = () => {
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
            <span className="gradient-text">Frequently Asked</span> Questions
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            Everything you need to know about SecureScout and how it can help secure your applications.
          </motion.p>
        </motion.div>
        
        <motion.div
          variants={fadeIn('up', 'tween', 0.4, 0.75)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.15 }}
        >
          <GlassCard className="p-6 shadow-xl max-w-3xl mx-auto">
            <Accordion type="single" collapsible className="space-y-4">
              {faqs.map((faq, index) => (
                <AccordionItem key={index} value={`item-${index}`} className="border-b border-white/10 pb-4 last:border-0 last:pb-0">
                  <AccordionTrigger className="text-lg font-heading font-medium hover:text-primary transition-colors">
                    {faq.question}
                  </AccordionTrigger>
                  <AccordionContent className="text-muted-foreground pt-2">
                    {faq.answer}
                  </AccordionContent>
                </AccordionItem>
              ))}
            </Accordion>
          </GlassCard>
        </motion.div>
      </div>
    </section>
  );
};

export default FAQ;
