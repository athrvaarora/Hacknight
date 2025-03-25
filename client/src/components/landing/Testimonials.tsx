import React from "react";
import { motion } from "framer-motion";
import { GlassCard } from "@/components/ui/glass-card";
import { fadeIn, staggerContainer, textVariant } from "@/lib/animation-variants";

const testimonials = [
  {
    quote: "SecureScout has transformed our security workflow. We've been able to catch critical vulnerabilities before they made it to production, saving us countless hours of remediation work.",
    name: "Sarah Chen",
    position: "Security Lead, TechCorp"
  },
  {
    quote: "The sandbox environment is brilliant. Being able to see our application running while testing for vulnerabilities gives us a much clearer picture of our security posture.",
    name: "Alex Johnson",
    position: "CTO, StartupX"
  },
  {
    quote: "I appreciate how detailed the remediation suggestions are. They've helped our team not just fix issues but also understand why they're problems in the first place.",
    name: "Miguel Santos",
    position: "DevOps Engineer, EnterpriseCloud"
  }
];

const Testimonials: React.FC = () => {
  return (
    <section className="py-24 bg-background-light">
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
            <span className="gradient-text">Trusted By</span> Security Teams
          </motion.h2>
          <motion.p 
            variants={fadeIn('up', 'tween', 0.3, 1)}
            className="text-lg text-muted-foreground max-w-3xl mx-auto"
          >
            Here's what our users say about SecureScout's security analysis capabilities.
          </motion.p>
        </motion.div>
        
        <motion.div 
          variants={staggerContainer(0.1, 0.1)}
          initial="hidden"
          whileInView="show"
          viewport={{ once: false, amount: 0.15 }}
          className="grid md:grid-cols-3 gap-8"
        >
          {testimonials.map((testimonial, index) => (
            <TestimonialCard
              key={testimonial.name}
              testimonial={testimonial}
              index={index}
            />
          ))}
        </motion.div>
      </div>
    </section>
  );
};

interface TestimonialCardProps {
  testimonial: {
    quote: string;
    name: string;
    position: string;
  };
  index: number;
}

const TestimonialCard: React.FC<TestimonialCardProps> = ({ testimonial, index }) => {
  return (
    <motion.div
      variants={fadeIn('up', 'spring', index * 0.1, 0.75)}
    >
      <GlassCard className="p-6 relative h-full">
        <div className="absolute -top-4 -right-4 text-5xl text-primary/20">"</div>
        <div className="relative z-10 h-full flex flex-col">
          <p className="text-muted-foreground mb-6 flex-grow">
            {testimonial.quote}
          </p>
          <div className="flex items-center space-x-4 mt-auto">
            <div className="w-12 h-12 rounded-full bg-background flex items-center justify-center overflow-hidden">
              <img 
                src={`https://randomuser.me/api/portraits/${index % 2 ? 'women' : 'men'}/${index + 10}.jpg`} 
                alt={testimonial.name}
                className="w-full h-full object-cover"
              />
            </div>
            <div>
              <h4 className="font-medium">{testimonial.name}</h4>
              <p className="text-sm text-muted-foreground">{testimonial.position}</p>
            </div>
          </div>
        </div>
      </GlassCard>
    </motion.div>
  );
};

export default Testimonials;
