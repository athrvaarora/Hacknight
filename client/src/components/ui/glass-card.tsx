import React from "react";
import { motion, MotionProps } from "framer-motion";
import { cn } from "@/lib/utils";

interface GlassCardProps extends React.HTMLAttributes<HTMLDivElement>, MotionProps {
  children: React.ReactNode;
  className?: string;
  hoverEffect?: boolean;
}

const GlassCard = React.forwardRef<HTMLDivElement, GlassCardProps>(
  ({ children, className, hoverEffect = true, ...props }, ref) => {
    const glassVariants = {
      initial: {},
      hover: hoverEffect 
        ? {
            boxShadow: "0 10px 25px -5px rgba(0, 0, 0, 0.1), 0 8px 10px -6px rgba(0, 0, 0, 0.1)",
            borderColor: "rgba(255, 255, 255, 0.15)",
            scale: 1.01,
            transition: {
              duration: 0.2
            }
          }
        : {}
    };

    return (
      <motion.div
        ref={ref}
        className={cn(
          "glass rounded-xl border border-white/10 backdrop-blur-md",
          className
        )}
        initial="initial"
        whileHover="hover"
        variants={glassVariants}
        {...props}
      >
        {children}
      </motion.div>
    );
  }
);

GlassCard.displayName = "GlassCard";

export { GlassCard };
