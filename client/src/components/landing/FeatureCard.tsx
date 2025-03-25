import React from "react";
import { motion } from "framer-motion";
import { cn } from "@/lib/utils";
import { cardHover } from "@/lib/framer-animations";
import { LucideIcon } from "lucide-react";
import * as LucideIcons from "lucide-react";

interface FeatureCardProps {
  title: string;
  description: string;
  icon: string;
  className?: string;
}

const FeatureCard: React.FC<FeatureCardProps> = ({
  title,
  description,
  icon,
  className,
}) => {
  // Dynamically get the icon component from Lucide Icons
  const IconComponent = (LucideIcons as Record<string, LucideIcon>)[icon] || LucideIcons.FileText;

  return (
    <motion.div
      initial="rest"
      whileHover="hover"
      variants={cardHover}
      className={cn(
        "relative overflow-hidden group rounded-xl p-6 bg-white/5 backdrop-blur-sm border border-white/10 hover:shadow-lg transition-shadow",
        className
      )}
    >
      <div className="absolute inset-0 bg-primary/5 transform scale-x-0 group-hover:scale-x-100 transition-transform origin-left"></div>
      <div className="relative z-10">
        <div className="w-12 h-12 rounded-lg bg-primary/10 flex items-center justify-center mb-4">
          <IconComponent className="h-6 w-6 text-primary" />
        </div>
        <h3 className="text-xl font-heading font-semibold mb-2">{title}</h3>
        <p className="text-muted-foreground">{description}</p>
      </div>
    </motion.div>
  );
};

export default FeatureCard;
