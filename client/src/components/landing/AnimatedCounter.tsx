import React, { useState, useEffect, useRef } from "react";
import { motion } from "framer-motion";

interface AnimatedCounterProps {
  value: number;
  duration?: number;
  className?: string;
  formatter?: (value: number) => string;
}

const AnimatedCounter: React.FC<AnimatedCounterProps> = ({
  value,
  duration = 2,
  className = "",
  formatter = (val) => val.toString(),
}) => {
  const [count, setCount] = useState(0);
  const countRef = useRef(0);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    if (timerRef.current) {
      clearInterval(timerRef.current);
    }

    // Reset countRef when value changes
    countRef.current = 0;
    setCount(0);

    const step = Math.ceil(value / (duration * 60));
    
    timerRef.current = window.setInterval(() => {
      countRef.current = Math.min(countRef.current + step, value);
      setCount(countRef.current);
      
      if (countRef.current >= value) {
        if (timerRef.current) clearInterval(timerRef.current);
      }
    }, 1000 / 60); // 60fps

    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [value, duration]);

  return (
    <motion.span
      className={className}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
    >
      {formatter(count)}
    </motion.span>
  );
};

export default AnimatedCounter;
