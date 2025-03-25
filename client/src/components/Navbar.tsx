import React, { useState, useEffect } from "react";
import { Link, useLocation } from "wouter";
import { motion } from "framer-motion";
import { ShieldCheck, Menu, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { navVariants } from "@/lib/animation-variants";

const Navbar: React.FC = () => {
  const [location] = useLocation();
  const [scrolled, setScrolled] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    const handleScroll = () => {
      setScrolled(window.scrollY > 20);
    };

    window.addEventListener("scroll", handleScroll);
    return () => {
      window.removeEventListener("scroll", handleScroll);
    };
  }, []);

  return (
    <motion.nav 
      className={`fixed w-full z-40 backdrop-blur-md transition-colors duration-300 ${
        scrolled || mobileMenuOpen ? "glass border-b border-white/10" : "bg-transparent"
      }`}
      variants={navVariants}
      initial="hidden"
      animate="show"
    >
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex justify-between h-16">
          <div className="flex items-center">
            <div className="flex-shrink-0 flex items-center">
              <ShieldCheck className="h-8 w-8 text-primary" />
              <span className="ml-2 text-lg font-heading font-semibold">SecureScout</span>
            </div>
          </div>
          <div className="hidden md:flex md:items-center md:space-x-8">
            <a href="#features" className="text-text-light hover:text-primary transition-colors">Features</a>
            <a href="#how-it-works" className="text-text-light hover:text-primary transition-colors">How It Works</a>
            <a href="#dashboard" className="text-text-light hover:text-primary transition-colors">Dashboard</a>
            <Link href="/dashboard">
              <Button className="bg-primary hover:bg-primary-dark text-background-dark font-medium">
                Get Started
              </Button>
            </Link>
          </div>
          <div className="flex md:hidden items-center">
            <button 
              type="button" 
              className="inline-flex items-center justify-center p-2 rounded-md text-text-light hover:text-primary"
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            >
              {mobileMenuOpen ? (
                <X className="h-6 w-6" />
              ) : (
                <Menu className="h-6 w-6" />
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Mobile menu */}
      {mobileMenuOpen && (
        <motion.div 
          className="md:hidden glass border-t border-white/10"
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: "auto" }}
          exit={{ opacity: 0, height: 0 }}
          transition={{ duration: 0.3 }}
        >
          <div className="px-2 pt-2 pb-3 space-y-1 sm:px-3">
            <a 
              href="#features" 
              className="block px-3 py-2 rounded-md text-base font-medium text-text-light hover:text-primary hover:bg-white/5"
              onClick={() => setMobileMenuOpen(false)}
            >
              Features
            </a>
            <a 
              href="#how-it-works" 
              className="block px-3 py-2 rounded-md text-base font-medium text-text-light hover:text-primary hover:bg-white/5"
              onClick={() => setMobileMenuOpen(false)}
            >
              How It Works
            </a>
            <a 
              href="#dashboard" 
              className="block px-3 py-2 rounded-md text-base font-medium text-text-light hover:text-primary hover:bg-white/5"
              onClick={() => setMobileMenuOpen(false)}
            >
              Dashboard
            </a>
            <Link href="/dashboard">
              <a 
                className="block px-3 py-2 rounded-md text-base font-medium text-primary hover:bg-primary/10"
                onClick={() => setMobileMenuOpen(false)}
              >
                Get Started
              </a>
            </Link>
          </div>
        </motion.div>
      )}
    </motion.nav>
  );
};

export default Navbar;
