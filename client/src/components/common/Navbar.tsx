import React, { useState, useEffect } from "react";
import { Link, useLocation } from "wouter";
import { motion } from "framer-motion";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Menu, X, Shield } from "lucide-react";

const Navbar: React.FC = () => {
  const [isOpen, setIsOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const [location] = useLocation();

  // Handle scroll effect
  useEffect(() => {
    const handleScroll = () => {
      const isScrolled = window.scrollY > 10;
      if (isScrolled !== scrolled) {
        setScrolled(isScrolled);
      }
    };

    window.addEventListener("scroll", handleScroll);
    return () => {
      window.removeEventListener("scroll", handleScroll);
    };
  }, [scrolled]);

  const toggleMenu = () => setIsOpen(!isOpen);
  const closeMenu = () => setIsOpen(false);

  const isLandingPage = location === "/";

  return (
    <motion.nav
      initial={{ y: -100 }}
      animate={{ y: 0 }}
      transition={{ duration: 0.5 }}
      className={cn(
        "fixed z-40 w-full transition-all duration-300 backdrop-blur-md",
        scrolled || !isLandingPage
          ? "bg-background/80 border-b border-border"
          : "bg-transparent"
      )}
    >
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex justify-between h-16">
          <div className="flex items-center">
            <Link to="/" className="flex-shrink-0 flex items-center">
              <Shield className="h-8 w-8 text-primary" />
              <span className="ml-2 text-lg font-heading font-semibold">SecureScout</span>
            </Link>
          </div>

          {/* Desktop Navigation */}
          <div className="hidden md:flex md:items-center md:space-x-8">
            {isLandingPage ? (
              <>
                <a href="#features" className="text-foreground hover:text-primary transition-colors">
                  Features
                </a>
                <a href="#how-it-works" className="text-foreground hover:text-primary transition-colors">
                  How It Works
                </a>
                <a href="#dashboard" className="text-foreground hover:text-primary transition-colors">
                  Dashboard
                </a>
                <Link href="/repository-input">
                  <Button>Get Started</Button>
                </Link>
              </>
            ) : (
              <>
                <Link href="/" className="text-foreground hover:text-primary transition-colors">
                  Home
                </Link>
                <Link href="/dashboard" className="text-foreground hover:text-primary transition-colors">
                  Dashboard
                </Link>
                <Link href="/repository-input">
                  <Button>Analyze Repository</Button>
                </Link>
              </>
            )}
          </div>

          {/* Mobile menu button */}
          <div className="flex md:hidden items-center">
            <button
              type="button"
              onClick={toggleMenu}
              className="inline-flex items-center justify-center p-2 rounded-md text-foreground hover:text-primary"
              aria-expanded="false"
            >
              <span className="sr-only">Open main menu</span>
              {isOpen ? <X className="h-6 w-6" /> : <Menu className="h-6 w-6" />}
            </button>
          </div>
        </div>
      </div>

      {/* Mobile menu, show/hide based on menu state */}
      <div className={cn("md:hidden", isOpen ? "block" : "hidden")}>
        <div className="px-2 pt-2 pb-3 space-y-1 sm:px-3 bg-background/95 backdrop-blur-md">
          {isLandingPage ? (
            <>
              <a
                href="#features"
                onClick={closeMenu}
                className="block px-3 py-2 rounded-md text-base font-medium text-foreground hover:text-primary"
              >
                Features
              </a>
              <a
                href="#how-it-works"
                onClick={closeMenu}
                className="block px-3 py-2 rounded-md text-base font-medium text-foreground hover:text-primary"
              >
                How It Works
              </a>
              <a
                href="#dashboard"
                onClick={closeMenu}
                className="block px-3 py-2 rounded-md text-base font-medium text-foreground hover:text-primary"
              >
                Dashboard
              </a>
              <Link href="/repository-input" onClick={closeMenu}>
                <Button className="w-full mt-2">Get Started</Button>
              </Link>
            </>
          ) : (
            <>
              <Link
                href="/"
                onClick={closeMenu}
                className="block px-3 py-2 rounded-md text-base font-medium text-foreground hover:text-primary"
              >
                Home
              </Link>
              <Link
                href="/dashboard"
                onClick={closeMenu}
                className="block px-3 py-2 rounded-md text-base font-medium text-foreground hover:text-primary"
              >
                Dashboard
              </Link>
              <Link href="/repository-input" onClick={closeMenu}>
                <Button className="w-full mt-2">Analyze Repository</Button>
              </Link>
            </>
          )}
        </div>
      </div>
    </motion.nav>
  );
};

export default Navbar;
