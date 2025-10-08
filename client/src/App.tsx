import { Switch, Route } from "wouter";
import { queryClient } from "./lib/queryClient";
import { QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import NotFound from "@/pages/not-found";
import Home from "@/pages/Home";
import Dashboard from "@/pages/Dashboard";
import { useToast } from "@/hooks/use-toast";
import { useEffect } from "react";

function Router() {
  return (
    <Switch>
      <Route path="/" component={Dashboard} />
      <Route path="/dashboard" component={Dashboard} />
      <Route path="/dashboard/:id" component={Dashboard} />
      <Route component={NotFound} />
    </Switch>
  );
}

function App() {
  // Add scroll indicator element
  useEffect(() => {
    if (!document.getElementById('scroll-progress')) {
      const scrollIndicator = document.createElement('div');
      scrollIndicator.id = 'scroll-progress';
      scrollIndicator.className = 'scroll-indicator';
      document.body.appendChild(scrollIndicator);
    }
    
    return () => {
      const scrollIndicator = document.getElementById('scroll-progress');
      if (scrollIndicator) {
        scrollIndicator.remove();
      }
    };
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      <Router />
      <Toaster />
    </QueryClientProvider>
  );
}

export default App;
