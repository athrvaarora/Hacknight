import React from "react";
import { motion } from "framer-motion";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { GlassCard } from "@/components/ui/glass-card";
import { CardTitle, CardHeader, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { 
  Form, 
  FormControl, 
  FormField, 
  FormItem, 
  FormLabel, 
  FormMessage 
} from "@/components/ui/form";
import { useToast } from "@/hooks/use-toast";
import { useMutation } from "@tanstack/react-query";
import { submitRepository } from "@/lib/api";
import { useLocation } from "wouter";
import { githubUrlSchema } from "@shared/schema";
import { fadeIn, staggerContainer } from "@/lib/animation-variants";
import { AlertCircle, Check, GitFork, ShieldCheck } from "lucide-react";

const formSchema = githubUrlSchema;

const RepositoryForm: React.FC = () => {
  const { toast } = useToast();
  const [_, setLocation] = useLocation();
  
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      url: ""
    }
  });
  
  const { mutate, isPending } = useMutation({
    mutationFn: submitRepository,
    onSuccess: (data) => {
      toast({
        title: "Repository submitted",
        description: "Your repository has been submitted for security analysis.",
        variant: "default",
      });
      setLocation(`/dashboard/${data.id}`);
    },
    onError: (error) => {
      toast({
        title: "Error",
        description: error instanceof Error ? error.message : "Failed to submit repository. Please try again.",
        variant: "destructive",
      });
    }
  });
  
  const onSubmit = (values: z.infer<typeof formSchema>) => {
    mutate(values);
  };
  
  return (
    <motion.div
      variants={staggerContainer(0.1, 0.1)}
      initial="hidden"
      animate="show"
      className="max-w-3xl mx-auto py-12"
    >
      <motion.div variants={fadeIn('down', 'tween', 0.2, 0.8)}>
        <h1 className="text-3xl font-bold mb-2 text-center">Repository Security Analysis</h1>
        <p className="text-muted-foreground text-center mb-8">
          Enter your GitHub repository URL to begin the security analysis process
        </p>
      </motion.div>
      
      <motion.div variants={fadeIn('up', 'tween', 0.3, 0.8)}>
        <GlassCard className="p-6">
          <CardHeader className="px-0 pt-0">
            <CardTitle>Analyze Repository</CardTitle>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            <Form {...form}>
              <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-6">
                <FormField
                  control={form.control}
                  name="url"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>GitHub Repository URL</FormLabel>
                      <FormControl>
                        <Input 
                          placeholder="https://github.com/username/repository" 
                          {...field} 
                          disabled={isPending}
                        />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                
                <div className="flex justify-end">
                  <Button 
                    type="submit" 
                    className="w-full sm:w-auto"
                    disabled={isPending}
                  >
                    {isPending ? (
                      <>
                        <div className="mr-2 h-4 w-4 animate-spin rounded-full border-2 border-background border-t-transparent"></div>
                        Analyzing...
                      </>
                    ) : (
                      <>Analyze Repository</>
                    )}
                  </Button>
                </div>
              </form>
            </Form>
            
            <div className="mt-8 border-t border-white/10 pt-6">
              <h3 className="text-sm font-medium mb-4">What we check for</h3>
              
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <FeaturePoint
                  icon={<ShieldCheck className="h-5 w-5 text-primary" />}
                  title="Security Vulnerabilities"
                  description="Identification of SQL injections, XSS, CSRF, and OWASP Top 10 issues."
                />
                
                <FeaturePoint
                  icon={<GitFork className="h-5 w-5 text-primary" />}
                  title="Code Quality Issues"
                  description="Detection of insecure coding patterns and poor security practices."
                />
                
                <FeaturePoint
                  icon={<AlertCircle className="h-5 w-5 text-primary" />}
                  title="Dependency Scanning"
                  description="Checking for vulnerable dependencies and outdated packages."
                />
                
                <FeaturePoint
                  icon={<Check className="h-5 w-5 text-primary" />}
                  title="Remediation Suggestions"
                  description="Detailed fix recommendations for each identified vulnerability."
                />
              </div>
              
              <div className="mt-6 flex items-center">
                <div className="text-xs text-muted-foreground flex items-center">
                  <svg className="h-4 w-4 mr-1 text-primary" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                  Only public repositories are supported at this time.
                </div>
              </div>
            </div>
          </CardContent>
        </GlassCard>
      </motion.div>
    </motion.div>
  );
};

interface FeaturePointProps {
  icon: React.ReactNode;
  title: string;
  description: string;
}

const FeaturePoint: React.FC<FeaturePointProps> = ({ 
  icon, 
  title, 
  description 
}) => {
  return (
    <div className="flex items-start space-x-3">
      <div className="flex-shrink-0 mt-1">
        {icon}
      </div>
      <div>
        <h4 className="text-sm font-medium">{title}</h4>
        <p className="text-xs text-muted-foreground">
          {description}
        </p>
      </div>
    </div>
  );
};

export default RepositoryForm;
