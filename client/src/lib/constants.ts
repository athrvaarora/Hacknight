export const STOCK_IMAGES = {
  SECURITY_CONCEPT: [
    "https://images.unsplash.com/photo-1563986768609-322da13575f3?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1614064641938-3bbee52942c7?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1510511459019-5dda7724fd87?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1526374965328-7f61d4dc18c5?auto=format&fit=crop&w=600&h=400"
  ],
  CODE_ANALYSIS: [
    "https://images.unsplash.com/photo-1555949963-aa79dcee981c?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1542831371-29b0f74f9713?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1517694712202-14dd9538aa97?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1526374870839-e155464bb9b2?auto=format&fit=crop&w=600&h=400"
  ],
  WORKFLOW_DIAGRAMS: [
    "https://images.unsplash.com/photo-1571171637578-41bc2dd41cd2?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1551288049-bebda4e38f71?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1454165205744-3b78555e5572?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1553877522-43269d4ea984?auto=format&fit=crop&w=600&h=400"
  ],
  DASHBOARD_UI: [
    "https://images.unsplash.com/photo-1460925895917-afdab827c52f?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1581094288338-2314dddb7ece?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1542744095-291d1f67b221?auto=format&fit=crop&w=600&h=400",
    "https://images.unsplash.com/photo-1557426272-fc759fdf7a8d?auto=format&fit=crop&w=600&h=400"
  ]
};

export const FEATURES = [
  {
    title: "Codebase Analysis",
    description: "AI-powered scanning of your entire repository to identify potential security vulnerabilities and code quality issues.",
    icon: "ClipboardList"
  },
  {
    title: "Sandbox Deployment",
    description: "Automatically deploy your application in an isolated environment to test functionality and identify runtime vulnerabilities.",
    icon: "Cloud"
  },
  {
    title: "Vulnerability Detection",
    description: "Identify security weaknesses including SQL injection, XSS, CSRF, and other OWASP Top 10 vulnerabilities.",
    icon: "ShieldAlert"
  },
  {
    title: "Live Attack Simulation",
    description: "Run real-world attack scenarios against your deployed application to test its resilience in a safe environment.",
    icon: "Eye"
  },
  {
    title: "Remediation Suggestions",
    description: "Get detailed, actionable remediation steps for each detected vulnerability with code examples to fix the issues.",
    icon: "ShieldCheck"
  },
  {
    title: "Detailed Reports",
    description: "Comprehensive security reports with severity ratings, vulnerability descriptions, and compliance status.",
    icon: "BarChart2"
  }
];

export const HOW_IT_WORKS_STEPS = [
  {
    title: "Repository Analysis",
    description: "Provide your public GitHub repository URL. Our AI agent will clone the repository and analyze the entire codebase to understand its structure."
  },
  {
    title: "Sandbox Deployment",
    description: "The application is automatically deployed in an isolated sandbox environment where you can see it running in real-time."
  },
  {
    title: "Vulnerability Detection",
    description: "Our AI analyzes the codebase for potential security vulnerabilities, identifying weak points and suggesting fixes."
  },
  {
    title: "Attack Simulation & Reporting",
    description: "We run various attack simulations against the deployed application and provide a comprehensive security report with remediation suggestions."
  }
];

export const TESTIMONIALS = [
  {
    quote: "SecureScout has transformed our security workflow. We've been able to catch critical vulnerabilities before they made it to production, saving us countless hours of remediation work.",
    name: "Sarah Chen",
    title: "Security Lead, TechCorp"
  },
  {
    quote: "The sandbox environment is brilliant. Being able to see our application running while testing for vulnerabilities gives us a much clearer picture of our security posture.",
    name: "Alex Johnson",
    title: "CTO, StartupX"
  },
  {
    quote: "I appreciate how detailed the remediation suggestions are. They've helped our team not just fix issues but also understand why they're problems in the first place.",
    name: "Miguel Santos",
    title: "DevOps Engineer, EnterpriseCloud"
  }
];

export const FAQ_ITEMS = [
  {
    question: "How does SecureScout analyze my code?",
    answer: "SecureScout uses advanced AI to scan your codebase for known vulnerability patterns, insecure coding practices, and potential security issues. It analyzes your code both statically and dynamically during runtime in the sandbox environment."
  },
  {
    question: "Is my code secure when uploaded for analysis?",
    answer: "Yes, we take security seriously. Your code is analyzed in an isolated, ephemeral environment that is destroyed after analysis. We never store your source code and all communication is encrypted."
  },
  {
    question: "What programming languages are supported?",
    answer: "We currently support JavaScript, TypeScript, Python, Java, Ruby, Go, PHP, and C#. We're continuously adding support for more languages based on user feedback."
  },
  {
    question: "Can SecureScout integrate with my CI/CD pipeline?",
    answer: "Yes, we offer integrations with popular CI/CD platforms including GitHub Actions, GitLab CI, Jenkins, and CircleCI. This allows you to automatically scan your code during your build process."
  },
  {
    question: "How does the sandbox environment work?",
    answer: "Our sandbox environment is a containerized instance where your application is deployed. It's completely isolated from other systems and the internet, ensuring that any security testing is contained and safe."
  }
];
