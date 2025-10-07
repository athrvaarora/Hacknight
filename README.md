# SecureScout: AI-Powered Security Analysis Platform

<div align="center">
  <img src="./public/favicon.svg" alt="SecureScout Logo" width="120" height="120" />
  
  <h3>AI-Powered Security Analysis for Software Repositories</h3>
</div>

SecureScout is a comprehensive security analysis platform that provides AI-powered vulnerability detection and intelligent remediation for software repositories. The platform combines advanced security agents with machine learning to identify vulnerabilities, simulate attacks in a controlled environment, and provide detailed remediation recommendations.

## System Overview

![Architecture Diagram](./docs/images/architecture-diagram.svg)

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Security Agents](#security-agents)
- [Setup and Installation](#setup-and-installation)
- [Usage](#usage)
- [API Reference](#api-reference)
- [Workflow](#workflow)
- [Contributing](#contributing)
- [License](#license)

## Features

- **AI-Powered Vulnerability Detection**: Uses OpenAI's powerful language models to analyze code and identify potential security issues.
- **Multi-Agent Security Analysis**: Leverages specialized security agents to detect different types of vulnerabilities.
- **Sandbox Deployment**: Automatically deploys repositories in an isolated environment for safe testing.
- **Attack Simulation**: Conducts controlled attack simulations against detected vulnerabilities.
- **Intelligent Remediation**: Provides AI-generated code fixes specific to the vulnerable code found.
- **Visualization Dashboard**: Displays comprehensive security metrics and vulnerability reports.
- **GitHub Integration**: Seamlessly analyzes public GitHub repositories.

## Architecture

SecureScout follows a modern web application architecture with a clear separation of concerns:

### Frontend
- React.js-based single-page application
- TanStack Query for data fetching
- Tailwind CSS with Shadcn UI components
- Framer Motion for animations
- Wouter for routing

### Backend
- Express.js API server
- Drizzle ORM with PostgreSQL
- Multi-agent system for security analysis
- OpenAI API integration for AI-powered analysis

### Database
- PostgreSQL for persistent storage
- Schema includes tables for users, repositories, vulnerabilities, and sandbox deployments

## Technology Stack

### Frontend
- **React**: UI component library
- **TypeScript**: Type-safe JavaScript
- **Tailwind CSS**: Utility-first CSS framework
- **Shadcn UI**: Component library
- **Framer Motion**: Animation library
- **TanStack Query**: Data fetching and caching
- **Recharts**: Data visualization
- **Wouter**: Routing

### Backend
- **Express.js**: Web server framework
- **TypeScript**: Type-safe JavaScript
- **Drizzle ORM**: Database ORM
- **PostgreSQL**: Relational database
- **OpenAI API**: AI-powered code analysis
- **Zod**: Schema validation

## Security Agents

SecureScout employs a multi-agent system to identify various security vulnerabilities:

![Security Agents Diagram](./docs/images/security-agents.svg)

1. **SQL Injection Agent**: Detects SQL injection vulnerabilities
2. **XSS Detection Agent**: Identifies cross-site scripting vulnerabilities
3. **CSRF Detection Agent**: Analyzes cross-site request forgery vulnerabilities
4. **Command Injection Agent**: Finds command injection vulnerabilities
5. **Path Traversal Agent**: Detects directory traversal issues
6. **XXE Detection Agent**: Identifies XML external entity vulnerabilities
7. **JWT Security Agent**: Analyzes JSON Web Token security issues
8. **DoS Protection Agent**: Checks for denial of service vulnerabilities
9. **SSRF Detection Agent**: Identifies server-side request forgery issues
10. **Host Header Injection Agent**: Detects host header injection vulnerabilities
11. **API Rate Limit Agent**: Identifies missing rate limiting on APIs
12. **NoSQL Injection Agent**: Analyzes NoSQL injection vulnerabilities
13. **LDAP Injection Agent**: Detects LDAP injection vulnerabilities
14. **Template Injection Agent**: Identifies template injection issues
15. **GraphQL Vulnerability Agent**: Analyzes GraphQL security vulnerabilities
16. **DNS Security Agent**: Detects DNS security issues
17. **Subdomain Takeover Agent**: Identifies potential subdomain takeover vulnerabilities
18. **Web Cache Poisoning Agent**: Detects web cache poisoning issues
19. **HTTP Request Smuggling Agent**: Analyzes request smuggling vulnerabilities
20. **Prototype Pollution Agent**: Identifies JavaScript prototype pollution issues
21. **Insecure Deserialization Agent**: Detects deserialization vulnerabilities

## Setup and Installation

### Prerequisites

- Node.js 18+ and NPM
- OpenAI API key
- PostgreSQL database (optional - for persistent storage)

### Local Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/yourusername/securescout.git
   cd securescout
   ```

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Set up environment variables:**
   
   Copy the example environment file:
   ```bash
   cp .env.example .env
   ```
   
   Edit `.env` and update the following variables:
   
   - **OPENAI_API_KEY** (required): Your OpenAI API key
     - Get it from: https://platform.openai.com/api-keys
     - Required for AI-powered vulnerability detection
   
   - **GITHUB_API_KEY** (optional): Your GitHub personal access token
     - Get it from: https://github.com/settings/tokens
     - Only required for analyzing private repositories
   
   - **DATABASE_URL** (optional): Your PostgreSQL connection string
     - Format: `postgresql://username:password@localhost:5432/securescout`
     - By default, the app uses in-memory storage (data is lost on restart)
     - Only needed if you want persistent storage

4. **Set up the database (optional):**
   
   If you want persistent storage, set up PostgreSQL:
   
   a. Create a PostgreSQL database:
   ```bash
   createdb securescout
   ```
   
   b. Add the DATABASE_URL to your `.env` file
   
   c. Initialize the schema:
   ```bash
   npm run db:push
   ```
   
   **Note:** You can skip this step for quick testing. The app will use in-memory storage by default.

5. **Start the development server:**
   ```bash
   npm run dev
   ```

6. **Access the application:**
   
   Open your browser and navigate to `http://localhost:5000`

## Usage

### Analyzing a Repository

1. Navigate to the home page and click "Get Started"
2. Enter a public GitHub repository URL in the format `https://github.com/owner/repository`
3. Submit the repository for analysis
4. View the analysis results on the dashboard

### Understanding the Dashboard

The dashboard provides comprehensive information about the security posture of the analyzed repository:

![Dashboard Example](./docs/images/vulnerability-dashboard.svg)

- **Overview**: Summary of vulnerabilities by severity and type
- **Vulnerabilities**: Detailed list of all discovered vulnerabilities
- **Sandbox**: Access to the deployed application in a sandbox environment
- **Attack Simulations**: Results of attack simulations against detected vulnerabilities
- **Remediation**: AI-generated recommendations to fix security issues

### Vulnerability Management

For each detected vulnerability, you can:

1. View detailed information about the vulnerability
2. See the vulnerable code snippet with highlighting
3. Access AI-generated remediation recommendations
4. Run attack simulations to validate the vulnerability
5. Track the status (open, in-progress, fixed)

## API Reference

SecureScout provides a RESTful API for integrating with other systems:

### Repositories

- `GET /api/repositories`: Get all analyzed repositories
- `GET /api/repositories/:id`: Get a specific repository by ID
- `POST /api/repositories`: Submit a new repository for analysis

### Vulnerabilities

- `GET /api/repositories/:id/vulnerabilities`: Get all vulnerabilities for a repository
- `PATCH /api/vulnerabilities/:id`: Update vulnerability status
- `GET /api/stats/vulnerabilities`: Get vulnerability statistics

### Sandbox

- `GET /api/repositories/:id/sandbox`: Get sandbox deployment for a repository
- `POST /api/repositories/:id/sandbox`: Create sandbox deployment
- `POST /api/sandbox/:sandboxId/attack/:vulnerabilityId`: Simulate attack on a vulnerability

## Workflow

SecureScout follows a four-step workflow for comprehensive security analysis:

![Security Workflow](./docs/images/security-workflow.svg)

1. **Repository Analysis**:
   - Clone GitHub repository
   - Parse and analyze codebase structure
   - Prepare for security scanning

2. **Sandbox Deployment**:
   - Deploy application in isolated environment
   - Set up necessary dependencies
   - Configure for testing

3. **Vulnerability Detection**:
   - Run multiple specialized security agents
   - Use AI to analyze code patterns
   - Identify potential security issues
   - Classify by severity and type

4. **Attack Simulation & Reporting**:
   - Conduct controlled attacks against vulnerabilities
   - Generate proof-of-concept exploits
   - Document attack vectors
   - Provide detailed remediation guidance

## Contributing

We welcome contributions to SecureScout! Please follow these steps:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-new-feature`
3. Commit your changes: `git commit -am 'Add some feature'`
4. Push to the branch: `git push origin feature/my-new-feature`
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

---

## Security Agents Implementation Details

### SQL Injection Agent

The SQL Injection Agent scans for potentially vulnerable database queries in the codebase. It looks for:

- Unsanitized user input in SQL queries
- String concatenation in query construction
- Missing prepared statements
- Insufficient parameter validation

![SQL Injection Example](./docs/images/code-vulnerability-example.svg)

Implementation:
```typescript
export const SqlInjectionAgent = {
  name: "SQL Injection Detection",
  description: "Detects potential SQL injection vulnerabilities in code",
  analyzeFile: async (filePath: string, content: string): Promise<InsertVulnerability[]> => {
    // Analysis logic...
  }
};
```

### XSS Detection Agent

The XSS Detection Agent identifies cross-site scripting vulnerabilities by analyzing:

- HTML generation from user input
- Insecure rendering in templates
- Missing output encoding
- Dangerous DOM manipulation patterns

Implementation:
```typescript
export const XssDetectionAgent = {
  name: "Cross-Site Scripting Detection",
  description: "Detects potential XSS vulnerabilities in code",
  analyzeFile: async (filePath: string, content: string): Promise<InsertVulnerability[]> => {
    // Analysis logic...
  }
};
```

### DoS Protection Agent

The DoS Protection Agent analyzes the codebase for patterns that could lead to denial of service vulnerabilities:

- Missing request rate limiting
- Inefficient algorithm implementations
- Unbounded resource allocation
- Unchecked recursive functions
- Vulnerable regular expressions (ReDoS)

Implementation:
```typescript
export const DosProtectionAgent = {
  name: "Denial of Service Protection",
  description: "Detects potential DoS vulnerabilities in code",
  analyzeFile: async (filePath: string, content: string): Promise<InsertVulnerability[]> => {
    // Analysis logic...
  }
};
```

---

## Project Structure

```
securescout/
├── client/             # Frontend code
│   ├── src/
│   │   ├── components/ # React components
│   │   ├── hooks/      # Custom React hooks
│   │   ├── lib/        # Utility functions
│   │   ├── pages/      # Page components
│   │   ├── App.tsx     # Main application component
│   │   └── main.tsx    # Entry point
│   └── index.html      # HTML template
├── server/             # Backend code
│   ├── services/       # Service modules
│   │   ├── ai-analyzer.ts    # AI integration
│   │   ├── github.ts         # GitHub integration
│   │   ├── sandbox.ts        # Sandbox deployment
│   │   └── security_agents/  # Security agents
│   ├── index.ts        # Server entry point
│   ├── routes.ts       # API routes
│   └── storage.ts      # Data storage interface
├── shared/             # Shared code
│   └── schema.ts       # Database schema
├── public/             # Static files
│   ├── favicon.ico     # Favicon
│   └── favicon.svg     # SVG favicon
├── drizzle.config.ts   # Drizzle ORM configuration
├── package.json        # Project dependencies
└── README.md           # Project documentation
```

## Roadmap

Future enhancements planned for SecureScout:

1. **Integration with CI/CD pipelines** for automated security scanning
2. **Expanded language support** beyond JavaScript/TypeScript
3. **Custom security policy enforcement** based on organization requirements
4. **Team collaboration features** for security reviews
5. **Compliance reporting** for regulatory requirements (GDPR, HIPAA, etc.)
6. **Machine learning model training** on organization-specific vulnerabilities
7. **Real-time monitoring** of deployed applications
8. **Supply chain security analysis** for dependencies
9. **Binary analysis capabilities** for compiled code
10. **Mobile application security scanning**

---

Created with ❤️ by the SecureScout team