# SecureScout: AI-Powered Security Analysis Platform

## Overview

SecureScout is an AI-powered security analysis platform that analyzes GitHub repositories for security vulnerabilities using multi-agent architecture. The platform leverages OpenAI's language models to perform deep code analysis, deploys repositories in isolated sandbox environments for testing, and provides intelligent remediation recommendations. It features a React-based dashboard for visualizing security findings and tracking vulnerability status.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Frontend Architecture

**Technology Stack:**
- **Framework:** React.js with TypeScript for type safety
- **Routing:** Wouter for lightweight client-side routing
- **State Management:** TanStack Query (React Query) for server state management
- **UI Components:** Shadcn UI built on Radix UI primitives
- **Styling:** Tailwind CSS with custom theme configuration
- **Animations:** Framer Motion for smooth transitions and interactions

**Design Patterns:**
- Component-based architecture with reusable UI components
- Custom hooks for common functionality (toast notifications, mobile detection)
- API abstraction layer separating data fetching logic from components
- Type-safe API communication using TypeScript interfaces

### Backend Architecture

**Technology Stack:**
- **Runtime:** Node.js with Express.js REST API server
- **Language:** TypeScript with ES modules
- **Database ORM:** Drizzle ORM for type-safe database operations
- **Database:** PostgreSQL (via Neon serverless)
- **Build Tool:** esbuild for production builds, tsx for development

**Core Services:**

1. **Multi-Agent Security Analysis System:**
   - Specialized agents for different vulnerability types (SQL injection, XSS, CSRF, command injection, etc.)
   - Each agent implements pattern-based detection combined with AI validation
   - 20+ security agents covering OWASP Top 10 and advanced vulnerabilities
   - Agent orchestration through GitHubAnalyzer service

2. **AI Analysis Service:**
   - OpenAI GPT-4o integration for contextual code analysis
   - Validates pattern-based detections with AI reasoning
   - Provides detailed explanations and confidence scoring
   - Generates context-aware remediation recommendations

3. **Sandbox Deployment Service:**
   - Isolated environment deployment for safe testing
   - Repository cloning and setup automation
   - Deployment status tracking and logging
   - Resource isolation using temporary directories

4. **GitHub Integration:**
   - GitHub API client for repository access
   - Content fetching and analysis orchestration
   - Repository metadata extraction
   - File filtering for security-relevant code

**Data Flow:**
1. User submits GitHub repository URL via frontend
2. Backend validates URL and creates repository record
3. GitHubAnalyzer fetches repository contents from GitHub
4. Multi-agent system analyzes code files in parallel
5. AI analyzer validates and enhances vulnerability findings
6. Sandbox service deploys repository for runtime testing
7. Results stored in database and surfaced through REST API
8. Frontend polls for updates and displays findings

### Database Schema

**Tables:**

1. **users:** User authentication and account management
2. **repositories:** GitHub repository tracking with analysis status
3. **vulnerabilities:** Detected security issues with severity, location, and remediation
4. **sandboxDeployments:** Sandbox environment deployment tracking and logs

**Key Fields:**
- Vulnerability tracking includes file path, line numbers, code snippets, and AI-generated remediation
- Status fields enable workflow tracking (pending → analyzing → complete)
- Timestamp tracking for analysis duration metrics

### API Structure

**REST Endpoints:**

- `GET /api/repositories` - List all analyzed repositories
- `GET /api/repositories/:id` - Get specific repository details
- `POST /api/repositories` - Submit new repository for analysis
- `GET /api/repositories/:id/vulnerabilities` - Get vulnerabilities for repository
- `GET /api/repositories/:id/sandbox` - Get sandbox deployment status
- `PATCH /api/vulnerabilities/:id` - Update vulnerability status
- `POST /api/sandbox/:id/attack/:vulnerabilityId` - Simulate attack on vulnerability

**Response Patterns:**
- JSON responses with consistent error handling
- Status codes: 200 (success), 400 (validation), 404 (not found), 500 (server error)
- Real-time updates via client-side polling (2-second intervals)

### Security Agent Architecture

**Agent Interface:**
- Each agent implements `AnalysisAgent` interface with `analyzeFile` method
- Agents are stateless and can run in parallel
- Return array of `InsertVulnerability` objects

**Detection Approach:**
1. **Pattern-based detection:** Regex patterns identify suspicious code
2. **Context analysis:** Examine surrounding code for safety measures
3. **AI validation:** OpenAI analyzes context and confirms vulnerabilities
4. **Remediation generation:** Language-specific fix recommendations

**Covered Vulnerability Categories:**
- Injection attacks (SQL, NoSQL, Command, LDAP, Template)
- Client-side vulnerabilities (XSS, CSRF)
- Authentication/Authorization (JWT, IDOR)
- Server-side issues (SSRF, XXE, Deserialization)
- Infrastructure (DoS, Rate Limiting, DNS Security)
- Advanced attacks (Request Smuggling, Cache Poisoning, Host Header Injection)

## External Dependencies

### Third-Party Services

1. **OpenAI API (GPT-4o)**
   - **Purpose:** AI-powered code analysis and vulnerability validation
   - **Authentication:** API key via `OPENAI_API_KEY` environment variable
   - **Usage:** Context-aware vulnerability detection and remediation generation

2. **GitHub API**
   - **Purpose:** Repository content fetching and metadata extraction
   - **Authentication:** Personal access token via `GITHUB_API_KEY` environment variable
   - **Endpoints:** Repository contents, file retrieval, metadata

3. **Neon PostgreSQL Database**
   - **Purpose:** Serverless PostgreSQL database for data persistence
   - **Connection:** Via `DATABASE_URL` environment variable
   - **Features:** Serverless architecture with WebSocket connections

### NPM Packages

**Core Dependencies:**
- `express` - Web application framework
- `drizzle-orm` - TypeScript ORM for PostgreSQL
- `@neondatabase/serverless` - Neon database driver
- `axios` - HTTP client for external APIs
- `react` & `react-dom` - Frontend framework
- `@tanstack/react-query` - Server state management
- `wouter` - Lightweight routing
- `framer-motion` - Animation library
- `zod` - Schema validation

**UI Component Libraries:**
- `@radix-ui/*` - Headless UI primitives (20+ component packages)
- `tailwindcss` - Utility-first CSS framework
- `class-variance-authority` - Variant management for components

**Development Tools:**
- `typescript` - Type safety
- `vite` - Build tool and dev server
- `drizzle-kit` - Database migration tool
- `tsx` - TypeScript execution for development

### Environment Configuration

**Required Environment Variables:**
- `DATABASE_URL` - PostgreSQL connection string (Neon)
- `OPENAI_API_KEY` - OpenAI API authentication
- `GITHUB_API_KEY` - GitHub API authentication (optional for private repos)
- `APP_DOMAIN` - Application domain for security headers (optional)

### Build and Deployment

**Build Process:**
- Frontend: Vite builds React SPA to `dist/public`
- Backend: esbuild bundles server to `dist/index.js`
- Production: Serves static files via Express with API routes

**Development:**
- `npm run dev` - Runs tsx server with Vite middleware for HMR
- `npm run build` - Production build
- `npm start` - Production server
- `npm run db:push` - Apply database schema changes