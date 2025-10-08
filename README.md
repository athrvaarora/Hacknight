# 🛡️ CodeSecuritySage

> AI-powered security vulnerability scanner that analyzes GitHub repositories for security flaws using Claude AI and specialized security agents.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![TypeScript](https://img.shields.io/badge/TypeScript-007ACC?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![React](https://img.shields.io/badge/React-20232A?logo=react&logoColor=61DAFB)](https://reactjs.org/)
[![Claude AI](https://img.shields.io/badge/Claude-AI-orange)](https://www.anthropic.com/)

## ✨ Features

### 🤖 AI-Powered Analysis
- **Claude 3.5 Sonnet Integration**: Advanced AI for comprehensive security audits
- **OpenAI GPT-4 Fallback**: Automatic fallback support
- **Intelligent Detection**: Finds subtle vulnerabilities pattern matching misses

### 🔍 Comprehensive Security Coverage
Detects **27+ vulnerability types** including:
- SQL & NoSQL Injection
- XSS (Cross-Site Scripting)
- CSRF (Cross-Site Request Forgery)
- Command Injection
- Path Traversal
- SSRF (Server-Side Request Forgery)
- JWT Security Issues
- API Rate Limiting Problems
- DoS (Denial of Service)
- Template Injection (SSTI)
- XXE (XML External Entity)
- Insecure Deserialization
- LDAP Injection
- GraphQL Vulnerabilities
- Web Cache Poisoning
- HTTP Request Smuggling
- Host Header Injection
- DNS Security Issues
- Subdomain Takeover
- Prototype Pollution
- And more...

### ⚡ Performance & Architecture
- **Real-Time Discovery**: Vulnerabilities appear instantly as files are analyzed
- **Optimized API Usage**: 95% reduction in AI API calls
- **Smart Queueing**: AI client pool with rate limit management
- **Dual Detection**: AI + pattern-based for maximum coverage
- **Parallel Processing**: Up to 3 concurrent AI analyses

### 📊 Beautiful Dashboard
- Interactive vulnerability explorer
- Real-time analysis progress
- Detailed code snippets with line numbers
- AI-generated remediation code
- Severity filtering and search
- Status tracking (open/in-progress/fixed)

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Frontend (React)                   │
│  ┌────────────┐  ┌──────────┐  ┌────────────────┐  │
│  │ Dashboard  │  │ Analysis │  │ Vulnerabilities│  │
│  └────────────┘  └──────────┘  └────────────────┘  │
└─────────────────────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────┐
│              Backend API (Express)                   │
│  ┌──────────────────────────────────────────────┐  │
│  │        GitHub MCP Integration                │  │
│  │  (Fetch repos, files, security alerts)       │  │
│  └──────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────┐
│           Optimized Analyzer                         │
│  ┌──────────────┐        ┌─────────────────────┐   │
│  │  AI Client   │        │  20+ Pattern-Based  │   │
│  │     Pool     │────────│  Security Agents    │   │
│  │ (Rate Limit) │        │  (Parallel)         │   │
│  └──────────────┘        └─────────────────────┘   │
└─────────────────────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────┐
│         Claude 3.5 Sonnet / GPT-4                   │
│  Comprehensive security audit for ALL 27 types      │
└─────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites

- **Node.js** 18+ 
- **Docker** (for GitHub MCP server)
- **Claude API Key** (recommended) or OpenAI API Key
- **GitHub Personal Access Token**

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/athrvaarora/Hacknight.git
cd Hacknight
```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Set up environment variables**
   ```bash
cp .env.example .env
```

Edit `.env` and add your keys:
```env
# AI Provider (Claude recommended for better rate limits)
ANTHROPIC_API_KEY=sk-ant-api03-your-key-here
# OPENAI_API_KEY=sk-proj-your-key-here  # Optional fallback

# GitHub Personal Access Token
GITHUB_PAT=ghp_your-token-here
```

4. **Start the development server**
   ```bash
   npm run dev
   ```

5. **Open the application**
```
http://localhost:3000
```

## 🔑 Getting API Keys

### Claude API Key (Recommended ⭐)
1. Visit [console.anthropic.com](https://console.anthropic.com/)
2. Sign up or log in
3. Navigate to API Keys
4. Create a new key
5. Add to `.env` as `ANTHROPIC_API_KEY`

**Why Claude?**
- ✅ Better rate limits (50 RPM vs 3 RPM on OpenAI free tier)
- ✅ Larger context window (200K tokens)
- ✅ Superior code understanding
- ✅ More reliable for security analysis

### GitHub Personal Access Token
1. Visit [github.com/settings/tokens](https://github.com/settings/tokens)
2. Generate new token (classic)
3. Select scopes: `repo`, `read:org`, `read:user`
4. Add to `.env` as `GITHUB_PAT`

## 📖 Usage

### 1. Submit a Repository
- Enter a GitHub repository URL (e.g., `https://github.com/owner/repo`)
- Click **"Analyze Repository"**

### 2. Watch Real-Time Analysis
- Navigate to the **Overview** tab to see progress
- Vulnerabilities appear **instantly** as they're discovered
- Live count updates every 2 seconds

### 3. Review Vulnerabilities
- Click on **Vulnerabilities** tab
- Filter by severity (Critical/High/Moderate/Low)
- Search by file path or vulnerability type
- Expand cards to see:
  - Detailed description
  - Vulnerable code snippet with line numbers
  - AI-generated secure remediation code
  - OWASP/CWE references

### 4. Track Progress
- Update vulnerability status: Open → In Progress → Fixed
- Filter by status to prioritize work
- Export findings (coming soon)

## 🛠️ Technology Stack

### Backend
- **Express.js** - REST API server
- **TypeScript** - Type-safe development
- **MCP SDK** - GitHub Model Context Protocol integration
- **Axios** - HTTP client for AI APIs
- **In-Memory Storage** - Fast vulnerability storage

### Frontend
- **React 18** - Modern UI framework
- **TypeScript** - Type safety throughout
- **Tailwind CSS** - Utility-first styling
- **Framer Motion** - Smooth animations
- **React Query** - Data fetching and caching
- **Wouter** - Lightweight routing
- **Lucide React** - Beautiful icons

### AI & Security
- **Claude 3.5 Sonnet** - Primary AI model (Anthropic)
- **GPT-4o** - Fallback AI model (OpenAI)
- **AI Client Pool** - Rate limit management with queueing
- **20+ Security Agents** - Specialized vulnerability detectors
- **Pattern Matching** - Regex-based detection
- **Dual-Phase Analysis** - AI + patterns for maximum coverage

## 🎯 How It Works

### Optimized Analysis Pipeline

```
1. Repository Submission
   ↓
2. GitHub MCP Connection (Docker)
   ↓
3. Fetch Repository File Tree
   ↓
4. Filter Analyzable Files (.js, .ts, .py, .java, etc.)
   ↓
5. For Each File (Sequential):
   ├─ PHASE 1: AI Analysis (ONE comprehensive call)
   │  └─ Claude checks ALL 27 vulnerability types at once
   │     (95% more efficient than 20 separate calls!)
   ├─ PHASE 2: Pattern Analysis (Parallel)
   │  └─ 20 specialized agents run simultaneously
   ├─ Deduplication (remove overlaps)
   ├─ SAVE TO DATABASE IMMEDIATELY ✨
   └─ UI updates in real-time!
   ↓
6. Analysis Complete
   └─ Dashboard shows all findings
```

### Key Innovation: Single-Pass AI Analysis

**Old Approach (Naive):**
```
For each file:
  - Call AI 20 times (once per vulnerability type)
  - 10 files × 20 calls = 200 API requests
  - Result: Rate limits, slow, expensive
```

**Our Approach (Optimized):**
```
For each file:
  - Call AI ONCE with ALL 27 vulnerability types
  - Pattern agents run in parallel (no AI cost)
  - 10 files × 1 call = 10 API requests
  - Result: 95% reduction, fast, reliable! ✨
```

## 📊 Performance Metrics

| Metric | Value |
|--------|-------|
| **API Call Reduction** | 95% fewer calls |
| **Analysis Speed** | 2-5 minutes (medium repo) |
| **Real-Time Updates** | 2-second polling |
| **Concurrent AI Requests** | Max 3 simultaneous |
| **Pattern Agent Speed** | Milliseconds per file |
| **Vulnerability Types** | 27+ detectable |

## 🔧 Configuration

### AI Client Pool Settings

Edit `server/services/security_agents/ai-client-pool.ts`:

```typescript
// Current settings (good for Claude Tier 1+)
export const aiClientPool = new AIClientPool(
  3,      // maxConcurrent: 3 AI calls at once
  1500    // minDelayMs: 1.5 seconds between calls
);

// For OpenAI free tier:
export const aiClientPool = new AIClientPool(1, 3000);

// For Claude Tier 2+:
export const aiClientPool = new AIClientPool(5, 1000);
```

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### Development Setup

```bash
# Install dependencies
npm install

# Run in development mode
npm run dev

# Build for production
npm run build

# Start production server
npm start
```

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details

## 🙏 Acknowledgments

- **Anthropic** - Claude 3.5 Sonnet AI
- **GitHub** - MCP (Model Context Protocol) for repo integration
- **OWASP** - Security vulnerability standards and classifications
- **CWE** - Common Weakness Enumeration database
- **React & TypeScript** - Amazing developer communities

## 🔒 Security Notice

⚠️ **Important**: This tool is for educational and authorized security testing purposes only. Always get permission before scanning repositories you don't own.

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/athrvaarora/Hacknight/issues)
- **Documentation**: See `/docs` folder (coming soon)
- **Email**: Contact through GitHub profile

---

<div align="center">

**Built with ❤️ using Claude AI**

[⭐ Star this repo](https://github.com/athrvaarora/Hacknight) | [🐛 Report Bug](https://github.com/athrvaarora/Hacknight/issues) | [💡 Request Feature](https://github.com/athrvaarora/Hacknight/issues)

</div>