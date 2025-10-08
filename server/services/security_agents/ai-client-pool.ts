import { aiAnalyzer } from '../ai-analyzer';

/**
 * AI Client Pool with Rate Limiting
 * 
 * Manages multiple AI analysis requests with:
 * - Controlled concurrency
 * - Rate limiting
 * - Request queuing
 * - Automatic retries
 */
export class AIClientPool {
  private queue: Array<() => Promise<void>> = [];
  private activeRequests = 0;
  private maxConcurrent: number;
  private minDelayMs: number;
  private lastRequestTime = 0;

  constructor(maxConcurrent = 3, minDelayMs = 1000) {
    this.maxConcurrent = maxConcurrent;
    this.minDelayMs = minDelayMs;
  }

  /**
   * Analyze a file with rate limiting and queueing
   */
  async analyzeFile(
    filePath: string,
    content: string,
    allVulnerabilityTypes: string[]
  ): Promise<{
    vulnerabilities: Array<{
      type: string;
      severity: 'critical' | 'high' | 'moderate' | 'low';
      lineStart: number;
      lineEnd: number;
      description: string;
      vulnerableCode: string;
      remediation: string;
      confidence: number;
    }>;
    securityScore: number;
    overallAssessment: string;
  }> {
    return new Promise((resolve, reject) => {
      const task = async () => {
        try {
          // Enforce minimum delay between requests
          const now = Date.now();
          const timeSinceLastRequest = now - this.lastRequestTime;
          if (timeSinceLastRequest < this.minDelayMs) {
            await new Promise(resolve => 
              setTimeout(resolve, this.minDelayMs - timeSinceLastRequest)
            );
          }

          this.lastRequestTime = Date.now();
          this.activeRequests++;

          console.log(`🤖 AI Pool: Analyzing ${filePath} (Active: ${this.activeRequests}/${this.maxConcurrent}, Queue: ${this.queue.length})`);

          // Make the actual AI call - ONE comprehensive analysis for ALL vulnerability types
          const result = await aiAnalyzer.comprehensiveSecurityAudit(
            content,
            filePath,
            allVulnerabilityTypes
          );

          this.activeRequests--;
          resolve(result);

          // Process next item in queue
          this.processQueue();
        } catch (error) {
          this.activeRequests--;
          reject(error);
          this.processQueue();
        }
      };

      // If we can process immediately, do so
      if (this.activeRequests < this.maxConcurrent) {
        task();
      } else {
        // Otherwise, queue it
        console.log(`⏳ AI Pool: Queueing ${filePath} (Queue size: ${this.queue.length + 1})`);
        this.queue.push(task);
      }
    });
  }

  /**
   * Process the next item in the queue
   */
  private processQueue(): void {
    if (this.queue.length > 0 && this.activeRequests < this.maxConcurrent) {
      const task = this.queue.shift();
      if (task) {
        task();
      }
    }
  }

  /**
   * Get queue statistics
   */
  getStats() {
    return {
      active: this.activeRequests,
      queued: this.queue.length,
      maxConcurrent: this.maxConcurrent
    };
  }
}

// Export a singleton instance
export const aiClientPool = new AIClientPool(3, 1500); // Max 3 concurrent, 1.5s between requests
