import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function extractRepoInfo(url: string): { owner: string; name: string } | null {
  try {
    const githubUrlPattern = /^https:\/\/github\.com\/([^\/]+)\/([^\/]+)\/?$/;
    const match = url.match(githubUrlPattern);
    
    if (match && match.length === 3) {
      return {
        owner: match[1],
        name: match[2]
      };
    }
    
    return null;
  } catch {
    return null;
  }
}

export function formatDate(date: Date | string | null | undefined): string {
  if (!date) return 'N/A';
  
  const dateObject = typeof date === 'string' ? new Date(date) : date;
  return dateObject.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

export function getSeverityColor(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return 'text-red-500 bg-red-500/10';
    case 'high':
      return 'text-orange-500 bg-orange-500/10';
    case 'moderate':
    case 'medium':
      return 'text-amber-500 bg-amber-500/10';
    case 'low':
      return 'text-green-500 bg-green-500/10';
    default:
      return 'text-blue-500 bg-blue-500/10';
  }
}

export function getStatusColor(status: string): string {
  switch (status.toLowerCase()) {
    case 'open':
    case 'unresolved':
      return 'text-amber-500 bg-amber-500/10';
    case 'in_progress':
    case 'in progress':
      return 'text-blue-500 bg-blue-500/10';
    case 'fixed':
    case 'resolved':
      return 'text-green-500 bg-green-500/10';
    default:
      return 'text-slate-500 bg-slate-500/10';
  }
}

export function truncateText(text: string, maxLength: number): string {
  if (text.length <= maxLength) return text;
  return text.substring(0, maxLength) + '...';
}

export function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}
