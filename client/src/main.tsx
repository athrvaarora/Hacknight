import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

// Add this style to make the scrollbar progress indicator work
document.head.insertAdjacentHTML(
  "beforeend",
  `<style>
    .scroll-indicator {
      background: linear-gradient(to right, #2DD4BF, #0891B2);
      height: 4px;
      width: 0%;
      position: fixed;
      top: 0;
      left: 0;
      z-index: 50;
    }

    .hero-gradient {
      background: radial-gradient(circle at top right, rgba(45, 212, 191, 0.2), transparent 50%),
                  radial-gradient(circle at bottom left, rgba(8, 145, 178, 0.15), transparent 50%);
    }

    .glass {
      background: rgba(255, 255, 255, 0.05);
      backdrop-filter: blur(8px);
      border: 1px solid rgba(255, 255, 255, 0.1);
    }

    .gradient-text {
      background: linear-gradient(90deg, #2DD4BF, #0891B2);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
    }

    .code-line-number {
      user-select: none;
      color: #4B5563;
    }

    .features-gradient {
      background: linear-gradient(180deg, #121212 0%, #1A1A1A 100%);
    }
  </style>`
);

// Scroll progress indicator logic
window.addEventListener('scroll', () => {
  const scrollTop = window.pageYOffset || document.documentElement.scrollTop;
  const scrollHeight = document.documentElement.scrollHeight - document.documentElement.clientHeight;
  const scrollPercentage = (scrollTop / scrollHeight) * 100;
  
  const scrollIndicator = document.getElementById('scroll-progress');
  if (scrollIndicator) {
    scrollIndicator.style.width = scrollPercentage + '%';
  }
});

createRoot(document.getElementById("root")!).render(<App />);
