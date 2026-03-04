// EZBI Extension - Content Script
class EZBIContent {
  constructor() {
    this.initLinkInterception();
    this.listenForMessages();
  }

  initLinkInterception() {
    // Intercept all link clicks
    document.addEventListener(
      "click",
      (e) => {
        const link = e.target.closest("a");
        if (!link) return;

        const href = link.getAttribute("href");
        if (!href || href.startsWith("#") || href.startsWith("javascript:")) {
          return;
        }

        // Check if it's an external link
        try {
          const currentUrl = new URL(window.location.href);
          const linkUrl = new URL(href, window.location.href);

          if (linkUrl.hostname !== currentUrl.hostname) {
            // External link detected
            this.handleExternalLink(e, linkUrl);
          }
        } catch (e) {
          console.log("[EZBI] Could not parse URL:", href);
        }
      },
      true,
    );

    // Also intercept target="_blank" links
    document.addEventListener(
      "auxclick",
      (e) => {
        if (e.button !== 1) return; // Only middle-click
        const link = e.target.closest("a");
        if (!link) return;

        const href = link.getAttribute("href");
        if (!href || href.startsWith("#") || href.startsWith("javascript:")) {
          return;
        }

        try {
          const currentUrl = new URL(window.location.href);
          const linkUrl = new URL(href, window.location.href);

          if (linkUrl.hostname !== currentUrl.hostname) {
            this.handleExternalLink(e, linkUrl);
          }
        } catch (e) {
          console.log("[EZBI] Could not parse URL:", href);
        }
      },
      true,
    );
  }

  handleExternalLink(event, url) {
    chrome.storage.sync.get(["autoSandbox"], (result) => {
      if (result.autoSandbox === false) {
        return; // Auto-sandbox disabled
      }

      // Request sandbox creation
      chrome.runtime.sendMessage(
        {
          type: "REQUEST_SANDBOX",
          url: url.href,
          domain: url.hostname,
        },
        (response) => {
          if (response.success) {
            // Open sandbox in popup/iframe
            this.openSandboxViewer(response.containerId, response.streamUrl);
            event.preventDefault();
          }
        },
      );
    });
  }

  openSandboxViewer(containerId, streamUrl) {
    // Create floating iframe/window for sandbox
    const sandboxId = `ezbi-sandbox-${containerId}`;

    if (document.getElementById(sandboxId)) {
      return; // Already open
    }

    const container = document.createElement("div");
    container.id = sandboxId;
    container.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            width: 800px;
            height: 600px;
            border: 2px solid #667eea;
            border-radius: 12px;
            background: white;
            z-index: 2147483647;
            box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.3);
            display: flex;
            flex-direction: column;
        `;

    const header = document.createElement("div");
    header.style.cssText = `
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 12px;
            border-radius: 10px 10px 0 0;
            font-weight: bold;
            display: flex;
            justify-content: space-between;
            align-items: center;
        `;
    header.innerHTML = `
            <span>🛡️ Isolated Sandbox</span>
            <button style="background: transparent; border: none; color: white; cursor: pointer; font-size: 18px;">✕</button>
        `;

    const stream = document.createElement("iframe");
    stream.src = streamUrl;
    stream.style.cssText = `
            flex: 1;
            border: none;
            border-radius: 0 0 10px 10px;
        `;

    const closeBtn = header.querySelector("button");
    closeBtn.addEventListener("click", () => {
      container.remove();
      chrome.runtime.sendMessage({
        type: "CLOSE_SANDBOX",
        sandboxId: containerId,
      });
    });

    container.appendChild(header);
    container.appendChild(stream);
    document.body.appendChild(container);

    console.log("[EZBI] Sandbox viewer opened:", containerId);
  }

  listenForMessages() {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      if (request.type === "INJECT_ANALYSIS") {
        // Inject security analysis banner
        this.injectSecurityBanner(request.riskLevel);
      }
    });
  }

  injectSecurityBanner(riskLevel) {
    const banner = document.createElement("div");
    banner.id = "ezbi-security-banner";

    const colors = {
      high: "#ef4444",
      medium: "#f59e0b",
      low: "#10b981",
    };

    banner.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            background: ${colors[riskLevel] || colors.medium};
            color: white;
            padding: 12px;
            text-align: center;
            z-index: 2147483646;
            font-weight: bold;
        `;

    const messages = {
      high: "⚠️ High Risk Site - Consider using Sandbox",
      medium: "⚠️ Medium Risk - Additional caution advised",
      low: "✓ Low Risk - Safe to browse",
    };

    banner.textContent = messages[riskLevel] || messages.medium;
    document.body.insertBefore(banner, document.body.firstChild);

    setTimeout(() => banner.remove(), 10000);
  }
}

// Initialize content script
const ezbiContent = new EZBIContent();
console.log("[EZBI] Content script injected");
