// EZBI Extension - Background Service Worker
class EZBIBackground {
  constructor() {
    this.apiBaseUrl = "http://localhost:8000";
    this.trustedDomains = new Set();
    this.initListeners();
    this.loadTrustedDomains();
  }

  initListeners() {
    // Listen for web navigation
    chrome.webNavigation.onBeforeNavigate.addListener((details) => {
      this.handleNavigation(details);
    });

    // Listen for messages from content script
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      if (request.type === "REQUEST_SANDBOX") {
        this.requestSandbox(request.url, request.domain).then(sendResponse);
      } else if (request.type === "CLOSE_SANDBOX") {
        this.closeSandbox(request.sandboxId).then(sendResponse);
      }
      return true; // Keep channel open for async response
    });

    // Listen for tab updates
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (changeInfo.status === "complete") {
        this.checkTabSecurity(tabId, tab);
      }
    });
  }

  async handleNavigation(details) {
    try {
      const url = new URL(details.url);
      const domain = url.hostname;

      // Skip internal chrome pages
      if (url.protocol === "chrome:" || url.protocol === "chrome-extension:") {
        return;
      }

      // Check if domain is trusted
      if (this.isTrusted(domain)) {
        return;
      }

      // Get extension settings
      chrome.storage.sync.get(["autoSandbox"], (result) => {
        if (result.autoSandbox !== false) {
          // Redirect to sandbox
          console.log(`[EZBI] Sandboxing navigation to ${domain}`);
        }
      });
    } catch (e) {
      console.error("[EZBI] Navigation error:", e);
    }
  }

  async requestSandbox(url, domain) {
    try {
      const response = await fetch(`${this.apiBaseUrl}/api/containers/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: url,
          domain: domain,
          timeout: 3600, // 1 hour default
        }),
      });

      if (!response.ok) {
        throw new Error(`API error: ${response.status}`);
      }

      const data = await response.json();

      // Store sandbox info
      this.storeSandbox({
        id: data.container_id,
        url: url,
        domain: domain,
        createdAt: new Date().toISOString(),
        streamUrl: data.stream_url,
      });

      return {
        success: true,
        containerId: data.container_id,
        streamUrl: data.stream_url,
      };
    } catch (error) {
      console.error("[EZBI] Sandbox creation failed:", error);
      return { success: false, error: error.message };
    }
  }

  async closeSandbox(sandboxId) {
    try {
      const response = await fetch(
        `${this.apiBaseUrl}/api/containers/${sandboxId}`,
        {
          method: "DELETE",
        },
      );

      if (!response.ok) {
        throw new Error(`API error: ${response.status}`);
      }

      // Remove from storage
      chrome.storage.local.get(["activeSandboxes"], (result) => {
        const sandboxes = (result.activeSandboxes || []).filter(
          (s) => s.id !== sandboxId,
        );
        chrome.storage.local.set({ activeSandboxes: sandboxes });
      });

      return { success: true };
    } catch (error) {
      console.error("[EZBI] Sandbox closure failed:", error);
      return { success: false, error: error.message };
    }
  }

  storeSandbox(sandboxData) {
    chrome.storage.local.get(["activeSandboxes"], (result) => {
      const sandboxes = result.activeSandboxes || [];
      sandboxes.push(sandboxData);
      chrome.storage.local.set({ activeSandboxes: sandboxes });
    });
  }

  checkTabSecurity(tabId, tab) {
    // Analyze tab and determine risk level
    try {
      const url = new URL(tab.url);
      const domain = url.hostname;

      // TODO: Implement security checks
      // - Check against phishing databases
      // - Check SSL certificate validity
      // - Check domain reputation
    } catch (e) {
      console.log("[EZBI] Could not analyze tab:", tab.url);
    }
  }

  isTrusted(domain) {
    return this.trustedDomains.has(domain);
  }

  loadTrustedDomains() {
    chrome.storage.sync.get(["trustedDomains"], (result) => {
      if (result.trustedDomains) {
        this.trustedDomains = new Set(result.trustedDomains);
      }
    });
  }
}

// Initialize background service worker
const ezbiBackground = new EZBIBackground();

console.log("[EZBI] Background service worker initialized");
