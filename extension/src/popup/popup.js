// EZBI Extension - Popup Script
class EZBIPopup {
  constructor() {
    this.apiBaseUrl = "http://localhost:8000"; // Will be configurable
    this.initElements();
    this.setupEventListeners();
    this.updateStatus();
    this.loadActiveSandboxes();
  }

  initElements() {
    this.statusDot = document.getElementById("statusDot");
    this.statusText = document.getElementById("statusText");
    this.sandboxList = document.getElementById("sandboxList");
    this.autoSandboxCheckbox = document.getElementById("autoSandbox");
    this.emailPhishingCheckbox = document.getElementById("emailPhishing");
    this.openSettingsBtn = document.getElementById("openSettings");
    this.viewLogsBtn = document.getElementById("viewLogs");
    this.aboutLink = document.getElementById("aboutLink");
  }

  setupEventListeners() {
    this.openSettingsBtn.addEventListener("click", () => this.openSettings());
    this.viewLogsBtn.addEventListener("click", () => this.viewLogs());
    this.aboutLink.addEventListener("click", (e) => {
      e.preventDefault();
      this.showAbout();
    });

    // Save settings
    this.autoSandboxCheckbox.addEventListener("change", () =>
      this.saveSetting("autoSandbox", this.autoSandboxCheckbox.checked),
    );
    this.emailPhishingCheckbox.addEventListener("change", () =>
      this.saveSetting("emailPhishing", this.emailPhishingCheckbox.checked),
    );

    // Load saved settings
    this.loadSettings();
  }

  updateStatus() {
    fetch(`${this.apiBaseUrl}/api/health`)
      .then((response) => response.json())
      .then((data) => {
        this.statusDot.className = "status-dot connected";
        this.statusText.textContent = "Connected";
        this.statusDot.style.backgroundColor = "#10b981";
      })
      .catch(() => {
        this.statusDot.className = "status-dot disconnected";
        this.statusText.textContent = "Disconnected";
        this.statusDot.style.backgroundColor = "#ef4444";
      });
  }

  loadActiveSandboxes() {
    chrome.storage.local.get(["activeSandboxes"], (result) => {
      const sandboxes = result.activeSandboxes || [];
      if (sandboxes.length === 0) {
        this.sandboxList.innerHTML =
          '<p class="placeholder">No active sandboxes</p>';
      } else {
        this.sandboxList.innerHTML = sandboxes
          .map(
            (sandbox) => `
                    <div class="sandbox-item">
                        <span class="domain">${sandbox.domain}</span>
                        <span class="time">${this.formatTime(sandbox.createdAt)}</span>
                        <button data-id="${sandbox.id}" class="btn-close">✕</button>
                    </div>
                `,
          )
          .join("");

        // Add close handlers
        this.sandboxList.querySelectorAll(".btn-close").forEach((btn) => {
          btn.addEventListener("click", (e) =>
            this.closeSandbox(e.target.dataset.id),
          );
        });
      }
    });
  }

  closeSandbox(id) {
    // TODO: Implement sandbox cleanup
    console.log("Closing sandbox:", id);
  }

  openSettings() {
    chrome.runtime.openOptionsPage();
  }

  viewLogs() {
    chrome.tabs.create({ url: chrome.runtime.getURL("src/popup/logs.html") });
  }

  showAbout() {
    alert(
      "EZBI v0.1.0\n\nEphemeral Zero-Trust Browser Isolation\n\nAutomatically isolate untrusted links in disposable containers.",
    );
  }

  saveSetting(key, value) {
    chrome.storage.sync.set({ [key]: value });
  }

  loadSettings() {
    chrome.storage.sync.get(["autoSandbox", "emailPhishing"], (result) => {
      this.autoSandboxCheckbox.checked = result.autoSandbox !== false;
      this.emailPhishingCheckbox.checked = result.emailPhishing !== false;
    });
  }

  formatTime(timestamp) {
    const now = new Date();
    const diff = now - new Date(timestamp);
    const minutes = Math.floor(diff / 60000);
    if (minutes < 1) return "just now";
    if (minutes < 60) return `${minutes}m ago`;
    return `${Math.floor(minutes / 60)}h ago`;
  }
}

// Initialize when DOM is ready
document.addEventListener("DOMContentLoaded", () => {
  new EZBIPopup();
});
