class WebDAVApp {
  constructor() {
    this.userManager = null;
    this.init();
  }

  async init() {
    try {
      // Fetch app configuration from server
      const config = await this.fetchAppConfig();

      // Configure OIDC client with fetched config
      this.userManager = new oidc.UserManager({
        authority: "https://cms-auth.cern.ch",
        client_id: config.public_client_id,
        redirect_uri: window.location.origin + window.location.pathname,
        scope: "openid profile storage.read:/ hepcdn.view",
        response_type: "code",
        post_logout_redirect_uri:
          window.location.origin + window.location.pathname,
        automaticSilentRenew: true,
        silent_redirect_uri: window.location.origin + window.location.pathname,
        loadUserInfo: true, // Explicitly request user info endpoint
      });

      this.bindEvents();
      this.setupOidcEvents();
      this.checkAuthStatus();
    } catch (error) {
      console.error("Failed to initialize:", error);
      this.showError("Failed to initialize: " + error.message);
    }
  }

  async fetchAppConfig() {
    try {
      const response = await fetch("/appconfig", {
        headers: {
          Accept: "application/json",
        },
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      return await response.json();
    } catch (error) {
      console.error("Error fetching app config:", error);
      throw new Error("Unable to fetch application configuration");
    }
  }

  bindEvents() {
    document
      .getElementById("login-btn")
      .addEventListener("click", () => this.initiateLogin());
    document
      .getElementById("logout-btn")
      .addEventListener("click", () => this.logout());
    document
      .getElementById("refresh-gossip")
      .addEventListener("click", () => this.loadGossipData());
  }

  setupOidcEvents() {
    // Handle user loaded event
    this.userManager.events.addUserLoaded((user) => {
      console.log("User loaded:", user);
      this.showDashboard();
      this.loadGossipData();
    });

    // Handle user unloaded event
    this.userManager.events.addUserUnloaded(() => {
      console.log("User unloaded");
      this.showLogin();
    });

    // Handle access token expiring
    this.userManager.events.addAccessTokenExpiring(() => {
      console.log("Access token expiring");
    });

    // Handle access token expired
    this.userManager.events.addAccessTokenExpired(() => {
      console.log("Access token expired");
      this.logout();
    });

    // Handle silent renew error
    this.userManager.events.addSilentRenewError((error) => {
      console.error("Silent renew error:", error);
    });
  }

  async checkAuthStatus() {
    try {
      // Check if we're returning from OAuth callback
      if (
        window.location.search.includes("code=") ||
        window.location.search.includes("error=")
      ) {
        this.showLoading();
        await this.userManager.signinRedirectCallback();
        // Clean up URL
        window.history.replaceState(
          {},
          document.title,
          window.location.pathname
        );
        return;
      }

      // Check if we have a valid user session
      const user = await this.userManager.getUser();
      if (user && !user.expired) {
        this.showDashboard();
        await this.loadGossipData();
      } else {
        this.showLogin();
      }
    } catch (error) {
      console.error("Auth status check error:", error);
      this.showError("Authentication check failed: " + error.message);
      this.showLogin();
    }
  }

  setUserInfo(user) {
    // Try multiple fallback options for user display name
    let displayName = "Unknown User";

    if (user.profile) {
      displayName = user.profile.preferred_username || "User";
    } else if (user.access_token) {
      // If no profile, try to extract from token (basic fallback)
      displayName = "Authenticated User";
    }

    document.getElementById(
      "user-name"
    ).textContent = `Logged in as: ${displayName}`;
  }

  async initiateLogin() {
    try {
      await this.userManager.signinRedirect();
    } catch (error) {
      console.error("Login initiation error:", error);
      this.showError("Login failed: " + error.message);
    }
  }

  async loadGossipData() {
    try {
      const user = await this.userManager.getUser();
      if (!user || user.expired) {
        this.showLogin();
        return;
      }

      this.setGossipStatus("Loading gossip data...", "loading");

      const response = await fetch("/gossip", {
        headers: {
          Authorization: `Bearer ${user.access_token}`,
          Accept: "application/json",
        },
      });

      if (!response.ok) {
        if (response.status === 401) {
          // Token expired or invalid
          await this.logout();
          return;
        }
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const data = await response.json();
      this.displayGossipData(data);
      const count = Array.isArray(data) ? data.length : 0;
      this.setGossipStatus(
        `Data loaded successfully (${count} host${count === 1 ? "" : "s"})`,
        "success"
      );
    } catch (error) {
      console.error("Error loading gossip data:", error);
      this.setGossipStatus("Error loading data: " + error.message, "error");
    }
  }

  displayGossipData(data) {
    const container = document.getElementById("gossip-data");
    container.innerHTML = "";

    // Fallback: anything unexpected gets dumped raw
    if (!Array.isArray(data)) {
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(data, null, 2);
      container.appendChild(pre);
      return;
    }

    const hosts = [...data].sort((a, b) =>
      String(a.name).localeCompare(String(b.name))
    );

    const summary = document.createElement("p");
    summary.className = "host-summary";
    summary.textContent = `${hosts.length} host${hosts.length === 1 ? "" : "s"} in the gossip cluster`;
    container.appendChild(summary);

    const table = document.createElement("table");
    table.className = "host-table";
    const headRow = document.createElement("tr");
    for (const label of ["Host", "Status", "Version", "Failures", "Last Update"]) {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    }
    table.appendChild(headRow);

    for (const host of hosts) {
      const d = host.data || {};
      const row = document.createElement("tr");

      const nameCell = document.createElement("td");
      nameCell.className = "host-name";
      nameCell.textContent = host.name;
      row.appendChild(nameCell);

      const status = d.status || "unknown";
      const statusCell = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge " + this.statusBadgeClass(status);
      badge.textContent = status;
      statusCell.appendChild(badge);
      if (d.signed) {
        const signedBadge = document.createElement("span");
        signedBadge.className = "badge badge-signed";
        signedBadge.textContent = "signed";
        signedBadge.title =
          "Self-assertions verified against this host's TLS certificate" +
          (d.facts ? "\n" + JSON.stringify(d.facts) : "");
        statusCell.appendChild(signedBadge);
      }
      row.appendChild(statusCell);

      const versionCell = document.createElement("td");
      versionCell.textContent = d.server_version || "unknown";
      row.appendChild(versionCell);

      const failuresCell = document.createElement("td");
      failuresCell.textContent =
        d.failures != null ? String(d.failures) : "0";
      row.appendChild(failuresCell);

      const updatedCell = document.createElement("td");
      updatedCell.textContent = this.formatTimestamp(d.timestamp);
      row.appendChild(updatedCell);

      table.appendChild(row);
    }
    container.appendChild(table);

    const details = document.createElement("details");
    details.className = "raw-json";
    const detailsSummary = document.createElement("summary");
    detailsSummary.textContent = "Raw gossip data";
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(data, null, 2);
    details.appendChild(detailsSummary);
    details.appendChild(pre);
    container.appendChild(details);
  }

  statusBadgeClass(status) {
    if (status === "alive") return "badge-alive";
    if (status === "unknown") return "badge-unknown";
    return "badge-failed";
  }

  formatTimestamp(ts) {
    if (!ts || ts <= 0) return "never";
    const date = new Date(ts * 1000);
    const ageSec = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    let age;
    if (ageSec < 60) age = `${ageSec}s ago`;
    else if (ageSec < 3600) age = `${Math.floor(ageSec / 60)}m ago`;
    else age = `${Math.floor(ageSec / 3600)}h ago`;
    return `${date.toLocaleString()} (${age})`;
  }

  setGossipStatus(message, type) {
    const statusEl = document.getElementById("gossip-status");
    statusEl.textContent = message;
    statusEl.className = `status ${type}`;
  }

  async logout() {
    try {
      await this.userManager.signoutRedirect();
    } catch (error) {
      console.error("Logout error:", error);
      // Fallback: clear local session and show login
      await this.userManager.removeUser();
      this.showLogin();
    }
  }

  showLogin() {
    this.hideAllSections();
    document.getElementById("login-section").classList.remove("hidden");
  }

  async showDashboard() {
    this.hideAllSections();
    document.getElementById("dashboard-section").classList.remove("hidden");

    // Set user info whenever dashboard is shown
    try {
      const user = await this.userManager.getUser();
      if (user) {
        this.setUserInfo(user);
      }
    } catch (error) {
      console.error("Error getting user info for dashboard:", error);
    }
  }

  showLoading() {
    this.hideAllSections();
    document.getElementById("loading-section").classList.remove("hidden");
  }

  hideAllSections() {
    document.querySelectorAll(".section").forEach((section) => {
      section.classList.add("hidden");
    });
  }

  showError(message) {
    alert("Error: " + message); // In production, use a better error display
  }
}

// Initialize the app
document.addEventListener("DOMContentLoaded", () => {
  new WebDAVApp();
});
