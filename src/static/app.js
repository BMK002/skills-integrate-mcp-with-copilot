document.addEventListener("DOMContentLoaded", () => {
  const activitiesList = document.getElementById("activities-list");
  const activitySelect = document.getElementById("activity");
  const signupForm = document.getElementById("signup-form");
  const messageDiv = document.getElementById("message");
  const loginForm = document.getElementById("login-form");
  const authMessage = document.getElementById("auth-message");
  const signedInPanel = document.getElementById("signed-in-panel");
  const signedInEmail = document.getElementById("signed-in-email");
  const logoutButton = document.getElementById("logout-button");
  const authTokenKey = "mergington-auth-token";

  let authToken = sessionStorage.getItem(authTokenKey);
  let signedInUser = null;

  function authHeaders(headers = {}) {
    return authToken ? { ...headers, Authorization: `Bearer ${authToken}` } : headers;
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    })[character]);
  }

  function showAuthMessage(text, isError = false) {
    authMessage.textContent = text;
    authMessage.className = text ? (isError ? "auth-message error" : "auth-message success") : "hidden";
  }

  function updateAuthPanel() {
    loginForm.classList.toggle("hidden", Boolean(signedInUser));
    signedInPanel.classList.toggle("hidden", !signedInUser);
    signedInEmail.textContent = signedInUser ? signedInUser.email : "";
  }

  async function refreshSignedInUser() {
    if (!authToken) {
      signedInUser = null;
      updateAuthPanel();
      return;
    }

    const response = await fetch("/auth/me", { headers: authHeaders() });
    if (!response.ok) {
      authToken = null;
      sessionStorage.removeItem(authTokenKey);
      signedInUser = null;
      updateAuthPanel();
      if (response.status !== 401) {
        throw new Error("Unable to verify your sign-in. Please try again.");
      }
      return;
    }

    signedInUser = await response.json();
    updateAuthPanel();
  }

  function roleLabel(role) {
    return {
      owner: "Owner",
      leader: "Leader",
      moderator: "Moderator",
    }[role] || role;
  }

  async function loadActivityRoles(activityName, panel) {
    const roleList = panel.querySelector(".role-list");
    const feedback = panel.querySelector(".role-feedback");
    roleList.replaceChildren();
    feedback.textContent = "Loading roles…";
    feedback.className = "role-feedback";

    try {
      const response = await fetch(
        `/activities/${encodeURIComponent(activityName)}/roles`,
        { headers: authHeaders() }
      );
      const result = await response.json();
      if (!response.ok) {
        throw new Error(result.detail || "Unable to load activity roles.");
      }

      feedback.textContent = "";
      result.forEach(({ email, role }) => {
        const row = document.createElement("li");
        const identity = document.createElement("span");
        identity.textContent = `${email} — ${roleLabel(role)}`;
        row.appendChild(identity);

        const removeButton = document.createElement("button");
        removeButton.type = "button";
        removeButton.className = "remove-role-btn";
        removeButton.textContent = "Remove";
        removeButton.addEventListener("click", async () => {
          try {
            const deleteResponse = await fetch(
              `/activities/${encodeURIComponent(activityName)}/roles/${encodeURIComponent(email)}`,
              { method: "DELETE", headers: authHeaders() }
            );
            const deleteResult = await deleteResponse.json();
            if (!deleteResponse.ok) {
              feedback.textContent = deleteResult.detail || "Unable to remove this role.";
              feedback.className = "role-feedback error";
              return;
            }
            await refreshSignedInUser();
            await fetchActivities();
          } catch (error) {
            feedback.textContent = error.message || "Unable to remove this role.";
            feedback.className = "role-feedback error";
          }
        });
        row.appendChild(removeButton);
        roleList.appendChild(row);
      });
    } catch (error) {
      feedback.textContent = error.message || "Unable to load activity roles.";
      feedback.className = "role-feedback error";
    }
  }

  function initializeRoleManagement(activityCard, activityName) {
    const button = activityCard.querySelector(".manage-roles-btn");
    if (!button) return;

    const panel = activityCard.querySelector(".role-management-panel");
    button.addEventListener("click", async () => {
      panel.classList.toggle("hidden");
      const isExpanded = !panel.classList.contains("hidden");
      button.setAttribute("aria-expanded", String(isExpanded));
      if (isExpanded) {
        await loadActivityRoles(activityName, panel);
      }
    });

    const form = panel.querySelector(".role-form");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const email = form.elements.email.value.trim();
      const password = form.elements.password.value;
      const role = form.elements.role.value;
      const payload = { email, role };
      if (password) payload.password = password;

      const feedback = panel.querySelector(".role-feedback");
      feedback.textContent = "";
      feedback.className = "role-feedback";

      try {
        const response = await fetch(
          `/activities/${encodeURIComponent(activityName)}/roles`,
          {
            method: "POST",
            headers: authHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(payload),
          }
        );
        const result = await response.json();
        if (!response.ok) {
          throw new Error(result.detail || "Unable to save this role.");
        }
        form.reset();
        await refreshSignedInUser();
        await fetchActivities();
      } catch (error) {
        feedback.textContent = error.message || "Unable to save this role.";
        feedback.className = "role-feedback error";
      }
    });
  }

  function showMessage(text, isError = false) {
    messageDiv.textContent = text;
    messageDiv.className = isError ? "message error" : "message success";
    messageDiv.classList.remove("hidden");

    setTimeout(() => {
      messageDiv.classList.add("hidden");
    }, 5000);
  }

  async function fetchActivities() {
    try {
      const response = await fetch("/activities");
      const activities = await response.json();
      activitiesList.replaceChildren();

      if (activitySelect.options.length > 1) {
        activitySelect.replaceChildren(activitySelect.options[0]);
      }

      Object.entries(activities).forEach(([name, details]) => {
        const activityRole = signedInUser?.activity_roles?.[name];
        const canManageParticipants = ["owner", "leader", "moderator"].includes(activityRole);
        const canManageRoles = activityRole === "owner";
        const spotsLeft = details.max_participants - details.participants.length;
        const participantsHTML = details.participants.length > 0
          ? `<div class="participants-section">
              <h5>Participants:</h5>
              <ul class="participants-list">
                ${details.participants.map((email) => `
                  <li>
                    <span class="participant-email">${escapeHtml(email)}</span>
                    ${canManageParticipants
                      ? `<button class="delete-btn" data-activity="${escapeHtml(name)}" data-email="${escapeHtml(email)}" aria-label="Remove ${escapeHtml(email)}">Remove</button>`
                      : ""}
                  </li>
                `).join("")}
              </ul>
            </div>`
          : "<p><em>No participants yet</em></p>";

        const roleManagementHTML = canManageRoles
          ? `<section class="role-management">
              <button class="manage-roles-btn" type="button" aria-expanded="false">Manage roles</button>
              <div class="role-management-panel hidden">
                <h5>Activity roles</h5>
                <ul class="role-list"></ul>
                <form class="role-form">
                  <label>
                    Staff email
                    <input name="email" type="email" required />
                  </label>
                  <label>
                    Initial password (new accounts only)
                    <input name="password" type="password" minlength="12" autocomplete="new-password" />
                  </label>
                  <label>
                    Role
                    <select name="role">
                      <option value="leader">Leader</option>
                      <option value="moderator">Moderator</option>
                      <option value="owner">Owner</option>
                    </select>
                  </label>
                  <button type="submit">Save role</button>
                </form>
                <p class="role-feedback" role="status" aria-live="polite"></p>
              </div>
            </section>`
          : "";

        const activityCard = document.createElement("div");
        activityCard.className = "activity-card";
        activityCard.innerHTML = `
          <h4>${escapeHtml(name)}</h4>
          <p>${escapeHtml(details.description)}</p>
          <p><strong>Schedule:</strong> ${escapeHtml(details.schedule)}</p>
          <p><strong>Availability:</strong> ${escapeHtml(spotsLeft)} spots left</p>
          <div class="participants-container">${participantsHTML}</div>
          ${roleManagementHTML}
        `;
        activitiesList.appendChild(activityCard);
        initializeRoleManagement(activityCard, name);

        const option = document.createElement("option");
        option.value = name;
        option.textContent = name;
        activitySelect.appendChild(option);
      });

      document.querySelectorAll(".delete-btn").forEach((button) => {
        button.addEventListener("click", handleUnregister);
      });
    } catch (error) {
      activitiesList.innerHTML = "<p>Failed to load activities. Please try again later.</p>";
      console.error("Error fetching activities:", error);
    }
  }

  async function handleUnregister(event) {
    const button = event.currentTarget;
    const activity = button.getAttribute("data-activity");
    const email = button.getAttribute("data-email");

    try {
      const response = await fetch(
        `/activities/${encodeURIComponent(activity)}/unregister?email=${encodeURIComponent(email)}`,
        { method: "DELETE", headers: authHeaders() }
      );
      const result = await response.json();
      if (!response.ok) {
        showMessage(result.detail || "An error occurred", true);
        return;
      }

      showMessage(result.message);
      await fetchActivities();
    } catch (error) {
      showMessage("Failed to unregister. Please try again.", true);
      console.error("Error unregistering:", error);
    }
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showAuthMessage("");

    try {
      const response = await fetch("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: document.getElementById("login-email").value,
          password: document.getElementById("login-password").value,
        }),
      });
      const result = await response.json();
      if (!response.ok) {
        throw new Error(result.detail || "Unable to sign in.");
      }

      authToken = result.access_token;
      sessionStorage.setItem(authTokenKey, authToken);
      await refreshSignedInUser();
      loginForm.reset();
      showAuthMessage("Signed in successfully.");
      await fetchActivities();
    } catch (error) {
      showAuthMessage(error.message || "Unable to sign in.", true);
    }
  });

  logoutButton.addEventListener("click", async () => {
    let logoutError = "";
    try {
      if (authToken) {
        const response = await fetch("/auth/logout", {
          method: "POST",
          headers: authHeaders(),
        });
        if (!response.ok) {
          const result = await response.json();
          logoutError = result.detail || "The server could not invalidate your session.";
        }
      }
    } catch (error) {
      logoutError = error.message || "The server could not invalidate your session.";
    } finally {
      authToken = null;
      sessionStorage.removeItem(authTokenKey);
      signedInUser = null;
      updateAuthPanel();
      await fetchActivities();
    }
    showAuthMessage(logoutError ? `Signed out on this device. ${logoutError}` : "Signed out.", Boolean(logoutError));
  });

  signupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const email = document.getElementById("email").value;
    const activity = activitySelect.value;

    try {
      const response = await fetch(
        `/activities/${encodeURIComponent(activity)}/signup?email=${encodeURIComponent(email)}`,
        { method: "POST" }
      );
      const result = await response.json();
      if (!response.ok) {
        showMessage(result.detail || "An error occurred", true);
        return;
      }

      showMessage(result.message);
      signupForm.reset();
      await fetchActivities();
    } catch (error) {
      showMessage("Failed to sign up. Please try again.", true);
      console.error("Error signing up:", error);
    }
  });

  (async () => {
    try {
      await refreshSignedInUser();
    } catch (error) {
      showAuthMessage(error.message || "Unable to verify your sign-in.", true);
    }
    await fetchActivities();
  })();
});
