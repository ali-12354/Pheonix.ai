const form = document.getElementById("chatForm");
const input = document.getElementById("messageInput");
const inputType = document.getElementById("inputType");
const stream = document.getElementById("chatMessages");
const sessionList = document.getElementById("chatSessionList");
const newChatButton = document.getElementById("newChatButton");
const clearInputButton = document.getElementById("clearInputButton");
const characterCount = document.getElementById("characterCount");
const rateLimitState = document.getElementById("rateLimitState");
const chatStatus = document.getElementById("chatStatus");
const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
let currentSessionId = null;
let rateLimitLocked = false;

function removeEmptyState() {
  const empty = stream.querySelector(".empty-state");
  if (empty) {
    empty.remove();
  }
}

function scrollToLatest() {
  stream.scrollTop = stream.scrollHeight;
}

function renderEmptyState() {
  stream.innerHTML = `
    <div class="feedback-prompt" hidden>Was this verdict correct?</div>
    <div class="empty-state">
      <div class="empty-state-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none">
          <path d="M12 3 20 7v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V7l8-4Z" stroke="currentColor" stroke-width="1.5"/>
          <path d="m9 12 2 2 4-4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <h2>What would you like to check today?</h2>
      <p class="empty-description">Paste a suspicious link, email, or message. Phoenix will help you understand the potential risk.</p>
      <div class="suggestion-grid">
        <button class="suggestion analysis-card" type="button" data-type="url" data-prompt="https://example.com/login">
          <span class="analysis-card-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M13 5h6v6M19 5l-9 9M18 13v5H6V6h5"/></svg></span>
          <span class="analysis-card-title">Link Analysis</span>
          <span class="analysis-card-description">Check whether a URL looks suspicious.</span>
        </button>
        <button class="suggestion analysis-card" type="button" data-type="email" data-prompt="Analyze this email for phishing signs: Dear user, verify your account urgently at https://example.com">
          <span class="analysis-card-icon" aria-hidden="true">@</span>
          <span class="analysis-card-title">Email Analysis</span>
          <span class="analysis-card-description">Inspect a suspicious email for phishing indicators.</span>
        </button>
        <button class="suggestion analysis-card" type="button" data-type="email" data-prompt="I received a message saying: Your account will be suspended. Verify your account urgently. Is this a scam?">
          <span class="analysis-card-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 4h14v16H5zM8 8h8M8 12h8M8 16h5"/></svg></span>
          <span class="analysis-card-title">Message Analysis</span>
          <span class="analysis-card-description">Review a text message for common scam patterns.</span>
        </button>
      </div>
    </div>`;
  bindSuggestions();
}

function createElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) {
    element.className = className;
  }
  if (text !== undefined) {
    element.textContent = text;
  }
  return element;
}

function getSubmitButton() {
  return form?.querySelector(".send-button") || null;
}

function setChatStatus(label, state) {
  if (!chatStatus) return;
  chatStatus.textContent = label;
  chatStatus.parentElement.classList.toggle("is-analyzing", state === "analyzing");
  chatStatus.parentElement.classList.toggle("is-locked", state === "locked");
}

function setComposerLocked(isLocked) {
  rateLimitLocked = isLocked;
  if (input) {
    input.disabled = isLocked;
    input.placeholder = isLocked ? "Limit reached. Please try again later." : "Message Phoenix about a suspicious link or message...";
  }
  const submitButton = getSubmitButton();
  if (submitButton) {
    submitButton.disabled = isLocked;
    const label = isLocked ? "Analysis limit reached" : "Analyze submission";
    submitButton.setAttribute("aria-label", label);
    submitButton.title = label;
  }
  if (isLocked) {
    setChatStatus("Limit reached", "locked");
  }
  updateCharacterCount();
}

function showRateLimitPopup(message) {
  document.querySelector(".rate-limit-backdrop")?.remove();

  const backdrop = createElement("div", "rate-limit-backdrop");
  const dialog = createElement("div", "rate-limit-dialog");
  dialog.setAttribute("role", "alertdialog");
  dialog.setAttribute("aria-modal", "true");
  dialog.setAttribute("aria-labelledby", "rateLimitTitle");

  const icon = createElement("span", "rate-limit-icon", "!");
  icon.setAttribute("aria-hidden", "true");
  const title = createElement("h2", "", "Limit reached");
  title.id = "rateLimitTitle";
  const body = createElement("p", "", message || "You can send up to 20 requests per hour. Please try again later.");
  const close = createElement("button", "primary-button full-width", "OK");
  close.type = "button";
  close.addEventListener("click", () => backdrop.remove());

  dialog.appendChild(icon);
  dialog.appendChild(title);
  dialog.appendChild(body);
  dialog.appendChild(close);
  backdrop.appendChild(dialog);
  document.body.appendChild(backdrop);
  close.focus();
}

function addMessage(role, content, options = {}) {
  removeEmptyState();

  const wrapper = createElement("article", `message ${role}`);
  if (content instanceof HTMLElement && content.classList.contains("verdict-card")) {
    wrapper.classList.add("report-message");
  }
  const bubble = createElement("div", "bubble");

  if (typeof content === "string") {
    const paragraph = createElement("p", "", content);
    bubble.appendChild(paragraph);
  } else {
    bubble.appendChild(content);
  }

  const meta = createElement("div", `message-meta ${role === "user" ? "user-meta" : "assistant-meta"}`);
  if (role === "user") {
    meta.appendChild(createElement("span", "message-role-name", "You"));
  } else {
    const dot = createElement("span", "message-role-dot");
    dot.setAttribute("aria-hidden", "true");
    meta.appendChild(dot);
    meta.appendChild(createElement("span", "message-role-name", "Phoenix"));
  }
  wrapper.appendChild(meta);
  wrapper.appendChild(bubble);
  if (role === "assistant" && options.actions !== false) {
    wrapper.appendChild(renderMessageActions(content, options.checkId));
  }
  stream.appendChild(wrapper);
  scrollToLatest();
  return wrapper;
}

function addChatError(message) {
  const notice = createElement("div", "chat-error-notice");
  notice.setAttribute("role", "alert");
  notice.appendChild(createElement("span", "chat-error-icon", "!"));
  const copy = createElement("div", "chat-error-copy");
  copy.appendChild(createElement("strong", "", "Something went wrong"));
  copy.appendChild(createElement("p", "", message));
  notice.appendChild(copy);
  return addMessage("assistant", notice, { actions: false });
}

function addThinkingMessage() {
  const progress = createElement("div", "analysis-progress");
  progress.setAttribute("role", "status");
  progress.setAttribute("aria-live", "polite");

  const dots = createElement("span", "analysis-progress-dots");
  dots.setAttribute("aria-hidden", "true");
  dots.appendChild(createElement("span", "analysis-progress-dot"));
  dots.appendChild(createElement("span", "analysis-progress-dot"));
  dots.appendChild(createElement("span", "analysis-progress-dot"));
  const copy = createElement("div", "analysis-progress-copy");
  copy.appendChild(createElement("strong", "", "Analyzing your message"));
  copy.appendChild(createElement("span", "", "Checking links and suspicious signals"));
  progress.appendChild(dots);
  progress.appendChild(copy);

  return addMessage("assistant", progress, { actions: false });
}

function appendActionIcon(button, pathData) {
  const namespace = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(namespace, "svg");
  icon.setAttribute("viewBox", "0 0 24 24");
  icon.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(namespace, "path");
  path.setAttribute("d", pathData);
  icon.appendChild(path);
  button.appendChild(icon);
}

function createMessageAction(label, iconPath) {
  const button = createElement("button", "message-action-button");
  button.type = "button";
  button.setAttribute("aria-label", label);
  button.title = label;
  appendActionIcon(button, iconPath);
  button.appendChild(createElement("span", "message-action-label", label));
  return button;
}

function responseText(content) {
  if (typeof content === "string") return content;
  const copy = content.cloneNode(true);
  copy.querySelectorAll(".message-actions, .feedback-row").forEach((element) => element.remove());
  return (copy.innerText || copy.textContent || "").trim();
}

function renderMessageActions(content, checkId) {
  const actions = createElement("div", "message-actions");
  const copy = createMessageAction("Copy", "M8 8h12v13H8zM4 16H3V3h12v1");
  copy.addEventListener("click", async () => {
    const label = copy.querySelector(".message-action-label");
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard access is unavailable.");
      }
      await navigator.clipboard.writeText(responseText(content));
      label.textContent = "Copied";
      copy.setAttribute("aria-label", "Response copied");
      copy.title = "Response copied";
    } catch (error) {
      label.textContent = "Copy failed";
      copy.setAttribute("aria-label", error.message || "Could not copy response");
      copy.title = error.message || "Could not copy response";
    }
    window.setTimeout(() => {
      if (!copy.isConnected) return;
      label.textContent = "Copy";
      copy.setAttribute("aria-label", "Copy");
      copy.title = "Copy";
    }, 1600);
  });
  actions.appendChild(copy);

  if (checkId) {
    const helpful = createMessageAction("Helpful", "M7 10v11H4V10h3Zm0 1 4-8c1-1 3 0 2 2l-1 4h6a2 2 0 0 1 2 2l-1 7a2 2 0 0 1-2 2H7");
    const notHelpful = createMessageAction("Not helpful", "M7 14V3H4v11h3Zm0-1 4 8c1 1 3 0 2-2l-1-4h6a2 2 0 0 0 2-2l-1-7a2 2 0 0 0-2-2H7");
    helpful.addEventListener("click", () => submitFeedback(checkId, true, helpful, notHelpful));
    notHelpful.addEventListener("click", () => submitFeedback(checkId, false, notHelpful, helpful));
    actions.appendChild(helpful);
    actions.appendChild(notHelpful);
  }
  return actions;
}

function addReportSection(card, title, className) {
  const section = createElement("section", `report-section ${className}`);
  section.appendChild(createElement("h4", "report-section-title", title));
  card.appendChild(section);
  return section;
}

function renderVerdict(data) {
  const card = createElement("div", "verdict-card");
  const verdictLabels = {
    safe: "No threat detected",
    suspicious: "Suspicious content detected",
    malicious: "Malicious content detected",
  };
  const verdictClass = Object.prototype.hasOwnProperty.call(verdictLabels, data.verdict)
    ? data.verdict
    : "unknown";
  const score = Number(data.confidence_score);
  const confidence = Number.isFinite(score) ? Math.max(0, Math.min(100, Math.round(score * 100))) : null;

  const header = createElement("header", `report-header ${verdictClass}`);
  const headingGroup = createElement("div", "report-heading-group");
  const statusIcon = createElement("span", "report-status-icon", verdictClass === "safe" ? "✓" : verdictClass === "unknown" ? "?" : "!");
  statusIcon.setAttribute("aria-hidden", "true");
  const headingCopy = createElement("div", "report-heading-copy");
  headingCopy.appendChild(createElement("span", "report-eyebrow", "PHOENIX THREAT ANALYSIS"));
  headingCopy.appendChild(createElement("h3", "report-heading", verdictLabels[verdictClass] || "Analysis result"));
  headingGroup.appendChild(statusIcon);
  headingGroup.appendChild(headingCopy);
  header.appendChild(headingGroup);

  const confidenceBlock = createElement("div", "report-confidence");
  confidenceBlock.appendChild(createElement("strong", "", confidence === null ? "N/A" : `${confidence}%`));
  confidenceBlock.appendChild(createElement("span", "", "confidence"));
  header.appendChild(confidenceBlock);
  card.appendChild(header);

  if (confidence !== null) {
    const meter = createElement("div", `confidence-bar ${verdictClass}`);
    meter.setAttribute("role", "meter");
    meter.setAttribute("aria-label", "Analysis confidence");
    meter.setAttribute("aria-valuemin", "0");
    meter.setAttribute("aria-valuemax", "100");
    meter.setAttribute("aria-valuenow", String(confidence));
    const fill = createElement("div", "confidence-fill");
    fill.style.width = `${confidence}%`;
    meter.appendChild(fill);
    card.appendChild(meter);
  }

  const summary = addReportSection(card, "Analysis summary", "report-summary");
  summary.appendChild(createElement("p", "report-copy", data.explanation || "No explanation was returned."));

  const signals = Array.isArray(data.signals)
    ? data.signals.filter((signal) => typeof signal === "string" && signal.trim())
    : [];
  if (signals.length) {
    const signalSection = addReportSection(card, "Signals detected", "report-signals");
    const list = createElement("ul", "signal-list");
    signals.forEach((signal) => {
      const item = createElement("li", "signal-item");
      item.appendChild(createElement("span", "signal-dot", ""));
      item.appendChild(createElement("span", "signal-copy", signal));
      item.appendChild(createElement("span", "signal-tag", "Observed"));
      list.appendChild(item);
    });
    signalSection.appendChild(list);
  }

  const recommendation = addReportSection(card, "Recommended next step", "report-recommendation");
  const recommendationBox = createElement("div", "recommendation-box");
  recommendationBox.appendChild(createElement("span", "recommendation-number", "1"));
  recommendationBox.appendChild(createElement("p", "report-copy", data.recommended_action || "No recommended action was provided."));
  recommendation.appendChild(recommendationBox);

  const urls = Array.isArray(data.extracted_urls)
    ? data.extracted_urls.filter((url) => typeof url === "string" && url.trim())
    : [];
  if (urls.length) {
    const urlSection = addReportSection(card, "URLs found in submission", "report-urls");
    const urlList = createElement("ul", "extracted-url-list");
    urls.forEach((url) => urlList.appendChild(createElement("li", "extracted-url", url)));
    urlSection.appendChild(urlList);
  }

  card.appendChild(createElement(
    "p",
    "report-disclaimer",
    "Automated analysis can miss risks. Verify important security decisions independently."
  ));

  if (data.cache_hit) {
    card.appendChild(createElement("p", "report-cache-note", "This result was retrieved from the analysis cache."));
  }

  return card;
}

function verdictFromStoredMessage(message) {
  return message?.metadata?.data?.additional_kwargs?.phoenix_verdict || message?.metadata?.phoenix_verdict || null;
}

function clearActiveSession() {
  sessionList?.querySelectorAll(".chat-session-item.active").forEach((item) => item.classList.remove("active"));
}

function renderSessionList(sessions) {
  if (!sessionList) return;
  sessionList.innerHTML = "";
  if (!sessions.length) {
    sessionList.appendChild(createElement("div", "history-empty", "No previous chats yet."));
    return;
  }
  sessions.forEach((session) => {
    const button = createElement("button", `chat-session-item ${session.id === currentSessionId ? "active" : ""}`, session.title || "New chat");
    button.type = "button";
    button.dataset.sessionId = session.id;
    button.addEventListener("click", () => loadSession(session.id));
    sessionList.appendChild(button);
  });
}

async function loadSessions() {
  if (!sessionList?.dataset.sessionsEndpoint) return;
  try {
    const response = await fetch(sessionList.dataset.sessionsEndpoint);
    if (!response.ok) throw new Error("Unable to load chat history.");
    const data = await response.json();
    renderSessionList(data.sessions || []);
  } catch (error) {
    sessionList.innerHTML = "";
    sessionList.appendChild(createElement("div", "history-empty", error.message || "Chat history unavailable."));
  }
}

async function loadSession(sessionId) {
  if (!sessionList?.dataset.sessionsEndpoint) return;
  const response = await fetch(`${sessionList.dataset.sessionsEndpoint}/${sessionId}`);
  const data = await response.json();
  if (!response.ok) {
    addChatError(data.error || "Unable to open that chat.");
    return;
  }
  currentSessionId = data.session.id;
  stream.innerHTML = "";
  (data.messages || []).forEach((message) => {
    const verdict = message.role === "assistant" ? verdictFromStoredMessage(message) : null;
    const content = verdict && !verdict.follow_up ? renderVerdict(verdict) : message.content;
    addMessage(message.role, content, { checkId: verdict?.check_id });
  });
  if (!(data.messages || []).length) renderEmptyState();
  clearActiveSession();
  sessionList.querySelector(`[data-session-id="${currentSessionId}"]`)?.classList.add("active");
}

function startNewChat() {
  currentSessionId = null;
  clearActiveSession();
  input.value = "";
  inputType.value = "auto";
  resizeInput();
  updateCharacterCount();
  renderEmptyState();
  if (!rateLimitLocked) {
    input?.focus();
  }
}

async function submitFeedback(checkId, isCorrect, clicked, other) {
  clicked.disabled = true;
  other.disabled = true;
  const label = clicked.querySelector(".message-action-label");
  label.textContent = "Recorded";
  clicked.setAttribute("aria-label", "Feedback recorded");
  clicked.title = "Feedback recorded";

  try {
    const response = await fetch("/api/v1/feedback", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        check_id: checkId,
        is_correct: isCorrect,
        rating: isCorrect ? 5 : 2,
        comment: isCorrect ? "Web chat verdict was correct" : "Web chat verdict needs review",
      }),
    });

    if (!response.ok) {
      throw new Error("Feedback was not recorded");
    }
  } catch (error) {
    clicked.disabled = false;
    other.disabled = false;
    const originalLabel = isCorrect ? "Helpful" : "Not helpful";
    label.textContent = originalLabel;
    clicked.setAttribute("aria-label", originalLabel);
    clicked.title = originalLabel;
    addChatError(error.message || "Feedback failed.");
  }
}

function selectedType() {
  return inputType?.value || "auto";
}

function resizeInput() {
  input.style.height = "auto";
  input.style.height = `${Math.min(input.scrollHeight, 160)}px`;
}

function updateCharacterCount() {
  if (!input || !form) return;
  const limit = selectedType() === "url"
    ? Number(form.dataset.urlLimit)
    : Number(form.dataset.textLimit);
  const overLimit = input.value.length > limit;
  if (characterCount) {
    characterCount.textContent = `${input.value.length.toLocaleString()} / ${limit.toLocaleString()}`;
    characterCount.classList.toggle("over-limit", overLimit);
  }
  if (clearInputButton) {
    clearInputButton.disabled = !input.value;
  }
  const submitButton = getSubmitButton();
  if (submitButton) {
    submitButton.disabled = rateLimitLocked || overLimit;
  }
}

async function analyze(message) {
  if (rateLimitLocked) {
    showRateLimitPopup("Limit reached. You can send up to 20 requests per hour. Please try again later.");
    return;
  }

  addMessage("user", message);
  setChatStatus("Analyzing", "analyzing");
  const thinking = addThinkingMessage();
  const submitButton = getSubmitButton();
  submitButton.disabled = true;

  try {
    const response = await fetch(form.dataset.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": csrfToken,
      },
      body: JSON.stringify({
        message,
        type: selectedType(),
        session_id: currentSessionId,
      }),
    });

    const data = await response.json().catch(() => ({}));
    thinking.remove();

    if (response.status === 429 || data.rate_limited) {
      setComposerLocked(true);
      showRateLimitPopup(data.error || "Limit reached. You can send up to 20 requests per hour. Please try again later.");
      return;
    }

    if (!response.ok) {
      addChatError(data.error || "Phoenix could not analyze that submission.");
      return;
    }

    if (data.conversation) {
      addMessage("assistant", data.message || "Hi! Send me a link or message whenever you'd like it checked.");
    } else {
      addMessage(
        "assistant",
        data.follow_up ? data.explanation : renderVerdict(data),
        { checkId: data.check_id }
      );
    }
    if (data.session) {
      currentSessionId = data.session.id;
      await loadSessions();
    }
  } catch (error) {
    thinking.remove();
    addChatError(error.message || "Network error. Please try again.");
  } finally {
    if (!rateLimitLocked) {
      submitButton.disabled = false;
      setChatStatus("Ready", "ready");
    } else {
      setChatStatus("Limit reached", "locked");
    }
    scrollToLatest();
  }
}

function bindSuggestions() {
  document.querySelectorAll(".suggestion").forEach((button) => {
    button.addEventListener("click", () => {
      input.value = button.dataset.prompt || "";
      inputType.value = button.dataset.type || "auto";
      resizeInput();
      updateCharacterCount();
      input.focus();
    });
  });
}

if (form && input && stream) {
  input.addEventListener("input", () => {
    resizeInput();
    updateCharacterCount();
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (rateLimitLocked) {
      showRateLimitPopup("Limit reached. You can send up to 20 requests per hour. Please try again later.");
      return;
    }
    const message = input.value.trim();
    if (!message) {
      return;
    }
    input.value = "";
    resizeInput();
    updateCharacterCount();
    analyze(message);
  });

  bindSuggestions();
  newChatButton?.addEventListener("click", startNewChat);
  clearInputButton?.addEventListener("click", () => {
    input.value = "";
    inputType.value = "auto";
    resizeInput();
    updateCharacterCount();
    input.focus();
  });
  updateCharacterCount();
  if (rateLimitState?.dataset.message) {
    setComposerLocked(true);
    showRateLimitPopup(rateLimitState.dataset.message);
  }
  loadSessions().then(() => {
    const requestedSessionId = new URLSearchParams(window.location.search).get("session_id");
    if (requestedSessionId && /^\d+$/.test(requestedSessionId)) {
      loadSession(requestedSessionId);
    }
  });
}
