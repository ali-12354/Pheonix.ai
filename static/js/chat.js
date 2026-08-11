const form = document.getElementById("chatForm");
const input = document.getElementById("messageInput");
const stream = document.getElementById("chatMessages");
const sessionList = document.getElementById("chatSessionList");
const newChatButton = document.getElementById("newChatButton");
const rateLimitState = document.getElementById("rateLimitState");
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
      <div class="empty-logo">P</div>
      <h2>How can I help you check something?</h2>
      <div class="suggestion-grid">
        <button class="suggestion" type="button" data-prompt="Check this link: https://example.com/login">Check a suspicious link</button>
        <button class="suggestion" type="button" data-prompt="Analyze this email for phishing signs: Dear user, verify your account urgently at https://example.com">Analyze an email</button>
        <button class="suggestion" type="button" data-prompt="What should I do if I clicked a suspicious link?">Ask for next steps</button>
        <button class="suggestion" type="button" data-prompt="Explain why this message might be malicious.">Explain a verdict</button>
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

function setComposerLocked(isLocked) {
  rateLimitLocked = isLocked;
  if (input) {
    input.disabled = isLocked;
    input.placeholder = isLocked ? "Limit reached. Please try again later." : "Paste a URL, email, or scam message";
  }
  const submitButton = getSubmitButton();
  if (submitButton) {
    submitButton.disabled = isLocked;
    submitButton.textContent = isLocked ? "Limit reached" : "Send";
  }
}

function showRateLimitPopup(message) {
  document.querySelector(".rate-limit-backdrop")?.remove();

  const backdrop = createElement("div", "rate-limit-backdrop");
  const dialog = createElement("div", "rate-limit-dialog");
  dialog.setAttribute("role", "alertdialog");
  dialog.setAttribute("aria-modal", "true");
  dialog.setAttribute("aria-labelledby", "rateLimitTitle");

  const title = createElement("h2", "", "Limit reached");
  title.id = "rateLimitTitle";
  const body = createElement("p", "", message || "You can send up to 20 requests per hour. Please try again later.");
  const close = createElement("button", "primary-button full-width", "OK");
  close.type = "button";
  close.addEventListener("click", () => backdrop.remove());

  dialog.appendChild(title);
  dialog.appendChild(body);
  dialog.appendChild(close);
  backdrop.appendChild(dialog);
  document.body.appendChild(backdrop);
  close.focus();
}

function addMessage(role, content) {
  removeEmptyState();

  const wrapper = createElement("article", `message ${role}`);
  const avatar = createElement("div", `avatar ${role === "assistant" ? "assistant" : ""}`, role === "assistant" ? "P" : "You");
  const bubble = createElement("div", "bubble");

  if (typeof content === "string") {
    const paragraph = createElement("p", "", content);
    bubble.appendChild(paragraph);
  } else {
    bubble.appendChild(content);
  }

  wrapper.appendChild(avatar);
  wrapper.appendChild(bubble);
  stream.appendChild(wrapper);
  scrollToLatest();
  return wrapper;
}

function addThinkingMessage() {
  const thinking = createElement("div", "thinking");
  thinking.appendChild(createElement("span", "", "Phoenix is checking"));
  thinking.appendChild(createElement("span", "dot"));
  thinking.appendChild(createElement("span", "dot"));
  thinking.appendChild(createElement("span", "dot"));
  return addMessage("assistant", thinking);
}

function renderList(title, items, className) {
  const section = createElement("div");
  const heading = createElement("p", "", title);
  const list = createElement("ul", className);
  items.forEach((item) => {
    list.appendChild(createElement("li", "", item));
  });
  section.appendChild(heading);
  section.appendChild(list);
  return section;
}

function renderFeedback(checkId) {
  const row = createElement("div", "feedback-row");
  const yes = createElement("button", "ghost-button", "Correct");
  const no = createElement("button", "ghost-button", "Incorrect");

  yes.type = "button";
  no.type = "button";

  yes.addEventListener("click", () => submitFeedback(checkId, true, yes, no));
  no.addEventListener("click", () => submitFeedback(checkId, false, no, yes));

  row.appendChild(yes);
  row.appendChild(no);
  return row;
}

function renderVerdict(data) {
  const card = createElement("div", "verdict-card");
  const head = createElement("div", "verdict-head");
  const label = createElement("span", `verdict-label ${data.verdict}`, data.verdict);
  const confidence = createElement("strong", "", `${Math.round((data.confidence_score || 0) * 100)}% confidence`);

  head.appendChild(label);
  head.appendChild(confidence);
  card.appendChild(head);

  const explanation = createElement("p", "", data.explanation || "No explanation was returned.");
  const action = createElement("p", "", `Recommended action: ${data.recommended_action || "Review carefully."}`);

  card.appendChild(explanation);
  card.appendChild(action);

  const bar = createElement("div", "confidence-bar");
  const fill = createElement("div", "confidence-fill");
  fill.style.width = `${Math.max(0, Math.min(100, (data.confidence_score || 0) * 100))}%`;
  if (data.verdict === "malicious") {
    fill.style.background = "#b42318";
  } else if (data.verdict === "suspicious") {
    fill.style.background = "#d09419";
  }
  bar.appendChild(fill);
  card.appendChild(bar);

  if (Array.isArray(data.signals) && data.signals.length > 0) {
    card.appendChild(renderList("Signals Phoenix used:", data.signals, "signal-list"));
  }

  if (Array.isArray(data.steps) && data.steps.length > 0) {
    card.appendChild(renderList("What happened:", data.steps, "step-list"));
  }

  if (data.cache_hit) {
    card.appendChild(createElement("p", "muted", "This verdict was served from the cache."));
  }

  if (data.check_id) {
    card.appendChild(renderFeedback(data.check_id));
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
    addMessage("assistant", data.error || "Unable to open that chat.");
    return;
  }
  currentSessionId = data.session.id;
  stream.innerHTML = "";
  (data.messages || []).forEach((message) => {
    const verdict = message.role === "assistant" ? verdictFromStoredMessage(message) : null;
    addMessage(message.role, verdict ? renderVerdict(verdict) : message.content);
  });
  if (!(data.messages || []).length) renderEmptyState();
  clearActiveSession();
  sessionList.querySelector(`[data-session-id="${currentSessionId}"]`)?.classList.add("active");
}

function startNewChat() {
  currentSessionId = null;
  clearActiveSession();
  renderEmptyState();
  if (!rateLimitLocked) {
    input?.focus();
  }
}

async function submitFeedback(checkId, isCorrect, clicked, other) {
  clicked.disabled = true;
  other.disabled = true;
  clicked.textContent = "Recorded";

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
    clicked.textContent = isCorrect ? "Correct" : "Incorrect";
    addMessage("assistant", error.message || "Feedback failed.");
  }
}

function selectedType() {
  return form.querySelector('input[name="type"]:checked')?.value || "auto";
}

function resizeInput() {
  input.style.height = "auto";
  input.style.height = `${Math.min(input.scrollHeight, 160)}px`;
}

async function analyze(message) {
  if (rateLimitLocked) {
    showRateLimitPopup("Limit reached. You can send up to 20 requests per hour. Please try again later.");
    return;
  }

  addMessage("user", message);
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
      addMessage("assistant", data.error || "Phoenix could not analyze that submission.");
      return;
    }

    addMessage("assistant", renderVerdict(data));
    if (data.session) {
      currentSessionId = data.session.id;
      await loadSessions();
    }
  } catch (error) {
    thinking.remove();
    addMessage("assistant", error.message || "Network error. Please try again.");
  } finally {
    if (!rateLimitLocked) {
      submitButton.disabled = false;
    }
    scrollToLatest();
  }
}

function bindSuggestions() {
  document.querySelectorAll(".suggestion").forEach((button) => {
    button.addEventListener("click", () => {
      input.value = button.dataset.prompt || "";
      resizeInput();
      input.focus();
    });
  });
}

if (form && input && stream) {
  input.addEventListener("input", resizeInput);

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
    analyze(message);
  });

  bindSuggestions();
  newChatButton?.addEventListener("click", startNewChat);
  if (rateLimitState?.dataset.message) {
    setComposerLocked(true);
    showRateLimitPopup(rateLimitState.dataset.message);
  }
  loadSessions();
}
