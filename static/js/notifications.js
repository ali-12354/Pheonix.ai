document.querySelectorAll(".flash[data-dismiss-after]").forEach((notification) => {
  const delay = Number(notification.dataset.dismissAfter);
  if (!Number.isFinite(delay) || delay <= 0) return;

  window.setTimeout(() => {
    notification.classList.add("is-dismissing");
    window.setTimeout(() => notification.remove(), 240);
  }, delay);
});
