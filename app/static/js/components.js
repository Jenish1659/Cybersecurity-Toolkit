// UI component helpers (modular companion to app.js)
export function createBadge(text, variant = "info") {
  const span = document.createElement("span");
  span.className = `metric-badge badge-${variant.toLowerCase()}`;
  span.textContent = text;
  return span;
}
