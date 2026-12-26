// Runs before the page is drawn, so the light theme doesn't flash dark first.
try {
  if (JSON.parse(localStorage.getItem("wsage.v1") || "{}").light) document.documentElement.dataset.theme = "light";
} catch {
  /* storage blocked or damaged: dark */
}
