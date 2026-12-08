// Chart rendering helpers (modular companion to app.js)
export function destroyChartIfExists(chartInstance) {
  if (chartInstance && typeof chartInstance.destroy === "function") {
    chartInstance.destroy();
  }
}
