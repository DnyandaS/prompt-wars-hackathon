/**
 * VEIL - Privacy-Preserving Activity Logger
 * Strictly Zero-Knowledge: Never logs or stores raw user input or sensitive PII.
 * Records only operational metadata, timestamps, and aggregate detection statistics.
 */

const activityLogs = [];
const MAX_LOGS = 50;

/**
 * Appends an activity event to the session log
 * @param {string} action - Event identifier (e.g., 'SCAN_COMPLETED')
 * @param {string} message - Descriptive metadata
 * @param {Object} metrics - Aggregate counts (no raw data)
 */
function logActivity(action, message, metrics = null) {
  const now = new Date();
  const timeString = now.toTimeString().split(' ')[0] + '.' + String(now.getMilliseconds()).padStart(3, '0');

  const entry = {
    id: Date.now() + Math.random().toString(36).substring(2, 6),
    timestamp: timeString,
    action: action,
    message: message,
    metrics: metrics ? { ...metrics } : null
  };

  activityLogs.unshift(entry);
  if (activityLogs.length > MAX_LOGS) {
    activityLogs.pop();
  }

  renderActivityLogs();
}

/**
 * Clears all in-memory activity logs
 */
function clearActivityLogs() {
  activityLogs.length = 0;
  renderActivityLogs();
}

/**
 * Renders the activity log UI
 */
function renderActivityLogs() {
  const container = document.getElementById('activityLogList');
  if (!container) return;

  if (activityLogs.length === 0) {
    container.innerHTML = `
      <div class="log-empty">
        <span class="log-icon">🛡️</span>
        <span>No operational events recorded yet. Ready for secure scanning.</span>
      </div>
    `;
    return;
  }

  container.innerHTML = activityLogs.map(log => {
    let metricsHtml = '';
    if (log.metrics) {
      const parts = [];
      if (log.metrics.total !== undefined) parts.push(`Total: <strong>${log.metrics.total}</strong>`);
      if (log.metrics.EMAIL) parts.push(`Email: ${log.metrics.EMAIL}`);
      if (log.metrics.PHONE) parts.push(`Phone: ${log.metrics.PHONE}`);
      if (log.metrics.IPV4) parts.push(`IPv4: ${log.metrics.IPV4}`);
      if (log.metrics.PAN) parts.push(`PAN: ${log.metrics.PAN}`);
      if (log.metrics.AADHAAR) parts.push(`Aadhaar: ${log.metrics.AADHAAR}`);
      if (log.metrics.CREDIT_CARD) parts.push(`Cards: ${log.metrics.CREDIT_CARD}`);

      if (parts.length > 0) {
        metricsHtml = `<div class="log-metrics">${parts.join(' &bull; ')}</div>`;
      }
    }

    return `
      <div class="log-item">
        <div class="log-header">
          <span class="log-time">[${log.timestamp}]</span>
          <span class="log-badge log-badge-${log.action.toLowerCase()}">${log.action}</span>
          <span class="log-msg">${log.message}</span>
        </div>
        ${metricsHtml}
      </div>
    `;
  }).join('');
}

// Export for browser global context
window.logActivity = logActivity;
window.clearActivityLogs = clearActivityLogs;
window.renderActivityLogs = renderActivityLogs;
