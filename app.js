/**
 * VEIL - Master Application Orchestrator
 * Connects Detectors, Sanitizers, File Handler, and Logger to the UI.
 * 100% Client-Side execution.
 */

function initApp() {
  // DOM Elements
  const inputText = document.getElementById('inputText');
  const outputText = document.getElementById('outputText');
  const inputMeta = document.getElementById('inputMeta');
  const outputMeta = document.getElementById('outputMeta');

  const btnScan = document.getElementById('btnScan');
  const btnSample = document.getElementById('btnSample');
  const btnUploadTrigger = document.getElementById('btnUploadTrigger');
  const fileInput = document.getElementById('fileInput');
  const btnDownload = document.getElementById('btnDownload');
  const btnClear = document.getElementById('btnClear');
  const btnCopy = document.getElementById('btnCopy');
  const btnClearLogs = document.getElementById('btnClearLogs');

  const modeButtons = document.querySelectorAll('.mode-btn');
  const dropOverlay = document.getElementById('dropOverlay');
  const paneOriginal = document.getElementById('paneOriginal');

  // Metric Cards
  const metricTotal = document.getElementById('metricTotal');
  const metricEmail = document.getElementById('metricEmail');
  const metricPhone = document.getElementById('metricPhone');
  const metricIpv4 = document.getElementById('metricIpv4');
  const metricPan = document.getElementById('metricPan');
  const metricAadhaar = document.getElementById('metricAadhaar');
  const metricCard = document.getElementById('metricCard');

  // Breakdown Table
  const breakdownCount = document.getElementById('breakdownCount');
  const breakdownTableBody = document.getElementById('breakdownTableBody');

  // App State
  let activeMode = REDACTION_MODES.FULL;
  let currentDetections = [];
  let scanDebounceTimer = null;

  const MODE_TITLES = {
    [REDACTION_MODES.FULL]: 'Full Mask',
    [REDACTION_MODES.PARTIAL]: 'Partial Mask',
    [REDACTION_MODES.PSEUDO]: 'Consistent Pseudonym'
  };

  /**
   * Updates line & character metadata for input
   */
  function updateInputMeta(text) {
    if (!inputMeta) return;
    const chars = text ? text.length : 0;
    const lines = text ? text.split('\n').length : 0;
    inputMeta.textContent = `${chars.toLocaleString()} chars | ${lines.toLocaleString()} lines`;
  }

  /**
   * Updates metric counter DOM elements
   */
  function updateCounters(metrics) {
    if (metricTotal) metricTotal.textContent = metrics.total;
    if (metricEmail) metricEmail.textContent = metrics[PII_TYPES.EMAIL] || 0;
    if (metricPhone) metricPhone.textContent = metrics[PII_TYPES.PHONE] || 0;
    if (metricIpv4) metricIpv4.textContent = metrics[PII_TYPES.IPV4] || 0;
    if (metricPan) metricPan.textContent = metrics[PII_TYPES.PAN] || 0;
    if (metricAadhaar) metricAadhaar.textContent = metrics[PII_TYPES.AADHAAR] || 0;
    if (metricCard) metricCard.textContent = metrics[PII_TYPES.CREDIT_CARD] || 0;
  }

  /**
   * Populates the PII breakdown table
   */
  function renderBreakdownTable(detections) {
    if (!breakdownTableBody) return;
    if (breakdownCount) {
      breakdownCount.textContent = `${detections.length} ${detections.length === 1 ? 'entity' : 'entities'}`;
    }

    if (detections.length === 0) {
      breakdownTableBody.innerHTML = `
        <tr>
          <td colspan="5" class="empty-state">No sensitive entities detected in the current text.</td>
        </tr>
      `;
      return;
    }

    const typeChipClass = {
      [PII_TYPES.EMAIL]: 'chip-email',
      [PII_TYPES.PHONE]: 'chip-phone',
      [PII_TYPES.IPV4]: 'chip-ipv4',
      [PII_TYPES.PAN]: 'chip-pan',
      [PII_TYPES.AADHAAR]: 'chip-aadhaar',
      [PII_TYPES.CREDIT_CARD]: 'chip-card'
    };

    breakdownTableBody.innerHTML = detections.map((item, idx) => {
      const chipClass = typeChipClass[item.type] || 'chip-email';
      const label = PII_CONFIG[item.type]?.label || item.type;
      const maskedSample = maskEntity(item, activeMode);

      let validationNote = 'Pattern Verified';
      if (item.type === PII_TYPES.CREDIT_CARD) {
        validationNote = '<span class="status-badge"><span>✓</span> Luhn Validated (Mod 10)</span>';
      } else if (item.type === PII_TYPES.AADHAAR) {
        validationNote = '<span class="status-badge"><span>✓</span> 12-Digit UID Check</span>';
      } else if (item.type === PII_TYPES.PAN) {
        validationNote = '<span class="status-badge"><span>✓</span> Income Tax Format</span>';
      }

      return `
        <tr>
          <td style="color: var(--text-dim);">${idx + 1}</td>
          <td><span class="pii-chip ${chipClass}">${label}</span></td>
          <td style="color: var(--text-muted);">[${item.start}:${item.end}]</td>
          <td>${validationNote}</td>
          <td style="color: var(--accent-cyan); font-weight: 500;">${maskedSample}</td>
        </tr>
      `;
    }).join('');
  }

  /**
   * Primary Scan & Sanitize Routine
   * Detects PII, updates metrics, sanitizes text according to active mode.
   * @param {boolean} recordLog - Whether to write an activity log
   */
  function executeScan(recordLog = true) {
    if (!inputText) return;
    const rawText = inputText.value;
    updateInputMeta(rawText);

    if (!rawText.trim()) {
      currentDetections = [];
      if (outputText) outputText.value = '';
      updateCounters({ total: 0 });
      renderBreakdownTable([]);
      return;
    }

    // 1. Run Detection Engine
    currentDetections = detectPII(rawText);

    // 2. Compute Metric Statistics (aggregates only, no raw PII stored)
    const metrics = {
      total: currentDetections.length,
      [PII_TYPES.EMAIL]: 0,
      [PII_TYPES.PHONE]: 0,
      [PII_TYPES.IPV4]: 0,
      [PII_TYPES.PAN]: 0,
      [PII_TYPES.AADHAAR]: 0,
      [PII_TYPES.CREDIT_CARD]: 0
    };

    for (const item of currentDetections) {
      if (metrics[item.type] !== undefined) {
        metrics[item.type]++;
      }
    }

    // 3. Update UI Metrics
    updateCounters(metrics);

    // 4. Sanitize Output Text
    const sanitized = sanitizeText(rawText, currentDetections, activeMode);
    if (outputText) outputText.value = sanitized;

    // 5. Update Entity Breakdown Table
    renderBreakdownTable(currentDetections);

    // 6. Record Zero-Knowledge Log
    if (recordLog && typeof logActivity === 'function') {
      logActivity(
        'SCAN_COMPLETED',
        `Processed ${rawText.length} characters. Identified ${metrics.total} sensitive PII entities under ${MODE_TITLES[activeMode]} mode.`,
        metrics
      );
    }
  }

  // Expose executeScan globally for external calls
  window.executeScan = executeScan;

  /**
   * Sets the active redaction mode
   * @param {string} mode - 'FULL' | 'PARTIAL' | 'PSEUDO'
   */
  function setRedactionMode(mode) {
    if (!REDACTION_MODES[mode]) return;
    activeMode = mode;

    // Update active button state
    modeButtons.forEach(btn => {
      btn.classList.toggle('active', btn.dataset.mode === mode);
    });

    if (outputMeta) outputMeta.textContent = `Mode: ${MODE_TITLES[mode]}`;

    // Re-sanitize existing text immediately without re-detecting
    if (inputText) {
      const rawText = inputText.value;
      if (rawText && currentDetections.length > 0) {
        const sanitized = sanitizeText(rawText, currentDetections, activeMode);
        if (outputText) outputText.value = sanitized;
        renderBreakdownTable(currentDetections);
      }
    }

    if (typeof logActivity === 'function') {
      logActivity(
        'MODE_CHANGED',
        `Switched sanitization strategy to ${MODE_TITLES[mode]}. Output re-rendered.`
      );
    }
  }

  // ==========================================================================
  // Event Bindings
  // ==========================================================================

  // Redaction Mode Selector
  modeButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      setRedactionMode(btn.dataset.mode);
    });
  });

  // Scan & Sanitize Button
  if (btnScan) {
    btnScan.addEventListener('click', () => {
      executeScan(true);
    });
  }

  // Real-time debounced scanning on text typing
  if (inputText) {
    inputText.addEventListener('input', () => {
      updateInputMeta(inputText.value);
      clearTimeout(scanDebounceTimer);
      scanDebounceTimer = setTimeout(() => {
        executeScan(false); // Silent scan while typing
      }, 250);
    });
  }

  // Load Sample Button event listener
  if (btnSample) {
    btnSample.addEventListener('click', (e) => {
      e.preventDefault();
      if (typeof window.loadSample === 'function') {
        window.loadSample();
      } else if (typeof loadSample === 'function') {
        loadSample();
      }
    });
  }

  // File Upload Trigger
  if (btnUploadTrigger && fileInput) {
    btnUploadTrigger.addEventListener('click', () => {
      fileInput.value = '';
      fileInput.click();
    });

    fileInput.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;

      handleFileUpload(
        file,
        (content, fileName) => {
          if (typeof resetPseudonymSession === 'function') resetPseudonymSession();
          inputText.value = content;
          executeScan(false);
          if (typeof logActivity === 'function') {
            logActivity(
              'FILE_LOADED',
              `Imported "${fileName}" (${content.length} bytes). Automated PII classification executed.`
            );
          }
        },
        (error) => {
          alert(error);
        }
      );
    });
  }

  // Drag & Drop File Handling
  if (paneOriginal && dropOverlay) {
    paneOriginal.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropOverlay.classList.add('active');
    });

    paneOriginal.addEventListener('dragleave', (e) => {
      if (e.target === dropOverlay || !paneOriginal.contains(e.relatedTarget)) {
        dropOverlay.classList.remove('active');
      }
    });

    paneOriginal.addEventListener('drop', (e) => {
      e.preventDefault();
      dropOverlay.classList.remove('active');

      const file = e.dataTransfer.files[0];
      if (!file) return;

      handleFileUpload(
        file,
        (content, fileName) => {
          if (typeof resetPseudonymSession === 'function') resetPseudonymSession();
          inputText.value = content;
          executeScan(false);
          if (typeof logActivity === 'function') {
            logActivity(
              'FILE_LOADED',
              `Dropped file "${fileName}" loaded into vault.`
            );
          }
        },
        (error) => {
          alert(error);
        }
      );
    });
  }

  // Download Output
  if (btnDownload) {
    btnDownload.addEventListener('click', () => {
      const textToDownload = outputText ? outputText.value : '';
      if (!textToDownload.trim()) {
        alert('There is no sanitized output available to download.');
        return;
      }

      downloadSanitizedFile(textToDownload);
      if (typeof logActivity === 'function') {
        logActivity(
          'FILE_DOWNLOADED',
          'Exported sanitized output document securely to local disk.'
        );
      }
    });
  }

  // Copy Output to Clipboard
  if (btnCopy) {
    btnCopy.addEventListener('click', async () => {
      const textToCopy = outputText ? outputText.value : '';
      if (!textToCopy.trim()) return;

      try {
        await navigator.clipboard.writeText(textToCopy);
        const originalHtml = btnCopy.innerHTML;
        btnCopy.innerHTML = '<span style="color: var(--accent-emerald);">✓ Copied!</span>';
        setTimeout(() => {
          btnCopy.innerHTML = originalHtml;
        }, 1800);
      } catch {
        outputText.select();
        document.execCommand('copy');
      }
    });
  }

  // Clear All
  if (btnClear) {
    btnClear.addEventListener('click', () => {
      if (typeof resetPseudonymSession === 'function') resetPseudonymSession();
      if (inputText) inputText.value = '';
      if (outputText) outputText.value = '';
      currentDetections = [];
      updateInputMeta('');
      updateCounters({ total: 0 });
      renderBreakdownTable([]);
      if (typeof logActivity === 'function') {
        logActivity('CLEARED', 'Workspace wiped. Memory and pseudonym mappings cleared.');
      }
    });
  }

  // Clear Logs
  if (btnClearLogs) {
    btnClearLogs.addEventListener('click', () => {
      if (typeof clearActivityLogs === 'function') clearActivityLogs();
    });
  }

  // Initialize System
  if (typeof logActivity === 'function') {
    logActivity('ENGINE_READY', 'VEIL privacy intelligence engine initialized in local browser memory.');
  }
}

// Ensure initApp runs whether DOMContentLoaded has already fired or not
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
