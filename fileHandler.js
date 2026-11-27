/**
 * VEIL - File I/O & Sample Data Handler
 * Supports local TXT/CSV loading, noisy sample injection, and sanitized output downloads.
 * 100% Client-Side. No data is transmitted externally.
 */

// Noisy test dataset containing all 6 PII categories (with valid and invalid Luhn examples)
const SAMPLE_DATA = `[2026-11-27 10:14:22.841] [WARN] Inbound HTTP POST /api/v1/customer/onboard from gateway 192.168.1.105 (proxy node 10.240.12.8).
Payload contains unencrypted user KYC records for applicant Vikram Malhotra (contact: vikram.malhotra@gateway-secure.in, backup: sarah.connor@cyberdyne.org).
Applicant contact phone: +91 98765 43210 / alternate line: 08765432109 reported for verification.
Identity records submitted: Indian Income Tax PAN ABCDE1234F (secondary director PAN: BZTPR9876K) and Citizen Aadhaar UID 4532 8901 2345 (masked card ref: 9876-5432-1098).
Billing instruments attached:
- Authorized Visa card (Luhn verified): 4532 0150 1234 5671
- Amex corporate card (Luhn verified): 3782 822463 10005
- Failed validation sequence (Invalid Luhn checksum / test noise): 4532 0150 1234 5678
Duplicate notification dispatched to sarah.connor@cyberdyne.org for secondary authorization sign-off.`;

let currentLoadedFileName = null;
let currentFileType = 'txt';

/**
 * Loads the noisy sample dataset into the input textarea and initiates scanning
 * Exposed globally so it can be called from button onclick or programmatic events
 */
function loadSample() {
  const input = document.getElementById('inputText');
  if (!input) return;

  const dataToLoad = window.SAMPLE_DATA || SAMPLE_DATA;
  input.value = dataToLoad;

  // Reset pseudonymization mapping for fresh document session
  if (typeof resetPseudonymSession === 'function') {
    resetPseudonymSession();
  } else if (typeof window.resetPseudonymSession === 'function') {
    window.resetPseudonymSession();
  }

  // Execute scan
  if (typeof executeScan === 'function') {
    executeScan(false);
  } else if (typeof window.executeScan === 'function') {
    window.executeScan(false);
  } else {
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }

  // Log activity
  if (typeof logActivity === 'function') {
    logActivity(
      'SAMPLE_LOADED',
      'Loaded noisy test dataset with Emails, Indian Phones, IPv4, PAN, Aadhaar, and Luhn valid/invalid Credit Cards.'
    );
  } else if (typeof window.logActivity === 'function') {
    window.logActivity(
      'SAMPLE_LOADED',
      'Loaded noisy test dataset with Emails, Indian Phones, IPv4, PAN, Aadhaar, and Luhn valid/invalid Credit Cards.'
    );
  }

  return dataToLoad;
}

/**
 * Ingests a File object (TXT or CSV) and triggers callback with content
 * @param {File} file
 * @param {Function} onSuccess - Callback(content, fileName, fileType)
 * @param {Function} onError - Callback(errorMessage)
 */
function handleFileUpload(file, onSuccess, onError) {
  if (!file) return;

  const fileName = file.name;
  const extension = fileName.split('.').pop().toLowerCase();

  if (extension !== 'txt' && extension !== 'csv') {
    if (onError) onError('Unsupported file type. Please upload a .txt or .csv file.');
    return;
  }

  currentLoadedFileName = fileName;
  currentFileType = extension;

  const reader = new FileReader();

  reader.onload = function(e) {
    const content = e.target.result;
    if (onSuccess) {
      onSuccess(content, fileName, extension);
    }
  };

  reader.onerror = function() {
    if (onError) onError('Failed to read file from local disk.');
  };

  reader.readAsText(file);
}

/**
 * Downloads sanitized text as a local file matching original format
 * @param {string} content - Sanitized string
 * @param {string} [customFileName] - Optional custom filename
 */
function downloadSanitizedFile(content, customFileName = null) {
  if (!content) {
    alert('There is no sanitized content to download.');
    return;
  }

  const extension = currentFileType === 'csv' ? 'csv' : 'txt';
  const defaultName = currentLoadedFileName 
    ? `sanitized_${currentLoadedFileName}`
    : `veil_sanitized_${Date.now()}.${extension}`;

  const fileName = customFileName || defaultName;
  const mimeType = extension === 'csv' ? 'text/csv;charset=utf-8;' : 'text/plain;charset=utf-8;';

  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);

  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();

  // Cleanup
  setTimeout(() => {
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }, 100);
}

// Export for browser global context
window.SAMPLE_DATA = SAMPLE_DATA;
window.loadSample = loadSample;
window.loadSampleData = loadSample;
window.handleFileUpload = handleFileUpload;
window.downloadSanitizedFile = downloadSanitizedFile;
window.getCurrentFileName = () => currentLoadedFileName;
window.getCurrentFileType = () => currentFileType;
