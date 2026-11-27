/**
 * VEIL - Sanitization & Redaction Engine
 * Implements Full Mask, Partial Mask, and Consistent Pseudonymization.
 * 100% Client-Side execution.
 */

const REDACTION_MODES = {
  FULL: 'FULL',
  PARTIAL: 'PARTIAL',
  PSEUDO: 'PSEUDO'
};

// In-memory session pseudonym registry: Map<normalizedRawString, pseudonym>
const pseudonymRegistry = new Map();
const pseudonymCounters = {
  EMAIL: 0,
  PHONE: 0,
  IPV4: 0,
  PAN: 0,
  AADHAAR: 0,
  CREDIT_CARD: 0
};

/**
 * Resets the in-memory pseudonym mapping session
 */
function resetPseudonymSession() {
  pseudonymRegistry.clear();
  for (const key of Object.keys(pseudonymCounters)) {
    pseudonymCounters[key] = 0;
  }
}

/**
 * Formats a single PII entity according to the selected mode
 * @param {Object} pii - Detection record { type, raw, value }
 * @param {string} mode - 'FULL' | 'PARTIAL' | 'PSEUDO'
 * @returns {string} Sanitized string replacement
 */
function maskEntity(pii, mode) {
  const { type, raw, value } = pii;

  // 1. FULL MASK MODE
  if (mode === REDACTION_MODES.FULL) {
    switch (type) {
      case PII_TYPES.EMAIL:
        return '[REDACTED: EMAIL]';
      case PII_TYPES.PHONE:
        return '[REDACTED: PHONE]';
      case PII_TYPES.IPV4:
        return '[REDACTED: IPV4]';
      case PII_TYPES.PAN:
        return '[REDACTED: PAN]';
      case PII_TYPES.AADHAAR:
        return '[REDACTED: AADHAAR]';
      case PII_TYPES.CREDIT_CARD:
        return '[REDACTED: CREDIT_CARD]';
      default:
        return '[REDACTED]';
    }
  }

  // 2. PARTIAL MASK MODE (Retain minimal non-identifying context)
  if (mode === REDACTION_MODES.PARTIAL) {
    switch (type) {
      case PII_TYPES.EMAIL: {
        const parts = raw.split('@');
        if (parts.length === 2) {
          const user = parts[0];
          const domain = parts[1];
          let maskedUser;
          if (user.length <= 2) {
            maskedUser = user[0] + '*';
          } else {
            maskedUser = user[0] + '***' + user[user.length - 1];
          }
          return `${maskedUser}@${domain}`;
        }
        return '***@***.com';
      }

      case PII_TYPES.PHONE: {
        const digits = raw.replace(/\D/g, '');
        const last4 = digits.slice(-4);
        if (raw.includes('+91')) {
          return `+91 XXXXX X${last4}`;
        } else if (raw.startsWith('0')) {
          return `0XXXXX${last4}`;
        }
        return `XXXXXX${last4}`;
      }

      case PII_TYPES.IPV4: {
        const octets = raw.split('.');
        if (octets.length === 4) {
          return `${octets[0]}.${octets[1]}.***.***`;
        }
        return '***.***.***.***';
      }

      case PII_TYPES.PAN: {
        const clean = raw.toUpperCase();
        if (clean.length === 10) {
          return `${clean.slice(0, 2)}*****${clean.slice(7)}`;
        }
        return 'XX*****XX';
      }

      case PII_TYPES.AADHAAR: {
        const digits = raw.replace(/\D/g, '');
        const last4 = digits.slice(-4);
        return `XXXX-XXXX-${last4}`;
      }

      case PII_TYPES.CREDIT_CARD: {
        const digits = raw.replace(/\D/g, '');
        const last4 = digits.slice(-4);
        return `****-****-****-${last4}`;
      }

      default:
        return '[REDACTED]';
    }
  }

  // 3. CONSISTENT PSEUDONYMIZATION MODE
  // Recurring entities must receive the exact same synthetic pseudonym
  if (mode === REDACTION_MODES.PSEUDO) {
    const lookupKey = `${type}:${value.toLowerCase()}`;
    if (pseudonymRegistry.has(lookupKey)) {
      return pseudonymRegistry.get(lookupKey);
    }

    pseudonymCounters[type] = (pseudonymCounters[type] || 0) + 1;
    const index = pseudonymCounters[type];
    const pseudonym = `[${type}_${index}]`;

    pseudonymRegistry.set(lookupKey, pseudonym);
    return pseudonym;
  }

  return '[REDACTED]';
}

/**
 * Sanitizes entire text string by replacing detected PII intervals
 * @param {string} originalText
 * @param {Array<Object>} detections - Sorted array of non-overlapping PII detections
 * @param {string} mode - 'FULL' | 'PARTIAL' | 'PSEUDO'
 * @returns {string} Sanitized output text
 */
function sanitizeText(originalText, detections, mode) {
  if (!originalText || detections.length === 0) {
    return originalText || '';
  }

  let result = '';
  let currentIndex = 0;

  for (const item of detections) {
    // Append unchanged segment before the PII
    result += originalText.slice(currentIndex, item.start);
    // Append sanitized replacement
    result += maskEntity(item, mode);
    currentIndex = item.end;
  }

  // Append remaining text after the final PII
  result += originalText.slice(currentIndex);
  return result;
}

// Export for browser global context
window.REDACTION_MODES = REDACTION_MODES;
window.resetPseudonymSession = resetPseudonymSession;
window.maskEntity = maskEntity;
window.sanitizeText = sanitizeText;
