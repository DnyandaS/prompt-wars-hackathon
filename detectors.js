/**
 * VEIL - PII Detection Engine
 * 100% Client-Side Detection & Validation
 * Strictly zero external dependencies or network transmission.
 */

const PII_TYPES = {
  EMAIL: 'EMAIL',
  PHONE: 'PHONE',
  IPV4: 'IPV4',
  PAN: 'PAN',
  AADHAAR: 'AADHAAR',
  CREDIT_CARD: 'CREDIT_CARD'
};

const PII_CONFIG = {
  [PII_TYPES.EMAIL]: {
    label: 'Email Address',
    color: '#00D4FF',
    badgeClass: 'badge-email'
  },
  [PII_TYPES.PHONE]: {
    label: 'Indian Phone',
    color: '#38BDF8',
    badgeClass: 'badge-phone'
  },
  [PII_TYPES.IPV4]: {
    label: 'IPv4 Address',
    color: '#818CF8',
    badgeClass: 'badge-ipv4'
  },
  [PII_TYPES.PAN]: {
    label: 'Indian PAN',
    color: '#F59E0B',
    badgeClass: 'badge-pan'
  },
  [PII_TYPES.AADHAAR]: {
    label: 'Aadhaar Number',
    color: '#EC4899',
    badgeClass: 'badge-aadhaar'
  },
  [PII_TYPES.CREDIT_CARD]: {
    label: 'Credit Card',
    color: '#EF4444',
    badgeClass: 'badge-card'
  }
};

/**
 * Validates a numeric string using the Luhn Algorithm (Mod 10 Checksum)
 * @param {string} value - Raw string containing credit card digits
 * @returns {boolean} True if passes Luhn checksum
 */
function validateLuhn(value) {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;

  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = parseInt(digits.charAt(i), 10);
    if (isNaN(digit)) return false;

    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return (sum % 10) === 0;
}

/**
 * Detects all PII entities within a text string.
 * Resolves overlapping spans prioritizing validated high-specificity patterns.
 * @param {string} text - Raw input text
 * @returns {Array<Object>} Sorted list of non-overlapping PII detection records
 */
function detectPII(text) {
  if (!text || typeof text !== 'string') {
    return [];
  }

  const candidates = [];

  // 1. Credit Card Numbers (13-19 digits, space or hyphen separated, verified via Luhn)
  const ccRegex = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
  let match;
  while ((match = ccRegex.exec(text)) !== null) {
    const raw = match[0];
    const cleaned = raw.replace(/\D/g, '');
    if (cleaned.length >= 13 && cleaned.length <= 19 && validateLuhn(cleaned)) {
      candidates.push({
        type: PII_TYPES.CREDIT_CARD,
        raw: raw,
        value: cleaned,
        start: match.index,
        end: match.index + raw.length,
        priority: 10 // Highest priority due to algorithmic validation
      });
    }
  }

  // 2. Aadhaar Numbers (12 digits, first digit 2-9, formatted as 4-4-4 or continuous)
  // Boundary check ensures it does not match inside 16-digit card sequences
  const aadhaarRegex = /(?<!\d)(?<!\d[ -])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)/g;
  while ((match = aadhaarRegex.exec(text)) !== null) {
    const raw = match[0];
    const cleaned = raw.replace(/\D/g, '');
    if (cleaned.length === 12) {
      candidates.push({
        type: PII_TYPES.AADHAAR,
        raw: raw,
        value: cleaned,
        start: match.index,
        end: match.index + raw.length,
        priority: 8
      });
    }
  }

  // 3. Indian PAN Numbers (5 letters, 4 digits, 1 letter)
  const panRegex = /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/gi;
  while ((match = panRegex.exec(text)) !== null) {
    const raw = match[0];
    candidates.push({
      type: PII_TYPES.PAN,
      raw: raw,
      value: raw.toUpperCase(),
      start: match.index,
      end: match.index + raw.length,
      priority: 7
    });
  }

  // 4. IPv4 Addresses (Strict 0.0.0.0 to 255.255.255.255)
  const ipv4Regex = /(?<![\w.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![\w.])/g;
  while ((match = ipv4Regex.exec(text)) !== null) {
    const raw = match[0];
    candidates.push({
      type: PII_TYPES.IPV4,
      raw: raw,
      value: raw,
      start: match.index,
      end: match.index + raw.length,
      priority: 6
    });
  }

  // 5. Email Addresses (RFC 5322 compatible)
  const emailRegex = /(?<![\w.+-])[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?![\w.-])/g;
  while ((match = emailRegex.exec(text)) !== null) {
    const raw = match[0];
    candidates.push({
      type: PII_TYPES.EMAIL,
      raw: raw,
      value: raw.toLowerCase(),
      start: match.index,
      end: match.index + raw.length,
      priority: 5
    });
  }

  // 6. Indian Phone Numbers (10 digits starting with 6, 7, 8, or 9, optional +91, 91, or 0 prefix)
  // Boundary check ensures it does not match inside longer digit sequences
  const phoneRegex = /(?<!\d)(?<!\d[ -])(?:(?:\+91|91|0)[ -]?)?[6-9]\d{2}[ -]?\d{3}[ -]?\d{4}(?![ -]?\d)|(?<!\d)(?<!\d[ -])(?:(?:\+91|91|0)[ -]?)?[6-9]\d{4}[ -]?\d{5}(?![ -]?\d)/g;
  while ((match = phoneRegex.exec(text)) !== null) {
    const raw = match[0];
    const cleaned = raw.replace(/\D/g, '');
    // Ensure it terminates with 10 digits starting with 6-9
    const core10 = cleaned.slice(-10);
    if (/^[6-9]\d{9}$/.test(core10)) {
      candidates.push({
        type: PII_TYPES.PHONE,
        raw: raw,
        value: raw,
        start: match.index,
        end: match.index + raw.length,
        priority: 4
      });
    }
  }

  // Resolve overlaps:
  // Sort by start position ascending, then by priority descending, then length descending
  candidates.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (b.priority !== a.priority) return b.priority - a.priority;
    return (b.end - b.start) - (a.end - a.start);
  });

  const resolved = [];
  let lastEnd = 0;

  for (const item of candidates) {
    // If it doesn't overlap with the last accepted item
    if (item.start >= lastEnd) {
      resolved.push(item);
      lastEnd = item.end;
    } else {
      // Overlap detected: since items are sorted by priority & length,
      // the existing accepted item had higher or equal priority.
      // If current item has strictly higher priority, replace
      const prev = resolved[resolved.length - 1];
      if (item.priority > prev.priority) {
        resolved.pop();
        resolved.push(item);
        lastEnd = item.end;
      }
    }
  }

  // Sort strictly by position for replacement processing
  resolved.sort((a, b) => a.start - b.start);
  return resolved;
}

// Export for browser global context
window.PII_TYPES = PII_TYPES;
const PII_CONFIG_EXPORT = PII_CONFIG;
window.PII_CONFIG = PII_CONFIG_EXPORT;
window.validateLuhn = validateLuhn;
window.detectPII = detectPII;
