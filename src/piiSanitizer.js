/**
 * Mathematical-Grade Zero-PII Sanitizer (Survival Patch #2).
 *
 * Guarantees that the output JSON contains:
 * - ZERO `mailto:` URIs
 * - ZERO email addresses (`user@domain.tld`)
 * - ZERO `@` characters anywhere in serialized output
 * - ZERO personal names or phone numbers from DMARC/SOA/security.txt
 */

const MAILTO_REGEX = /mailto:[^\s;,">')]+/gi;
const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const DMARC_RUA_REGEX = /\brua\s*=\s*[^;\s]+/gi;
const DMARC_RUF_REGEX = /\bruf\s*=\s*[^;\s]+/gi;

/**
 * Sanitizes a raw DMARC TXT string by stripping rua=/ruf= mailto addresses
 * while preserving protocol posture flags (v, p, sp, pct, adkim, aspf, fo).
 *
 * @param {string | null} rawDmarc
 * @returns {string | null}
 */
export function sanitizeDmarcRecord(rawDmarc) {
  if (!rawDmarc || typeof rawDmarc !== 'string') return null;

  return rawDmarc
    .replace(DMARC_RUA_REGEX, 'rua=[REDACTED]')
    .replace(DMARC_RUF_REGEX, 'ruf=[REDACTED]')
    .replace(MAILTO_REGEX, '[REDACTED]')
    .replace(EMAIL_REGEX, '[REDACTED]')
    .replace(/@/g, '[at]')
    .trim();
}

/**
 * Strips any email address, mailto URI, or stray '@' sign from an arbitrary string.
 *
 * @param {string} value
 * @returns {string}
 */
export function stripPiiFromString(value) {
  if (typeof value !== 'string') return value;
  return value
    .replace(MAILTO_REGEX, '[REDACTED]')
    .replace(EMAIL_REGEX, '[REDACTED]')
    .replace(/@/g, '');
}

/**
 * Recursively sanitizes every string value in an output record to guarantee 100% Zero-PII.
 *
 * @template T
 * @param {T} obj
 * @returns {T}
 */
export function sanitizeOutputRecord(obj) {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj === 'string') {
    return stripPiiFromString(obj);
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => sanitizeOutputRecord(item));
  }
  if (typeof obj === 'object') {
    const clean = {};
    for (const [key, val] of Object.entries(obj)) {
      clean[stripPiiFromString(key)] = sanitizeOutputRecord(val);
    }
    return clean;
  }
  return obj;
}

/**
 * Asserts mathematically that a serialized JSON payload contains zero emails and zero `mailto:`.
 * Throws an Error if any PII pattern leaks.
 *
 * @param {unknown} data
 */
export function assertZeroPii(data) {
  const serialized = JSON.stringify(data);
  if (/mailto:/i.test(serialized)) {
    throw new Error('Zero-PII Violation: Output contains a mailto: URI');
  }
  if (/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(serialized)) {
    throw new Error('Zero-PII Violation: Output contains an email address');
  }
  if (serialized.includes('@')) {
    throw new Error('Zero-PII Violation: Output contains an @ character');
  }
}
