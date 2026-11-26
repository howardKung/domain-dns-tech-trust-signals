/**
 * Domain normalization & validation utilities (Zero-PII safe).
 *
 * Accepts raw inputs like:
 * - "stripe.com"
 * - "https://www.figma.com/pricing?plan=enterprise"
 * - "docs.linear.app"
 * - "https://blog.cloudflare.com/"
 * and deterministically normalizes them to the registrable root domain ("figma.com", "stripe.com").
 */

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.tw', 'org.tw', 'gov.tw', 'edu.tw',
  'com.hk', 'org.hk', 'edu.hk', 'gov.hk',
  'com.sg', 'org.sg', 'edu.sg', 'gov.sg',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.za', 'org.za', 'gov.za',
  'co.kr', 'or.kr', 'go.kr',
  'co.il', 'org.il', 'ac.il',
  'com.mx', 'org.mx', 'gob.mx',
  'com.ar', 'com.co', 'com.pe', 'com.tr', 'com.my', 'com.ph', 'com.vn', 'com.ua', 'com.pl',
]);

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/**
 * Normalizes a raw domain or URL string into a clean registrable root domain.
 * Never retains any email local-part, query string, or path.
 *
 * @param {string} rawInput
 * @returns {{ inputClean: string, rootDomain: string | null, isValid: boolean }}
 */
export function normalizeRootDomain(rawInput) {
  if (typeof rawInput !== 'string') {
    return { inputClean: '', rootDomain: null, isValid: false };
  }

  let candidate = rawInput.trim().toLowerCase();
  if (!candidate) {
    return { inputClean: '', rootDomain: null, isValid: false };
  }

  // Strip mailto: or accidental email prefix immediately so PII never enters logs or output
  if (candidate.startsWith('mailto:')) {
    candidate = candidate.slice(7);
  }
  if (candidate.includes('@') && !candidate.includes('://')) {
    candidate = candidate.split('@').pop() || '';
  }

  let hostname = candidate;
  try {
    if (candidate.includes('://')) {
      const parsed = new URL(candidate);
      hostname = parsed.hostname.toLowerCase();
    } else {
      // Strip path, query, fragment, port if user omitted protocol (e.g. "www.figma.com/pricing")
      const parsed = new URL(`https://${candidate}`);
      hostname = parsed.hostname.toLowerCase();
    }
  } catch {
    // Fallback manual strip
    hostname = candidate
      .replace(/^[a-z]+:\/\//i, '')
      .split('/')[0]
      .split('?')[0]
      .split('#')[0]
      .split(':')[0]
      .replace(/^\.+|\.+$/g, '');
  }

  hostname = hostname.replace(/^\.+|\.+$/g, '');

  if (!hostname || IPV4_REGEX.test(hostname) || hostname.includes(':')) {
    return { inputClean: hostname || 'invalid-input', rootDomain: null, isValid: false };
  }

  const labels = hostname.split('.').filter(Boolean);
  if (labels.length < 2) {
    return { inputClean: hostname, rootDomain: null, isValid: false };
  }

  // Validate all labels and ensure TLD is alphabetic or punycode (xn--)
  const tld = labels[labels.length - 1];
  const validTld = /^[a-z]{2,63}$|^xn--[a-z0-9-]{2,59}$/.test(tld);
  const allLabelsValid = labels.every((lbl) => DOMAIN_LABEL_REGEX.test(lbl));

  if (!validTld || !allLabelsValid) {
    return { inputClean: hostname, rootDomain: null, isValid: false };
  }

  // Strip common www prefix first
  const cleanLabels = labels[0] === 'www' && labels.length > 2 ? labels.slice(1) : labels;

  let rootDomain;
  if (cleanLabels.length <= 2) {
    rootDomain = cleanLabels.join('.');
  } else {
    const lastTwo = `${cleanLabels[cleanLabels.length - 2]}.${cleanLabels[cleanLabels.length - 1]}`;
    if (MULTI_PART_TLDS.has(lastTwo) && cleanLabels.length >= 3) {
      rootDomain = cleanLabels.slice(-3).join('.');
    } else {
      rootDomain = cleanLabels.slice(-2).join('.');
    }
  }

  return {
    inputClean: hostname,
    rootDomain,
    isValid: true,
  };
}
