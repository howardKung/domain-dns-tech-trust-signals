/**
 * Core 0-Browser Protocol-Layer & Lightweight Header Scanner.
 *
 * Combines:
 * 1. Concurrent Node.js native `node:dns/promises` lookups (NS, MX, TXT, DMARC, CAA, A, AAAA)
 * 2. 85+ Enterprise SaaS & Infrastructure Fingerprints (DNS TXT + SPF includes + Headers + 64KB HTML)
 * 3. Cold-Email Deliverability & Enterprise Email Security Gateway (Proofpoint/Mimecast) Diagnostics
 * 4. Survival Patch #1: Deterministic Subdomain CNAME/DNS Probing for Trust Centers & Status Pages
 * 5. Survival Patch #2: Mathematical-Grade Zero-PII Sanitizer (0 emails, 0 mailto:, 0 @ characters)
 */

import dnsPromises, { Resolver } from 'node:dns/promises';
import { normalizeRootDomain } from './domainUtils.js';
import {
  sanitizeDmarcRecord,
  sanitizeOutputRecord,
  assertZeroPii,
} from './piiSanitizer.js';
import {
  DNS_NS_PROVIDERS,
  ENTERPRISE_EMAIL_GATEWAYS,
  MX_EMAIL_PROVIDERS,
  TXT_TECH_FINGERPRINTS,
  SPF_INCLUDE_FINGERPRINTS,
  CAA_AUTHORITIES,
  TRUST_CENTER_FINGERPRINTS,
  STATUS_PAGE_FINGERPRINTS,
  CDN_WAF_FINGERPRINTS,
  HTML_TECH_FINGERPRINTS,
} from './fingerprints.js';

const DNS_TIMEOUT_MS = 2800;
const HOMEPAGE_TIMEOUT_MS = 5000;
const SUBDOMAIN_HTTP_TIMEOUT_MS = 2500;
const WELL_KNOWN_TIMEOUT_MS = 2500;
const MAX_HTML_BYTES = 65536; // 64KB strict cap

const primaryResolver = new Resolver();
primaryResolver.setServers(['1.1.1.1', '8.8.8.8', '1.0.0.1', '8.8.4.4']);

const HTTP_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (compatible; DomainTrustSignalsBot/1.0; +https://apify.com)',
  Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
};

/**
 * Wraps a promise with a hard timeout so hung authoritative DNS servers never stall workers.
 */
function withTimeout(promise, ms) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`Timeout after ${ms}ms`);
      err.code = 'ETIMEOUT';
      reject(err);
    }, ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

/**
 * Resilient DNS query helper: uses direct TCP-capable public resolvers (1.1.1.1 / 8.8.8.8)
 * first so large enterprise TXT/SPF sets (>512 bytes) are NEVER truncated by Docker's local
 * UDP stub proxy, falling back to system resolver on transient network errors.
 */
async function safeDnsQuery(methodName, hostname) {
  try {
    return await withTimeout(primaryResolver[methodName](hostname), DNS_TIMEOUT_MS);
  } catch (err) {
    const code = err?.code || '';
    if (code === 'ENOTFOUND' || code === 'ENODATA' || code === 'EBADNAME') {
      return { __errorCode: code };
    }
    try {
      return await withTimeout(dnsPromises[methodName](hostname), 2000);
    } catch (fallbackErr) {
      return { __errorCode: fallbackErr?.code || code || 'DNS_ERROR' };
    }
  }
}

/**
 * Streams up to `maxBytes` from a URL within `timeoutMs`, immediately cancelling the rest of the body.
 */
async function fetchBoundedText(url, { timeoutMs = HOMEPAGE_TIMEOUT_MS, maxBytes = MAX_HTML_BYTES } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: HTTP_HEADERS,
      redirect: 'follow',
      signal: controller.signal,
    });

    const headersObj = {};
    for (const [k, v] of res.headers.entries()) {
      headersObj[k.toLowerCase()] = v;
    }

    let bodyText = '';
    if (res.body) {
      const reader = res.body.getReader();
      const chunks = [];
      let totalBytes = 0;

      try {
        while (totalBytes < maxBytes) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          const remaining = maxBytes - totalBytes;
          if (value.byteLength > remaining) {
            chunks.push(value.subarray(0, remaining));
            totalBytes += remaining;
            break;
          }
          chunks.push(value);
          totalBytes += value.byteLength;
        }
      } finally {
        await reader.cancel().catch(() => {});
      }

      const merged = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      bodyText = new TextDecoder('utf-8', { fatal: false }).decode(merged);
    }

    return {
      ok: true,
      status: res.status,
      finalUrl: res.url || url,
      headers: headersObj,
      body: bodyText,
    };
  } catch {
    return {
      ok: false,
      status: 0,
      finalUrl: url,
      headers: {},
      body: '',
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Parses SPF TXT record (and follows 1-hop `redirect=` if no explicit `all` mechanism is on root).
 */
async function analyzeSpf(txtStrings) {
  const spfRaw = txtStrings.find((s) => /^v=spf1(\s|$)/i.test(s.trim())) || null;
  if (!spfRaw) {
    return {
      hasSpf: false,
      spfStrictness: 'missing',
      spfIncludes: [],
      spfTools: [],
    };
  }

  let effectiveSpf = spfRaw;
  const includeMatches = [...spfRaw.matchAll(/\b(?:include|redirect)[:=]([^\s;]+)/gi)].map((m) =>
    m[1].toLowerCase().replace(/\.$/, '')
  );

  // If root SPF uses `redirect=` without an explicit `all` token, resolve 1 hop for accurate strictness
  if (!/[+\-~?]all\b/i.test(spfRaw)) {
    const redirectMatch = spfRaw.match(/\bredirect=([^\s;]+)/i);
    if (redirectMatch?.[1]) {
      const target = redirectMatch[1].replace(/\.$/, '');
      const redirectedTxt = await safeDnsQuery('resolveTxt', target);
      if (Array.isArray(redirectedTxt)) {
        const joined = redirectedTxt.map((chunks) => chunks.join(''));
        const redirectedSpf = joined.find((s) => /^v=spf1(\s|$)/i.test(s.trim()));
        if (redirectedSpf) {
          effectiveSpf = `${spfRaw} ${redirectedSpf}`;
          const subIncludes = [...redirectedSpf.matchAll(/\binclude:([^\s;]+)/gi)].map((m) =>
            m[1].toLowerCase().replace(/\.$/, '')
          );
          includeMatches.push(...subIncludes);
        }
      }
    }
  }

  let spfStrictness = 'neutral';
  if (/-all\b/i.test(effectiveSpf)) spfStrictness = 'hardfail (-all)';
  else if (/~all\b/i.test(effectiveSpf)) spfStrictness = 'softfail (~all)';
  else if (/\?all\b/i.test(effectiveSpf)) spfStrictness = 'neutral (?all)';
  else if (/\+all\b/i.test(effectiveSpf)) spfStrictness = 'allow (+all)';

  const spfTools = [];
  for (const rule of SPF_INCLUDE_FINGERPRINTS) {
    if (rule.pattern.test(effectiveSpf)) {
      spfTools.push(rule.name);
    }
  }

  return {
    hasSpf: true,
    spfStrictness,
    spfIncludes: Array.from(new Set(includeMatches)),
    spfTools: Array.from(new Set(spfTools)),
  };
}

/**
 * Parses DMARC TXT record and enforces Zero-PII redaction on `rua=` / `ruf=`.
 */
function analyzeDmarc(dmarcTxtRecords) {
  if (!Array.isArray(dmarcTxtRecords) || dmarcTxtRecords.length === 0) {
    return {
      hasDmarc: false,
      dmarcPolicy: 'missing',
      dmarcSubdomainPolicy: null,
      dmarcPct: null,
      hasDmarcAggregateReporting: false,
      dmarcRecordSanitized: null,
    };
  }

  const joined = dmarcTxtRecords.map((chunks) => chunks.join('').trim());
  const rawDmarc = joined.find((s) => /^v=DMARC1\b/i.test(s)) || null;
  if (!rawDmarc) {
    return {
      hasDmarc: false,
      dmarcPolicy: 'missing',
      dmarcSubdomainPolicy: null,
      dmarcPct: null,
      hasDmarcAggregateReporting: false,
      dmarcRecordSanitized: null,
    };
  }

  const pMatch = rawDmarc.match(/(?:^|;\s*)p\s*=\s*([a-zA-Z]+)/i);
  const spMatch = rawDmarc.match(/(?:^|;\s*)sp\s*=\s*([a-zA-Z]+)/i);
  const pctMatch = rawDmarc.match(/(?:^|;\s*)pct\s*=\s*(\d+)/i);

  const policyRaw = pMatch?.[1]?.toLowerCase() || 'none';
  const dmarcPolicy = ['reject', 'quarantine', 'none'].includes(policyRaw) ? policyRaw : 'none';
  const dmarcSubdomainPolicy = spMatch?.[1]?.toLowerCase() || null;
  const dmarcPct = pctMatch ? Math.min(100, Math.max(0, Number(pctMatch[1]))) : 100;
  const hasDmarcAggregateReporting = /\brua\s*=/i.test(rawDmarc);

  return {
    hasDmarc: true,
    dmarcPolicy,
    dmarcSubdomainPolicy,
    dmarcPct,
    hasDmarcAggregateReporting,
    dmarcRecordSanitized: sanitizeDmarcRecord(rawDmarc),
  };
}

/**
 * Survival Patch #1: Deterministically probes `trust`, `security`, `compliance`, and `status` subdomains
 * via DNS CNAME/A records + optional ultra-fast 24KB static header/redirect inspection (0-Browser).
 */
async function probeTrustAndStatusSubdomains(rootDomain) {
  const subLabels = ['trust', 'security', 'compliance', 'status'];

  const subResults = await Promise.all(
    subLabels.map(async (sub) => {
      const fqdn = `${sub}.${rootDomain}`;
      const [cnameRes, aRes, aaaaRes] = await Promise.all([
        safeDnsQuery('resolveCname', fqdn),
        safeDnsQuery('resolve4', fqdn),
        safeDnsQuery('resolve6', fqdn),
      ]);

      const cnames = Array.isArray(cnameRes)
        ? cnameRes.map((c) => c.toLowerCase().replace(/\.$/, ''))
        : [];
      const ipv4 = Array.isArray(aRes) ? aRes : [];
      const ipv6 = Array.isArray(aaaaRes) ? aaaaRes : [];
      const exists = cnames.length > 0 || ipv4.length > 0 || ipv6.length > 0;

      return { sub, fqdn, exists, cnames, hasIp: ipv4.length > 0 || ipv6.length > 0 };
    })
  );

  let trustCenterPlatform = null;
  let trustCenterUrl = null;
  let trustCenterDetectionMethod = null;

  let statusPagePlatform = null;
  let statusPageUrl = null;
  let statusPageDetectionMethod = null;

  const activeSubdomains = {};

  for (const item of subResults) {
    if (!item.exists) continue;
    activeSubdomains[item.sub] = {
      fqdn: item.fqdn,
      cnameTarget: item.cnames[0] || null,
    };

    if (item.sub === 'status') {
      for (const cname of item.cnames) {
        const matched = STATUS_PAGE_FINGERPRINTS.find((fp) => fp.cnamePattern.test(cname));
        if (matched) {
          statusPagePlatform = matched.name;
          statusPageUrl = `https://${item.fqdn}`;
          statusPageDetectionMethod = 'dns_cname';
          break;
        }
      }
    } else {
      // trust / security / compliance
      for (const cname of item.cnames) {
        const matched = TRUST_CENTER_FINGERPRINTS.find((fp) => fp.cnamePattern.test(cname));
        if (matched && !trustCenterPlatform) {
          trustCenterPlatform = matched.name;
          trustCenterUrl = `https://${item.fqdn}`;
          trustCenterDetectionMethod = 'dns_cname';
          break;
        }
      }
    }
  }

  // Lightweight 0-Browser static header/redirect fallback ONLY for DNS-confirmed subdomains
  // whose CNAME was flattened behind Cloudflare / AWS CloudFront / Vercel proxy
  const httpFallbackTasks = [];

  if (!trustCenterPlatform) {
    const candidateTrust = subResults.find(
      (r) => (r.sub === 'trust' || r.sub === 'security' || r.sub === 'compliance') && r.exists
    );
    if (candidateTrust) {
      httpFallbackTasks.push(
        (async () => {
          const resp = await fetchBoundedText(`https://${candidateTrust.fqdn}`, {
            timeoutMs: SUBDOMAIN_HTTP_TIMEOUT_MS,
            maxBytes: 24576,
          });
          if (!resp.ok || resp.status >= 400) return;

          const combinedSurface = `${resp.finalUrl} ${JSON.stringify(resp.headers)} ${resp.body.slice(0, 16384)}`;
          const matched = TRUST_CENTER_FINGERPRINTS.find((fp) =>
            fp.htmlHeaderPattern.test(combinedSurface)
          );
          if (matched) {
            trustCenterPlatform = matched.name;
            trustCenterUrl = `https://${candidateTrust.fqdn}`;
            trustCenterDetectionMethod = 'http_header_static';
          } else if (candidateTrust.sub === 'trust' && resp.status === 200) {
            trustCenterPlatform = 'Custom Trust Center';
            trustCenterUrl = `https://${candidateTrust.fqdn}`;
            trustCenterDetectionMethod = 'subdomain_active';
          }
        })()
      );
    }
  }

  if (!statusPagePlatform) {
    const candidateStatus = subResults.find((r) => r.sub === 'status' && r.exists);
    if (candidateStatus) {
      httpFallbackTasks.push(
        (async () => {
          const resp = await fetchBoundedText(`https://${candidateStatus.fqdn}`, {
            timeoutMs: SUBDOMAIN_HTTP_TIMEOUT_MS,
            maxBytes: 24576,
          });
          if (!resp.ok || resp.status >= 400) return;

          const combinedSurface = `${resp.finalUrl} ${JSON.stringify(resp.headers)} ${resp.body.slice(0, 16384)}`;
          const matched = STATUS_PAGE_FINGERPRINTS.find((fp) =>
            fp.htmlHeaderPattern.test(combinedSurface)
          );
          if (matched) {
            statusPagePlatform = matched.name;
            statusPageUrl = `https://${candidateStatus.fqdn}`;
            statusPageDetectionMethod = 'http_header_static';
          } else if (resp.status === 200) {
            statusPagePlatform = 'Custom Status Page';
            statusPageUrl = `https://${candidateStatus.fqdn}`;
            statusPageDetectionMethod = 'subdomain_active';
          }
        })()
      );
    }
  }

  if (httpFallbackTasks.length > 0) {
    await Promise.allSettled(httpFallbackTasks);
  }

  return {
    trustCenterPlatform,
    trustCenterUrl,
    trustCenterDetectionMethod,
    statusPagePlatform,
    statusPageUrl,
    statusPageDetectionMethod,
    activeSubdomains,
  };
}

/**
 * Probes homepage response headers + first 64KB HTML + security.txt / llms.txt presence (Zero-PII).
 */
async function probeHomepageAndWellKnown(rootDomain) {
  const [homeResp, secTxtResp, llmsTxtResp] = await Promise.all([
    fetchBoundedText(`https://${rootDomain}`, {
      timeoutMs: HOMEPAGE_TIMEOUT_MS,
      maxBytes: MAX_HTML_BYTES,
    }),
    fetchBoundedText(`https://${rootDomain}/.well-known/security.txt`, {
      timeoutMs: WELL_KNOWN_TIMEOUT_MS,
      maxBytes: 4096,
    }),
    fetchBoundedText(`https://${rootDomain}/llms.txt`, {
      timeoutMs: WELL_KNOWN_TIMEOUT_MS,
      maxBytes: 4096,
    }),
  ]);

  const cdnWaf = [];
  const webTech = [];
  const securityHeaders = {
    hsts: false,
    contentSecurityPolicy: false,
    xFrameOptions: false,
    xContentTypeOptions: false,
  };

  if (homeResp.ok) {
    for (const cdnRule of CDN_WAF_FINGERPRINTS) {
      if (cdnRule.match(homeResp.headers)) {
        cdnWaf.push(cdnRule.name);
      }
    }

    securityHeaders.hsts = Boolean(homeResp.headers['strict-transport-security']);
    securityHeaders.contentSecurityPolicy = Boolean(homeResp.headers['content-security-policy']);
    securityHeaders.xFrameOptions = Boolean(homeResp.headers['x-frame-options']);
    securityHeaders.xContentTypeOptions = Boolean(homeResp.headers['x-content-type-options']);

    if (homeResp.body) {
      for (const htmlRule of HTML_TECH_FINGERPRINTS) {
        if (htmlRule.pattern.test(homeResp.body)) {
          webTech.push(htmlRule.name);
        }
      }
    }
  }

  // Validate security.txt is genuine (RFC 9116 requires Contact: field, not an HTML soft-404)
  const hasSecurityTxt =
    secTxtResp.ok &&
    secTxtResp.status === 200 &&
    !/^\s*<!doctype html|^\s*<html/i.test(secTxtResp.body) &&
    /(?:^|\n)\s*Contact\s*:/i.test(secTxtResp.body);

  // Validate llms.txt is genuine markdown/plain text, not an HTML SPA fallback
  const hasLlmsTxt =
    llmsTxtResp.ok &&
    llmsTxtResp.status === 200 &&
    llmsTxtResp.body.trim().length > 16 &&
    !/^\s*<!doctype html|^\s*<html/i.test(llmsTxtResp.body) &&
    /text\/plain|text\/markdown/i.test(llmsTxtResp.headers['content-type'] || '');

  return {
    homepageReachable: homeResp.ok && homeResp.status > 0,
    homepageStatusCode: homeResp.status || null,
    cdnWaf: Array.from(new Set(cdnWaf)),
    webTech: Array.from(new Set(webTech)),
    securityHeaders,
    hasSecurityTxt,
    hasLlmsTxt,
  };
}

/**
 * Main per-domain signal extraction pipeline.
 *
 * @param {string} rawInput
 * @param {{ probeSubdomains?: boolean, probeHomepageHeaders?: boolean }} options
 */
export async function extractDomainSignals(
  rawInput,
  { probeSubdomains = true, probeHomepageHeaders = true } = {}
) {
  const startedAt = Date.now();
  const { inputClean, rootDomain, isValid } = normalizeRootDomain(rawInput);

  if (!isValid || !rootDomain) {
    const invalidRecord = sanitizeOutputRecord({
      input: inputClean || 'invalid',
      domain: rootDomain || inputClean || 'invalid',
      status: 'not_found',
      errorReason: 'invalid_domain_syntax',
      charged: false,
      emailProvider: null,
      hasEnterpriseEmailGateway: false,
      emailGatewayProvider: null,
      emailDeliverabilityRisk: 'undeliverable',
      emailSecurityScore: 0,
      spfStrictness: 'missing',
      dmarcPolicy: 'missing',
      dnsProvider: null,
      trustCenterPlatform: null,
      trustCenterUrl: null,
      statusPagePlatform: null,
      statusPageUrl: null,
      cdnWaf: [],
      detectedTechStack: [],
      scannedAt: new Date().toISOString(),
      latencyMs: Date.now() - startedAt,
    });
    assertZeroPii(invalidRecord);
    return invalidRecord;
  }

  // Phase 1: Concurrent protocol-level DNS queries on root domain + _dmarc
  const [nsRes, mxRes, txtRes, dmarcRes, caaRes, aRes, aaaaRes] = await Promise.all([
    safeDnsQuery('resolveNs', rootDomain),
    safeDnsQuery('resolveMx', rootDomain),
    safeDnsQuery('resolveTxt', rootDomain),
    safeDnsQuery('resolveTxt', `_dmarc.${rootDomain}`),
    safeDnsQuery('resolveCaa', rootDomain),
    safeDnsQuery('resolve4', rootDomain),
    safeDnsQuery('resolve6', rootDomain),
  ]);

  const nsRecords = Array.isArray(nsRes)
    ? nsRes.map((n) => n.toLowerCase().replace(/\.$/, '')).sort()
    : [];
  const mxRecords = Array.isArray(mxRes)
    ? mxRes
        .filter((m) => m && m.exchange && m.exchange !== '.')
        .sort((a, b) => a.priority - b.priority)
        .map((m) => ({
          exchange: m.exchange.toLowerCase().replace(/\.$/, ''),
          priority: m.priority,
        }))
    : [];
  const txtStrings = Array.isArray(txtRes)
    ? txtRes.map((chunks) => chunks.join('').trim()).filter(Boolean)
    : [];
  const caaRecords = Array.isArray(caaRes) ? caaRes : [];
  const hasARecord = Array.isArray(aRes) && aRes.length > 0;
  const hasAaaaRecord = Array.isArray(aaaaRes) && aaaaRes.length > 0;

  const hasValidDns =
    nsRecords.length > 0 ||
    mxRecords.length > 0 ||
    txtStrings.length > 0 ||
    caaRecords.length > 0 ||
    hasARecord ||
    hasAaaaRecord;

  // Survival Patch #3: NXDOMAIN / Dead Domain -> 0 Charge, instant exit
  if (!hasValidDns) {
    const notFoundRecord = sanitizeOutputRecord({
      input: inputClean,
      domain: rootDomain,
      status: 'not_found',
      errorReason: 'nxdomain_or_no_dns_records',
      charged: false,
      emailProvider: null,
      hasEnterpriseEmailGateway: false,
      emailGatewayProvider: null,
      emailDeliverabilityRisk: 'undeliverable',
      emailSecurityScore: 0,
      spfStrictness: 'missing',
      dmarcPolicy: 'missing',
      dnsProvider: null,
      trustCenterPlatform: null,
      trustCenterUrl: null,
      statusPagePlatform: null,
      statusPageUrl: null,
      cdnWaf: [],
      detectedTechStack: [],
      scannedAt: new Date().toISOString(),
      latencyMs: Date.now() - startedAt,
    });
    assertZeroPii(notFoundRecord);
    return notFoundRecord;
  }

  // Phase 2: Run SPF redirect check, Subdomain CNAME probing, and Homepage 64KB probing concurrently
  const [spfAnalysis, subdomainSignals, webSignals] = await Promise.all([
    analyzeSpf(txtStrings),
    probeSubdomains
      ? probeTrustAndStatusSubdomains(rootDomain)
      : Promise.resolve({
          trustCenterPlatform: null,
          trustCenterUrl: null,
          trustCenterDetectionMethod: null,
          statusPagePlatform: null,
          statusPageUrl: null,
          statusPageDetectionMethod: null,
          activeSubdomains: {},
        }),
    probeHomepageHeaders
      ? probeHomepageAndWellKnown(rootDomain)
      : Promise.resolve({
          homepageReachable: null,
          homepageStatusCode: null,
          cdnWaf: [],
          webTech: [],
          securityHeaders: null,
          hasSecurityTxt: null,
          hasLlmsTxt: null,
        }),
  ]);

  const dmarcAnalysis = analyzeDmarc(dmarcRes);

  // Identify DNS Provider from NS records
  let dnsProvider = null;
  for (const ns of nsRecords) {
    const matched = DNS_NS_PROVIDERS.find((p) => p.pattern.test(ns));
    if (matched) {
      dnsProvider = matched.name;
      break;
    }
  }
  if (!dnsProvider && nsRecords.length > 0) {
    dnsProvider = 'Custom / Self-Managed DNS';
  }

  // Identify Enterprise Email Gateway (Proofpoint, Mimecast, Barracuda, IronPort) & Email Provider
  let emailGatewayProvider = null;
  for (const mx of mxRecords) {
    const gw = ENTERPRISE_EMAIL_GATEWAYS.find((g) => g.pattern.test(mx.exchange));
    if (gw) {
      emailGatewayProvider = gw.name;
      break;
    }
  }
  const hasEnterpriseEmailGateway = Boolean(emailGatewayProvider);

  let emailProvider = 'None';
  if (mxRecords.length > 0) {
    for (const mx of mxRecords) {
      const prov = MX_EMAIL_PROVIDERS.find((p) => p.pattern.test(mx.exchange));
      if (prov) {
        emailProvider = prov.name;
        break;
      }
    }

    // If MX points to an Enterprise Gateway (e.g. Proofpoint/Mimecast), infer underlying suite via SPF
    if (emailProvider === 'None') {
      const hasGoogleSpf = spfAnalysis.spfTools.includes('Google Workspace');
      const hasM365Spf = spfAnalysis.spfTools.includes('Microsoft 365');
      if (hasGoogleSpf && !hasM365Spf) {
        emailProvider = 'Google Workspace';
      } else if (hasM365Spf && !hasGoogleSpf) {
        emailProvider = 'Microsoft 365';
      } else {
        emailProvider = 'Custom';
      }
    }
  }

  // Extract TXT SaaS domain verification signals
  const txtVerifiedTools = [];
  for (const txt of txtStrings) {
    for (const fp of TXT_TECH_FINGERPRINTS) {
      if (fp.pattern.test(txt)) {
        txtVerifiedTools.push(fp.name);
      }
    }
  }

  // Extract CAA Certificate Authorities
  const caAuthorities = [];
  for (const caa of caaRecords) {
    const val = String(caa.issue || caa.issuewild || caa.value || '');
    for (const auth of CAA_AUTHORITIES) {
      if (auth.pattern.test(val)) {
        caAuthorities.push(auth.name);
      }
    }
  }

  // Compute Email Security Score (0 - 100)
  let emailSecurityScore = 0;
  if (mxRecords.length > 0) emailSecurityScore += 20;
  if (spfAnalysis.hasSpf) {
    emailSecurityScore += 20;
    if (spfAnalysis.spfStrictness === 'hardfail (-all)') emailSecurityScore += 20;
    else if (spfAnalysis.spfStrictness === 'softfail (~all)') emailSecurityScore += 15;
    else if (spfAnalysis.spfStrictness === 'neutral (?all)') emailSecurityScore += 5;
  }
  if (dmarcAnalysis.hasDmarc) {
    emailSecurityScore += 15;
    if (dmarcAnalysis.dmarcPolicy === 'reject') emailSecurityScore += 25;
    else if (dmarcAnalysis.dmarcPolicy === 'quarantine') emailSecurityScore += 15;
    else if (dmarcAnalysis.dmarcPolicy === 'none') emailSecurityScore += 5;
    if (dmarcAnalysis.dmarcPct !== null && dmarcAnalysis.dmarcPct < 100) {
      emailSecurityScore = Math.max(0, emailSecurityScore - 5);
    }
  }
  emailSecurityScore = Math.min(100, emailSecurityScore);

  // Compute Outbound Cold-Email Deliverability Risk (Clay / Outbound Agency Signal)
  let emailDeliverabilityRisk = 'low';
  if (mxRecords.length === 0) {
    emailDeliverabilityRisk = 'undeliverable';
  } else if (hasEnterpriseEmailGateway) {
    emailDeliverabilityRisk = 'high';
  } else if (emailProvider === 'Microsoft 365' || emailProvider === 'Custom') {
    emailDeliverabilityRisk = 'medium';
  } else {
    emailDeliverabilityRisk = 'low';
  }

  // Consolidate all detected tech stack signals (deduplicated & sorted)
  const techStackBySource = {
    dnsTxtVerified: Array.from(new Set(txtVerifiedTools)),
    spfEmailInfra: spfAnalysis.spfTools,
    trustAndStatus: [
      subdomainSignals.trustCenterPlatform,
      subdomainSignals.statusPagePlatform,
    ].filter((x) => x && !x.startsWith('Custom ')),
    cdnAndDns: Array.from(
      new Set(
        [
          dnsProvider && !dnsProvider.startsWith('Custom') ? dnsProvider : null,
          emailGatewayProvider,
          emailProvider !== 'None' && emailProvider !== 'Custom' ? emailProvider : null,
          ...webSignals.cdnWaf,
        ].filter(Boolean)
      )
    ),
    homepageFrontend: webSignals.webTech,
  };

  const detectedTechStack = Array.from(
    new Set([
      ...techStackBySource.dnsTxtVerified,
      ...techStackBySource.spfEmailInfra,
      ...techStackBySource.trustAndStatus,
      ...techStackBySource.cdnAndDns,
      ...techStackBySource.homepageFrontend,
    ])
  ).sort();

  // High-intent GTM / RevOps boolean buying signals for instant Clay / n8n filtering
  const buyingSignals = {
    usesEnterpriseAiTools: techStackBySource.dnsTxtVerified.some((t) =>
      ['OpenAI Enterprise', 'Anthropic Claude Enterprise', 'Cursor Enterprise', 'Perplexity Enterprise'].includes(t)
    ),
    hasMatureComplianceCenter: Boolean(subdomainSignals.trustCenterPlatform),
    hasStrictDmarcEnforcement:
      dmarcAnalysis.dmarcPolicy === 'reject' || dmarcAnalysis.dmarcPolicy === 'quarantine',
    coldEmailSafeNoSegGateway: mxRecords.length > 0 && !hasEnterpriseEmailGateway,
    hasAiReadyLlmsTxt: Boolean(webSignals.hasLlmsTxt),
    hasRfc9116SecurityTxt: Boolean(webSignals.hasSecurityTxt),
  };

  const rawOutput = {
    input: inputClean,
    domain: rootDomain,
    status: 'ok',
    charged: false, // Set to true by main.js after Actor.charge() succeeds
    emailProvider,
    hasEnterpriseEmailGateway,
    emailGatewayProvider,
    emailDeliverabilityRisk,
    emailSecurityScore,
    spfStrictness: spfAnalysis.spfStrictness,
    dmarcPolicy: dmarcAnalysis.dmarcPolicy,
    dmarcPct: dmarcAnalysis.dmarcPct,
    hasDmarcAggregateReporting: dmarcAnalysis.hasDmarcAggregateReporting,
    dmarcRecordSanitized: dmarcAnalysis.dmarcRecordSanitized,
    dnsProvider,
    trustCenterPlatform: subdomainSignals.trustCenterPlatform,
    trustCenterUrl: subdomainSignals.trustCenterUrl,
    trustCenterDetectionMethod: subdomainSignals.trustCenterDetectionMethod,
    statusPagePlatform: subdomainSignals.statusPagePlatform,
    statusPageUrl: subdomainSignals.statusPageUrl,
    statusPageDetectionMethod: subdomainSignals.statusPageDetectionMethod,
    cdnWaf: webSignals.cdnWaf,
    caAuthorities: Array.from(new Set(caAuthorities)),
    hasSecurityTxt: webSignals.hasSecurityTxt,
    hasLlmsTxt: webSignals.hasLlmsTxt,
    securityHeaders: webSignals.securityHeaders,
    buyingSignals,
    detectedTechStackCount: detectedTechStack.length,
    detectedTechStack,
    techStackBySource,
    dnsSummary: {
      nameservers: nsRecords,
      mxHosts: mxRecords.map((m) => m.exchange),
      spfIncludes: spfAnalysis.spfIncludes,
      txtRecordCount: txtStrings.length,
      hasIpv4: hasARecord,
      hasIpv6: hasAaaaRecord,
      activeSubdomains: subdomainSignals.activeSubdomains,
    },
    scannedAt: new Date().toISOString(),
    latencyMs: Date.now() - startedAt,
  };

  // Survival Patch #2: Mathematical-grade Zero-PII sanitization & hard runtime assertion
  const sanitized = sanitizeOutputRecord(rawOutput);
  assertZeroPii(sanitized);
  return sanitized;
}
