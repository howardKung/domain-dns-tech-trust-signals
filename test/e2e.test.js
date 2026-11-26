/**
 * Real-Network End-to-End Test & Mathematical Zero-PII Verification Suite.
 *
 * Tests:
 * 1. Root domain & URL normalization (`https://www.figma.com/pricing` -> `figma.com`)
 * 2. Zero-PII DMARC & recursive object sanitizer (`rua=mailto:...` completely stripped)
 * 3. Live scan of 10 renowned B2B tech domains + 1 `NXDOMAIN` (`nonexistent-zero-charge-99999.invalid`)
 * 4. Automated global Zero-PII assertion across the entire JSON output payload (0 `mailto:`, 0 emails, 0 `@`)
 */

import assert from 'node:assert/strict';
import { normalizeRootDomain } from '../src/domainUtils.js';
import {
  sanitizeDmarcRecord,
  sanitizeOutputRecord,
  assertZeroPii,
} from '../src/piiSanitizer.js';
import { extractDomainSignals } from '../src/scanner.js';

const REAL_DOMAINS = [
  'stripe.com',
  'openai.com',
  'https://www.figma.com/pricing',
  'linear.app',
  'notion.so',
  'cloudflare.com',
  'vercel.com',
  'ramp.com',
  'coinbase.com',
  'anthropic.com',
];

const INVALID_DOMAIN = 'nonexistent-zero-charge-99999.invalid';

async function runTests() {
  console.log('=== [1/4] Testing Domain Normalization ===');
  assert.equal(normalizeRootDomain('stripe.com').rootDomain, 'stripe.com');
  assert.equal(normalizeRootDomain('https://www.figma.com/pricing?plan=org').rootDomain, 'figma.com');
  assert.equal(normalizeRootDomain('docs.linear.app').rootDomain, 'linear.app');
  assert.equal(normalizeRootDomain('https://news.bbc.co.uk/world').rootDomain, 'bbc.co.uk');
  assert.equal(normalizeRootDomain('founder@anthropic.com').rootDomain, 'anthropic.com');
  assert.equal(normalizeRootDomain('192.168.1.1').isValid, false);
  assert.equal(normalizeRootDomain('not-a-domain').isValid, false);
  console.log('PASS: Domain normalization & URL stripping verified.\n');

  console.log('=== [2/4] Testing Mathematical Zero-PII Sanitizer ===');
  const dirtyDmarc =
    'v=DMARC1; p=reject; pct=100; rua=mailto:dmarc-agg@stripe.com,mailto:sec@valimail.com; ruf=mailto:forensics@stripe.com;';
  const cleanDmarc = sanitizeDmarcRecord(dirtyDmarc);
  assert.ok(!cleanDmarc.includes('mailto:'), 'DMARC sanitizer must strip mailto:');
  assert.ok(!cleanDmarc.includes('@'), 'DMARC sanitizer must strip @');
  assert.ok(cleanDmarc.includes('p=reject'), 'DMARC sanitizer must preserve p=reject');

  const dirtyPayload = sanitizeOutputRecord({
    domain: 'example.com',
    nested: {
      leak1: 'Contact mailto:john.doe@example.com immediately',
      leak2: 'admin@corp.co.uk',
    },
  });
  assertZeroPii(dirtyPayload);
  console.log('PASS: Zero-PII DMARC & recursive object sanitizer verified.\n');

  console.log('=== [3/4] Running Real-Network E2E Scan (10 Live Domains + 1 NXDOMAIN) ===');
  const allTargets = [...REAL_DOMAINS, INVALID_DOMAIN];
  const suiteStart = Date.now();

  const results = await Promise.all(
    allTargets.map((target) =>
      extractDomainSignals(target, {
        probeSubdomains: true,
        probeHomepageHeaders: true,
      })
    )
  );

  const totalElapsedMs = Date.now() - suiteStart;
  console.log(`Scanned ${results.length} targets concurrently in ${totalElapsedMs}ms:\n`);

  for (const r of results) {
    console.log(
      `  [${r.status.toUpperCase()}] ${r.domain.padEnd(36)} | ${String(r.latencyMs).padStart(4)}ms | email=${String(r.emailProvider).padEnd(16)} | SEG=${String(r.hasEnterpriseEmailGateway).padEnd(5)} | score=${String(r.emailSecurityScore).padStart(3)} | SPF=${String(r.spfStrictness).padEnd(15)} | DMARC=${String(r.dmarcPolicy).padEnd(10)} | trust=${String(r.trustCenterPlatform || '-').padEnd(19)} | status=${String(r.statusPagePlatform || '-').padEnd(20)} | stack=${r.detectedTechStack.length}`
    );
  }

  // Verify the 10 live domains succeeded
  const liveResults = results.slice(0, REAL_DOMAINS.length);
  for (const r of liveResults) {
    assert.equal(r.status, 'ok', `Expected status=ok for ${r.domain}`);
    assert.ok(r.emailProvider, `Expected emailProvider for ${r.domain}`);
    assert.ok(r.emailSecurityScore >= 20, `Expected emailSecurityScore >= 20 for ${r.domain}`);
    assert.ok(
      Array.isArray(r.detectedTechStack) && r.detectedTechStack.length >= 2,
      `Expected >= 2 detected tech stack items for ${r.domain}`
    );
  }

  // Verify URL normalization worked end-to-end for figma.com
  const figmaRecord = liveResults.find((r) => r.domain === 'figma.com');
  assert.ok(figmaRecord, 'https://www.figma.com/pricing must normalize to figma.com');

  // Verify Trust Center CNAME detection caught major platforms (SafeBase / Vanta / Conveyor)
  const detectedTrustPlatforms = liveResults
    .map((r) => r.trustCenterPlatform)
    .filter(Boolean);
  assert.ok(
    detectedTrustPlatforms.length >= 4,
    `Expected >= 4 Trust Centers detected across 10 domains, got ${detectedTrustPlatforms.length}`
  );

  // Verify NXDOMAIN Zero-Charge Protection
  const invalidRecord = results[results.length - 1];
  assert.equal(invalidRecord.status, 'not_found', 'NXDOMAIN must return status=not_found');
  assert.equal(invalidRecord.charged, false, 'NXDOMAIN must return charged=false (0 charge)');
  assert.equal(invalidRecord.emailSecurityScore, 0, 'NXDOMAIN must have score=0');

  console.log('\n=== [4/4] Executing Global Mathematical Zero-PII Assertion ===');
  const fullSerializedJson = JSON.stringify(results, null, 2);
  assert.ok(!/mailto:/i.test(fullSerializedJson), 'GLOBAL ZERO-PII FAIL: mailto: found in JSON!');
  assert.ok(
    !/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(fullSerializedJson),
    'GLOBAL ZERO-PII FAIL: email pattern found in JSON!'
  );
  assert.ok(!fullSerializedJson.includes('@'), 'GLOBAL ZERO-PII FAIL: @ symbol found in JSON!');

  console.log(
    `\nALL E2E & ZERO-PII TESTS PASSED! (${liveResults.length}/10 live domains OK, 1/1 NXDOMAIN 0-charge OK, ${fullSerializedJson.length} bytes verified 100% Zero-PII in ${totalElapsedMs}ms)`
  );
}

runTests().catch((err) => {
  console.error('E2E TEST FAILED:', err);
  process.exit(1);
});
