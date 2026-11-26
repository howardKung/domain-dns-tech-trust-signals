/**
 * Apify Actor Entrypoint — Company DNS, Email-Auth & Tech-Stack Signals (Zero-PII).
 *
 * Implements Survival Patch #3: Pay-Per-Event (`domain-signal-extracted`, suggested $0.008)
 * with strict Zero-Charge Protection:
 * - ONLY charges when `result.status === 'ok'` (domain has valid DNS records).
 * - NEVER charges for `NXDOMAIN`, invalid domains, or dead domains (`charged: false`).
 * - Respects user budget caps via `chargeResult?.eventChargeLimitReached`.
 */

import { Actor, log } from 'apify';
import { normalizeRootDomain } from './domainUtils.js';
import { extractDomainSignals } from './scanner.js';
import { assertZeroPii } from './piiSanitizer.js';

const CHARGE_EVENT_NAME = 'domain-signal-extracted';

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const {
    domains = ['stripe.com', 'figma.com', 'linear.app'],
    probeSubdomains = true,
    probeHomepageHeaders = true,
    concurrency = 10,
  } = input;

  if (!Array.isArray(domains) || domains.length === 0) {
    log.warning('No domains provided in input.domains. Exiting cleanly.');
    await Actor.exit();
  }

  // Deduplicate by normalized root domain (while preserving invalid entries once for transparent reporting)
  const seenKeys = new Set();
  const uniqueTargets = [];
  for (const raw of domains) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const norm = normalizeRootDomain(raw);
    const dedupeKey = norm.isValid && norm.rootDomain ? norm.rootDomain : `raw:${norm.inputClean}`;
    if (!seenKeys.has(dedupeKey)) {
      seenKeys.add(dedupeKey);
      uniqueTargets.push(raw.trim());
    }
  }

  if (uniqueTargets.length === 0) {
    log.warning('All domain entries were empty. Exiting cleanly.');
    await Actor.exit();
  }

  const workerCount = Math.max(1, Math.min(50, Number(concurrency) || 10));
  log.info(
    `Starting Zero-PII DNS & Tech-Stack extraction for ${uniqueTargets.length} domains (concurrency=${workerCount}, probeSubdomains=${Boolean(probeSubdomains)}, probeHomepageHeaders=${Boolean(probeHomepageHeaders)}).`
  );

  let nextIndex = 0;
  let limitReached = false;
  let okCount = 0;
  let notFoundCount = 0;
  let chargedCount = 0;

  async function worker() {
    while (true) {
      if (limitReached) return;
      const currentIdx = nextIndex++;
      if (currentIdx >= uniqueTargets.length) return;

      const target = uniqueTargets[currentIdx];
      try {
        const result = await extractDomainSignals(target, {
          probeSubdomains: Boolean(probeSubdomains),
          probeHomepageHeaders: Boolean(probeHomepageHeaders),
        });

        if (limitReached) return;

        // Enforce runtime Zero-PII check before pushing any item
        assertZeroPii(result);

        if (result.status === 'ok') {
          const chargeResult = await Actor.charge({
            eventName: CHARGE_EVENT_NAME,
            count: 1,
          });

          // If limit was already hit prior to charging this item, do not push uncharged extra
          if (chargeResult?.eventChargeLimitReached && chargeResult?.chargedCount === 0) {
            limitReached = true;
            log.warning('User max pay-per-event charge limit reached. Stopping gracefully.');
            return;
          }

          result.charged = true;
          chargedCount += 1;
          okCount += 1;

          await Actor.pushData(result);

          log.info(
            `[OK] ${result.domain} (${result.latencyMs}ms) -> email=${result.emailProvider} | SEG=${result.hasEnterpriseEmailGateway} | score=${result.emailSecurityScore} | trust=${result.trustCenterPlatform || 'none'} | stack=${result.detectedTechStackCount} [CHARGED]`
          );

          if (chargeResult?.eventChargeLimitReached) {
            limitReached = true;
            log.warning('User max pay-per-event charge limit reached. Stopping gracefully.');
            return;
          }
        } else {
          result.charged = false;
          notFoundCount += 1;

          await Actor.pushData(result);
          log.info(`[NOT_FOUND] ${result.domain} (${result.latencyMs}ms) -> [0 CHARGE]`);
        }
      } catch (err) {
        log.error(`Unexpected error scanning domain "${target}": ${err.message}`);
      }
    }
  }

  const workers = Array.from(
    { length: Math.min(workerCount, uniqueTargets.length) },
    () => worker()
  );
  await Promise.all(workers);

  log.info(
    `Completed! Total=${okCount + notFoundCount}/${uniqueTargets.length} | Found=${okCount} | NotFound(0-Charge)=${notFoundCount} | ChargedEvents=${chargedCount} | BudgetLimitReached=${limitReached}`
  );
} finally {
  await Actor.exit();
}
