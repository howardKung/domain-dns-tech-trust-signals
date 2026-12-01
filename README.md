# Company DNS, Email-Auth & Tech-Stack Signals (Zero-PII)

**Ultra-fast, zero-browser company infrastructure, cold-email deliverability & verified SaaS tech-stack API.**

Built specifically for **Clay tables**, **n8n / Make workflows**, **Cold Email agencies (Instantly / Smartlead)**, **AI SDRs**, and **B2B RevOps teams** who need deterministic, real-time company infrastructure signals at **$0.008 per domain** (`$8.00 / 1,000 domains`) — a **95% cheaper BuiltWith / SecurityTrails alternative** with **Zero-Charge Protection** and **100% Mathematical Zero-PII compliance**.

---

## Why B2B GTM, Cold Email & RevOps Teams Use This Actor

1. **Protect Cold Email Sender Reputation (SEG Detection)**
   Instantly detect if a prospect domain sits behind an enterprise Secure Email Gateway (**Proofpoint, Mimecast, Barracuda, Cisco IronPort, Cloudflare Area 1, Sophos, Trend Micro**) *before* sending outbound sequences that hit spam traps, plus identify whether they run **Google Workspace**, **Microsoft 365**, **Proton Mail**, or **Zoho Mail**.
2. **Unfakeable Paid SaaS Tech-Stack Signals (DNS TXT + SPF)**
   Web-scraped script tags miss back-office tools. Companies *must* place cryptographic domain verification records in DNS TXT and SPF `include:` rules to use enterprise SaaS. Extract **85+ verified tools** including **OpenAI Enterprise, Anthropic Claude Enterprise, Cursor Enterprise, Salesforce, HubSpot, Marketo, Slack Enterprise, Atlassian, 1Password Business, Okta SSO, SendGrid, Postmark, Customer.io, Zendesk, Qualtrics, Snowflake, MongoDB Atlas**, and more.
3. **Deterministic Trust Center & Status Page Discovery (Zero SPA Flakiness)**
   Instead of brittle headless browsers that break on React/Next.js SPAs, this Actor concurrently probes `trust.<domain>`, `security.<domain>`, `compliance.<domain>`, and `status.<domain>` via **DNS CNAME & lightweight static header inspection** to identify **Vanta, SafeBase, Drata, Secureframe, Whistic, Anecdotes, Conveyor, Atlassian Statuspage, Instatus, BetterStack, and incident.io**.
4. **Sub-Second Speed & $0 Proxy Overhead (0-Browser Architecture)**
   Powered by pure Node.js 22 native `dns/promises` (with TCP-capable resolvers that prevent 512-byte UDP TXT truncation) + bounded 64KB HTTP header/HTML streaming. Scans **340–750ms per domain** with minimal Apify Compute Units.
5. **Zero-Charge Protection (`NXDOMAIN` = $0.00)**
   You are **ONLY** charged (`domain-signal-extracted`) when valid DNS records exist. Dead, expired, or invalid domains return `status: "not_found"` and `charged: false` at **$0 cost**.
6. **100% Mathematical Zero-PII Guarantee (GDPR / CCPA Safe by Design)**
   Automatically strips `rua=mailto:...` / `ruf=mailto:...` from DMARC records and redacts all email patterns. Output JSON is mathematically verified to contain **zero email addresses, zero `mailto:` links, and zero personal data**.

---

## High-Value Signals Extracted Per Domain

| Signal Group | Output Fields | Example Values |
| :--- | :--- | :--- |
| **Email & Cold Outreach Risk** | `emailProvider`, `hasEnterpriseEmailGateway`, `emailGatewayProvider`, `emailDeliverabilityRisk` | `"Google Workspace"`, `true` (`"Proofpoint"`), `"low"` / `"medium"` / `"high"` |
| **Email Auth & Spoofing Posture** | `emailSecurityScore` (0–100), `spfStrictness`, `dmarcPolicy`, `dmarcRecordSanitized` | `95`, `"hardfail (-all)"`, `"reject"` |
| **Trust & Reliability Stack** | `trustCenterPlatform`, `trustCenterUrl`, `statusPagePlatform`, `statusPageUrl` | `"SafeBase"`, `"Vanta"`, `"Drata"`, `"Atlassian Statuspage"` |
| **Cloud, DNS & Edge WAF** | `dnsProvider`, `cdnWaf`, `caAuthorities`, `hasSecurityTxt`, `hasLlmsTxt` | `"AWS Route 53"`, `["Cloudflare"]`, `["DigiCert"]`, `true` |
| **85+ Verified SaaS Stack** | `detectedTechStack`, `techStackBySource`, `buyingSignals` | `["1Password Business", "Anthropic Claude Enterprise", "HubSpot", "Okta SSO", "Segment"]` |

---

## Sample Output Record (`stripe.com`)

```json
{
  "input": "stripe.com",
  "domain": "stripe.com",
  "status": "ok",
  "charged": true,
  "emailProvider": "Google Workspace",
  "hasEnterpriseEmailGateway": false,
  "emailGatewayProvider": null,
  "emailDeliverabilityRisk": "low",
  "emailSecurityScore": 95,
  "spfStrictness": "softfail (~all)",
  "dmarcPolicy": "reject",
  "dmarcPct": 100,
  "hasDmarcAggregateReporting": true,
  "dmarcRecordSanitized": "v=DMARC1; p=reject; pct=100; fo=1; rua=[REDACTED]; ruf=[REDACTED];",
  "dnsProvider": "AWS Route 53",
  "trustCenterPlatform": "Custom Trust Center",
  "trustCenterUrl": "https://trust.stripe.com",
  "trustCenterDetectionMethod": "subdomain_active",
  "statusPagePlatform": "Custom Status Page",
  "statusPageUrl": "https://status.stripe.com",
  "statusPageDetectionMethod": "subdomain_active",
  "cdnWaf": [],
  "caAuthorities": ["Amazon ACM", "DigiCert"],
  "hasSecurityTxt": true,
  "hasLlmsTxt": true,
  "securityHeaders": {
    "hsts": true,
    "contentSecurityPolicy": true,
    "xFrameOptions": true,
    "xContentTypeOptions": true
  },
  "buyingSignals": {
    "usesEnterpriseAiTools": true,
    "hasMatureComplianceCenter": true,
    "hasStrictDmarcEnforcement": true,
    "coldEmailSafeNoSegGateway": true,
    "hasAiReadyLlmsTxt": true,
    "hasRfc9116SecurityTxt": true
  },
  "detectedTechStackCount": 22,
  "detectedTechStack": [
    "AWS Route 53",
    "Anthropic Claude Enterprise",
    "DocuSign",
    "Facebook / Meta Business",
    "Google Search Console / Workspace",
    "Google Workspace",
    "Greenhouse Recruiting",
    "Microsoft 365 / Entra ID",
    "Miro",
    "OpenAI Enterprise",
    "Postman",
    "Qualtrics XM",
    "Salesforce",
    "Slack Enterprise",
    "Stripe.js",
    "Visa Commercial"
  ]
}
```

---

## Input Configuration

Messy CRM URLs (`https://www.figma.com/pricing?utm_source=clay`) and subdomains (`docs.linear.app`) are **automatically normalized** to their registrable root domain (`figma.com`, `linear.app`) and deduplicated before scanning.

```json
{
  "domains": [
    "stripe.com",
    "https://www.figma.com/pricing",
    "linear.app",
    "openai.com",
    "anthropic.com"
  ],
  "probeSubdomains": true,
  "probeHomepageHeaders": true,
  "concurrency": 10
}
```

---

## Power Workflow: The B2B GTM Intelligence Trilogy (Clay / n8n)

Combine all three **Zero-PII B2B Signal Actors** in a single Clay table or n8n automation to build the highest-converting outbound pipeline on the market:

1. **Step 1 — Newly Funded Startups (`howardkung/sec-form-d-funding-signals`)**
   Pull verified US startups that just filed SEC Form D capital raises in the last 7–30 days (with pooled investment funds filtered out).
2. **Step 2 — Active Hiring & Department Velocity (`howardkung/multi-ats-hiring-signals-api-zero-pii`)**
   Check which of those funded companies are actively expanding Engineering, Security, or Revenue teams across 8 major ATS platforms (Greenhouse, Lever, Ashby, Workable, etc.).
3. **Step 3 — Infrastructure, Tech Stack & Cold-Email Pre-Check (`howardkung/company-dns-email-auth-tech-stack-signals-zero-pii`)** *(This Actor)*
   Verify their exact paid SaaS stack (Salesforce vs HubSpot, Vanta vs SafeBase, OpenAI vs Anthropic Enterprise) and filter out `Proofpoint`/`Mimecast` spam-trap gateways before routing to Instantly / Smartlead!

### Quick API Call (cURL / n8n HTTP Request Node)

```bash
curl -X POST "https://api.apify.com/v2/acts/howardkung~company-dns-email-auth-tech-stack-signals-zero-pii/run-sync-get-dataset-items?token=YOUR_APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domains": ["stripe.com", "figma.com", "linear.app"],
    "probeSubdomains": true,
    "probeHomepageHeaders": true
  }'
```

---

## Transparent Pricing

- **Event**: `domain-signal-extracted` — **$0.008 per resolved domain** (`$8.00 per 1,000 domains`).
- **Zero-Charge Guarantee**: `NXDOMAIN`, unresolvable, or invalid domains cost **$0.00**.

---

## ⚡ Ready-to-Import n8n Automation Workflow

Screen cold-email prospects for Proofpoint/Mimecast spam traps and verify SaaS tech stacks automatically:

1. Download or copy [`examples/n8n-workflow.json`](./examples/n8n-workflow.json) from this repository.
2. In **n8n**, click **Workflows → Import from File** (or paste the JSON directly onto the canvas).
3. Set your environment variable `APIFY_API_TOKEN` (plus `SLACK_WEBHOOK_URL` or Google Sheets credential) and run!

### 🔗 Complete `howardkung` Zero-PII Signal Suite (Cross-Actor Matrix)

| Signal Engine | Best Used For | Apify Store | Ready n8n JSON |
| :--- | :--- | :--- | :--- |
| **DNS, Email-Auth & Tech Stack** *(This Actor)* | MX/SPF/DMARC cold-email safety, Proofpoint/Mimecast & 85+ DNS tools | [Apify](https://apify.com/howardkung/company-dns-email-auth-tech-stack-signals-zero-pii) | [`examples/n8n-workflow.json`](./examples/n8n-workflow.json) |
| **Multi-ATS Hiring Signals** | Open roles, 30d velocity & GTM buying signals across 8 ATS APIs | [Apify](https://apify.com/howardkung/multi-ats-hiring-signals-api-zero-pii) | [GitHub](https://github.com/howardKung/multi-ats-hiring-signals/blob/main/examples/n8n-workflow.json) |
| **US Startup Funding (SEC Form D)** | Newly funded US operating startups (pooled funds filtered out) | [Apify](https://apify.com/howardkung/sec-form-d-funding-signals) | [GitHub](https://github.com/howardKung/sec-form-d-funding-signals/blob/main/examples/n8n-workflow.json) |
| **Shopify & WooCommerce Store Intel** | DTC platform, 30+ paid apps (Klaviyo, Recharge, Yotpo) & pricing | [Apify](https://apify.com/howardkung/ecommerce-store-app-intel-api-zero-pii) | [GitHub](https://github.com/howardKung/ecommerce-store-app-intel/blob/main/examples/n8n-workflow.json) |
| **SEC Form 4 Insider Cluster Buys** | Open-market C-suite stock purchases (`Code P` only) & cluster alerts | [Apify](https://apify.com/howardkung/sec-form4-insider-cluster-buys-api-zero-pii) | [GitHub](https://github.com/howardKung/sec-form4-insider-cluster-buys/blob/main/examples/n8n-workflow.json) |

---

### 🛡️ Stop Runaway n8n & LLM Bills — AgentGuard Pro Kit
Running automated B2B / SEC enrichment pipelines in **n8n**? Protect your OpenAI/Anthropic budget with PostgreSQL atomic `FOR UPDATE` spend caps, exponential-backoff webhook DLQ recovery, and a **1-click White-Label Client ROI Dashboard**:
👉 **[Get AgentGuard Pro Kit on Gumroad ($49 Solo / $89 Agency Unlimited) ↗](https://howardk1.gumroad.com/l/agentguard-pro-kit)** | **[Free n8n Starter Workflows ↗](https://github.com/howardKung/agentguard-kit)**
