/**
 * Deterministic 85+ Enterprise SaaS, Email Security, DNS, Trust Center & Web Stack Fingerprint Library.
 *
 * Zero LLM cost, zero browser overhead, zero PII.
 */

export const DNS_NS_PROVIDERS = [
  { name: 'Cloudflare DNS', pattern: /\.ns\.cloudflare\.com$/i },
  { name: 'AWS Route 53', pattern: /awsdns-[0-9]+\.(org|com|net|co\.uk)$/i },
  { name: 'Google Cloud DNS', pattern: /googledomains\.com$|ns-cloud-[a-z0-9]+\.googledomains\.com$/i },
  { name: 'Azure DNS', pattern: /azure-dns\.(com|net|org|info)$/i },
  { name: 'NS1 (IBM)', pattern: /nsone\.net$/i },
  { name: 'Vercel DNS', pattern: /vercel-dns\.com$/i },
  { name: 'DNSimple', pattern: /dnsimple\.com$/i },
  { name: 'Akamai Edge DNS', pattern: /akam\.net$/i },
  { name: 'CSC Corporate Domains', pattern: /cscdns\.net$/i },
  { name: 'MarkMonitor', pattern: /markmonitor\.com$/i },
  { name: 'UltraDNS (Vercara)', pattern: /ultradns\.(com|net|org|biz)$/i },
  { name: 'DigitalOcean DNS', pattern: /digitalocean\.com$/i },
  { name: 'GoDaddy DNS', pattern: /domaincontrol\.com$/i },
  { name: 'Namecheap DNS', pattern: /registrar-servers\.com$/i },
  { name: 'Constellix / DNS Made Easy', pattern: /(dnsmadeeasy\.com|constellix\.com)$/i },
];

export const ENTERPRISE_EMAIL_GATEWAYS = [
  { name: 'Proofpoint', pattern: /(pphosted\.com|gpphosted\.com|ppe-hosted\.com)/i },
  { name: 'Mimecast', pattern: /mimecast\.(com|co\.za|offshore\.com)/i },
  { name: 'Barracuda', pattern: /(barracudanetworks\.com|ess\.barracuda\.com)/i },
  { name: 'Cisco Secure Email (IronPort)', pattern: /(iphmx\.com|ironport\.com)/i },
  { name: 'Sophos Email', pattern: /(reflexion\.net|sophos\.com)/i },
  { name: 'Trend Micro Email Security', pattern: /(trendmicro\.(com|eu)|in\.hes\.trendmicro)/i },
  { name: 'Cloudflare Area 1', pattern: /(area1security\.com|cf-emailsecurity\.net)/i },
  { name: 'Trellix / FireEye', pattern: /fireeyecloud\.com/i },
  { name: 'Hornetsecurity', pattern: /(hornetsecurity\.com|antispameurope\.com)/i },
  { name: 'SpamTitan', pattern: /spamtitan\.com/i },
];

export const MX_EMAIL_PROVIDERS = [
  { name: 'Google Workspace', pattern: /(google\.com|googlemail\.com|smtp\.google\.com)$/i },
  { name: 'Microsoft 365', pattern: /(mail\.protection\.outlook\.com|olc\.protection\.outlook\.com)$/i },
  { name: 'Proton Mail', pattern: /(protonmail\.ch|proton\.me)$/i },
  { name: 'Zoho Mail', pattern: /(zoho\.com|zoho\.eu|zoho\.in)$/i },
  { name: 'Fastmail', pattern: /messagingengine\.com$/i },
  { name: 'Amazon WorkMail', pattern: /awsapps\.com$/i },
  { name: 'Apple iCloud Mail', pattern: /icloud\.com$/i },
  { name: 'Rackspace Email', pattern: /emailsrvr\.com$/i },
  { name: 'Namecheap Private Email', pattern: /privateemail\.com$/i },
  { name: 'Hover / Tucows', pattern: /hostedemail\.com$/i },
];

/**
 * 55+ DNS TXT Verification Fingerprints — proves paid/verified enterprise SaaS ownership.
 */
export const TXT_TECH_FINGERPRINTS = [
  { name: 'Google Search Console / Workspace', category: 'infrastructure', pattern: /^google-site-verification=/i },
  { name: 'Microsoft 365 / Entra ID', category: 'productivity', pattern: /^MS=ms\d+/i },
  { name: 'OpenAI Enterprise', category: 'ai', pattern: /^openai-domain-verification[-=_]/i },
  { name: 'Anthropic Claude Enterprise', category: 'ai', pattern: /^anthropic-domain-verification[-=_]/i },
  { name: 'Cursor Enterprise', category: 'ai', pattern: /^cursor-domain-verification[-=_]/i },
  { name: 'Perplexity Enterprise', category: 'ai', pattern: /^perplexity-domain-verification[-=_]/i },
  { name: 'Atlassian Cloud (Jira / Confluence)', category: 'engineering', pattern: /^atlassian-(domain|sending-domain)-verification=/i },
  { name: 'Slack Enterprise', category: 'productivity', pattern: /^slack-domain-verification=/i },
  { name: 'Zoom', category: 'productivity', pattern: /^(ZOOM_verify_|zoom-domain-verification=)/i },
  { name: 'DocuSign', category: 'sales_legal', pattern: /^docusign=/i },
  { name: 'HubSpot', category: 'crm_marketing', pattern: /^hubspot-(developer|domain|site)-verification=/i },
  { name: 'Salesforce', category: 'crm_marketing', pattern: /^(00D[a-zA-Z0-9]{12,15}=|salesforce-domain-verification=)/ },
  { name: 'Stripe', category: 'fintech', pattern: /^stripe-verification=/i },
  { name: 'Miro', category: 'productivity', pattern: /^miro-verification=/i },
  { name: 'Notion', category: 'productivity', pattern: /^(notion-domain-verification=|notion_verify_)/i },
  { name: 'Figma', category: 'design', pattern: /^figma-domain-verification[-=_]/i },
  { name: 'Canva Enterprise', category: 'design', pattern: /^canva-site-verification=/i },
  { name: 'Whimsical', category: 'design', pattern: /^whimsical=/i },
  { name: 'Loom', category: 'productivity', pattern: /^loom-(site|domain)-verification=/i },
  { name: 'Linear', category: 'engineering', pattern: /^linear-domain-verification[-=_]/i },
  { name: 'Postman', category: 'engineering', pattern: /^postman-domain-verification=/i },
  { name: 'MongoDB Atlas', category: 'data_cloud', pattern: /^mongodb-site-verification=/i },
  { name: 'Snowflake', category: 'data_cloud', pattern: /^snowflake-domain-verification=/i },
  { name: 'Datadog', category: 'engineering', pattern: /^datadog-domain-verification=/i },
  { name: 'Snyk', category: 'security', pattern: /^snyk-domain-verification=/i },
  { name: '1Password Business', category: 'security', pattern: /^1password-site-verification=/i },
  { name: 'Bitwarden Enterprise', category: 'security', pattern: /^bitwarden-verification=/i },
  { name: 'Okta SSO', category: 'security', pattern: /(^okta-verification=|DirectFedAuthUrl=https:\/\/[^;\s]*okta\.com)/i },
  { name: 'Cloudflare Zero Trust Access', category: 'security', pattern: /DirectFedAuthUrl=https:\/\/[^;\s]*cloudflareaccess\.com/i },
  { name: 'KnowBe4 Security Awareness', category: 'security', pattern: /^knowbe4-site-verification=/i },
  { name: 'HackerOne', category: 'security', pattern: /^hackerone-verification=/i },
  { name: 'Bugcrowd', category: 'security', pattern: /^bugcrowd-verification=/i },
  { name: 'Have I Been Pwned Domain Monitor', category: 'security', pattern: /^have-i-been-pwned-verification=/i },
  { name: 'Apple Business Manager', category: 'it_mdm', pattern: /^apple-domain-verification=/i },
  { name: 'Meta Business Suite', category: 'crm_marketing', pattern: /^facebook-domain-verification=/i },
  { name: 'Adobe Enterprise / Creative Cloud', category: 'design', pattern: /^adobe-(idp-site|sign)-verification=/i },
  { name: 'Autodesk', category: 'design', pattern: /^autodesk-domain-verification=/i },
  { name: 'Parsec Teams', category: 'it_mdm', pattern: /^parsec-domain-verification=/i },
  { name: 'GitHub Enterprise', category: 'engineering', pattern: /^(_github-challenge-|github-verification=)/i },
  { name: 'GitLab', category: 'engineering', pattern: /^(_gitlab-pages-verification-code|gitlab-domain-verification=)/i },
  { name: 'Vercel', category: 'data_cloud', pattern: /^(vc-domain-verify=|_vercel)/i },
  { name: 'Cloudflare', category: 'infrastructure', pattern: /^cloudflare-verify=/i },
  { name: 'Fastly', category: 'infrastructure', pattern: /^fastly-domain-delegation-/i },
  { name: 'Cisco Webex', category: 'productivity', pattern: /^cisco-ci-domain-verification=/i },
  { name: 'LogMeIn / GoTo', category: 'it_mdm', pattern: /^logmein-verification-code=/i },
  { name: 'Smartsheet', category: 'productivity', pattern: /^smartsheet-site-validation=/i },
  { name: 'Asana', category: 'productivity', pattern: /^asana-domain-verification=/i },
  { name: 'Monday.com', category: 'productivity', pattern: /^monday-verification=/i },
  { name: 'ClickUp', category: 'productivity', pattern: /^clickup-verification=/i },
  { name: 'Airtable', category: 'productivity', pattern: /^airtable-verification=/i },
  { name: 'Rippling', category: 'hr_ops', pattern: /^rippling-domain-verification=/i },
  { name: 'Amazon Business', category: 'hr_ops', pattern: /^amazon-business-verification=/i },
  { name: 'DoorDash for Work', category: 'hr_ops', pattern: /^doordash-verification=/i },
  { name: 'Visa Commercial', category: 'fintech', pattern: /^VISA=[A-F0-9]{16,}/i },
  { name: 'Ahrefs', category: 'crm_marketing', pattern: /^ahrefs-site-verification_/i },
  { name: 'Bing Webmaster Tools', category: 'crm_marketing', pattern: /^msvalidate\.01=/i },
  { name: 'Mailgun', category: 'email_infra', pattern: /^mgverify=/i },
  { name: 'Proton', category: 'email_infra', pattern: /^protonmail-verification=/i },
  { name: 'Zoho', category: 'crm_marketing', pattern: /^zoho-verification=/i },
];

/**
 * 35+ SPF `include:` / `redirect=` rules — reveals outbound marketing, transactional email & CRM tools.
 */
export const SPF_INCLUDE_FINGERPRINTS = [
  { name: 'Google Workspace', pattern: /(_spf\.google\.com|_netblocks\.google\.com)/i },
  { name: 'Microsoft 365', pattern: /spf\.protection\.outlook\.com/i },
  { name: 'SendGrid', pattern: /sendgrid\.net/i },
  { name: 'Mailgun', pattern: /mailgun\.org/i },
  { name: 'Amazon SES', pattern: /amazonses\.com/i },
  { name: 'Postmark', pattern: /spf\.mtasv\.net/i },
  { name: 'SparkPost', pattern: /sparkpostmail\.com/i },
  { name: 'Mailchimp / Mandrill', pattern: /(mcsv\.net|spf\.mandrillapp\.com)/i },
  { name: 'Zendesk', pattern: /mail\.zendesk\.com/i },
  { name: 'HubSpot', pattern: /(spf\.hubspot\.com|hubspotemail\.net)/i },
  { name: 'Salesforce', pattern: /_spf\.salesforce\.com/i },
  { name: 'Marketo', pattern: /mktomail\.com/i },
  { name: 'Pardot', pattern: /aspmx\.pardot\.com/i },
  { name: 'Customer.io', pattern: /customeriomail\.com/i },
  { name: 'Intercom', pattern: /intercom\.io/i },
  { name: 'Klaviyo', pattern: /klaviyo\.com/i },
  { name: 'Braze', pattern: /(braze\.com|appboy\.com)/i },
  { name: 'Freshdesk / Freshworks', pattern: /(freshdesk\.com|freshworks\.com)/i },
  { name: 'Help Scout', pattern: /helpscoutemail\.com/i },
  { name: 'Front', pattern: /frontapp\.com/i },
  { name: 'Resend', pattern: /resend\.com/i },
  { name: 'Loops', pattern: /loops\.so/i },
  { name: 'Brevo (Sendinblue)', pattern: /(sendinblue\.com|brevo\.com)/i },
  { name: 'ActiveCampaign', pattern: /emsd1\.com/i },
  { name: 'NetSuite', pattern: /sent-via\.netsuite\.com/i },
  { name: 'Oracle Cloud / Responsys', pattern: /oraclecloud\.com/i },
  { name: 'Qualtrics XM', pattern: /_spf\.qualtrics\.com/i },
  { name: 'Workday', pattern: /myworkday\.com/i },
  { name: 'Greenhouse Recruiting', pattern: /greenhouse(-outbound-mail|\.)/i },
  { name: 'Atlassian Statuspage', pattern: /stspg-customer\.com/i },
  { name: 'Proofpoint', pattern: /pphosted\.com/i },
  { name: 'Mimecast', pattern: /mimecast\.com/i },
  { name: 'Zoho Mail', pattern: /zoho\.(com|eu|in)/i },
  { name: 'Proton Mail', pattern: /protonmail\.ch/i },
];

export const CAA_AUTHORITIES = [
  { name: "Let's Encrypt", pattern: /letsencrypt\.org/i },
  { name: 'DigiCert', pattern: /digicert\.com/i },
  { name: 'Amazon ACM', pattern: /(amazon\.com|amazontrust\.com|awstrust\.com)/i },
  { name: 'Google Trust Services', pattern: /pki\.goog/i },
  { name: 'Sectigo / Comodo', pattern: /(sectigo\.com|comodoca\.com)/i },
  { name: 'GlobalSign', pattern: /globalsign\.com/i },
  { name: 'SSL.com', pattern: /ssl\.com/i },
  { name: 'Entrust', pattern: /entrust\.net/i },
];

/**
 * Survival Patch #1: Deterministic Trust Center CNAME & lightweight static header markers.
 */
export const TRUST_CENTER_FINGERPRINTS = [
  { name: 'Vanta', cnamePattern: /(vanta\.com|vantatrust\.com)$/i, htmlHeaderPattern: /(vantatrust\.com|app\.vanta\.com|static\.vanta\.com|vanta-trust)/i },
  { name: 'SafeBase', cnamePattern: /safebase\.io$/i, htmlHeaderPattern: /(safebase\.io|portals\.safebase\.io)/i },
  { name: 'Drata', cnamePattern: /(drata\.com|drata\.net)$/i, htmlHeaderPattern: /(trust\.drata\.com|app\.drata\.com|drata-trust)/i },
  { name: 'Secureframe', cnamePattern: /secureframe\.com$/i, htmlHeaderPattern: /(secureframe\.com|trust\.secureframe)/i },
  { name: 'Whistic', cnamePattern: /whistic\.com$/i, htmlHeaderPattern: /whistic\.com/i },
  { name: 'Anecdotes', cnamePattern: /anecdotes\.ai$/i, htmlHeaderPattern: /anecdotes\.ai/i },
  { name: 'Conveyor', cnamePattern: /(conveyor\.com|elb-conveyor-[a-z0-9-]+\.aptible\.in)$/i, htmlHeaderPattern: /(conveyor\.com|conveyorhq)/i },
  { name: 'Sprinto', cnamePattern: /sprinto\.com$/i, htmlHeaderPattern: /sprinto\.com/i },
  { name: 'Thoropass', cnamePattern: /(thoropass\.com|laika\.com)$/i, htmlHeaderPattern: /thoropass\.com/i },
  { name: 'Hyperproof', cnamePattern: /hyperproof\.io$/i, htmlHeaderPattern: /hyperproof\.io/i },
  { name: 'OneTrust', cnamePattern: /onetrust\.com$/i, htmlHeaderPattern: /onetrust\.com\/trust/i },
];

export const STATUS_PAGE_FINGERPRINTS = [
  { name: 'Atlassian Statuspage', cnamePattern: /(statuspage\.io|stspg-customer\.com)$/i, htmlHeaderPattern: /(statuspage\.io|stspg-customer\.com|sp-statuspage)/i },
  { name: 'Instatus', cnamePattern: /instatus\.com$/i, htmlHeaderPattern: /instatus\.com/i },
  { name: 'BetterStack', cnamePattern: /(betteruptime\.com|betterstack\.com)$/i, htmlHeaderPattern: /(betteruptime\.com|betterstack\.com)/i },
  { name: 'incident.io Status', cnamePattern: /(incident\.io|status\.incident\.io)$/i, htmlHeaderPattern: /(incident\.io|statuspages\.incident\.io)/i },
  { name: 'Status.io', cnamePattern: /status\.io$/i, htmlHeaderPattern: /status\.io/i },
  { name: 'Hund.io', cnamePattern: /hund\.io$/i, htmlHeaderPattern: /hund\.io/i },
  { name: 'Checkly', cnamePattern: /checklyhq\.com$/i, htmlHeaderPattern: /checklyhq\.com/i },
  { name: 'OnlineOrNot', cnamePattern: /onlineornot\.com$/i, htmlHeaderPattern: /onlineornot\.com/i },
  { name: 'UptimeRobot', cnamePattern: /uptimerobot\.com$/i, htmlHeaderPattern: /uptimerobot\.com/i },
];

export const CDN_WAF_FINGERPRINTS = [
  {
    name: 'Cloudflare',
    match: (headers) => Boolean(headers['cf-ray'] || /cloudflare/i.test(headers['server'] || '')),
  },
  {
    name: 'AWS CloudFront',
    match: (headers) => Boolean(headers['x-amz-cf-id'] || headers['x-amz-cf-pop'] || /cloudfront/i.test(headers['via'] || '')),
  },
  {
    name: 'Fastly',
    match: (headers) => Boolean(headers['x-fastly-request-id'] || (headers['x-served-by'] && /cache-/i.test(headers['x-served-by']))),
  },
  {
    name: 'Vercel',
    match: (headers) => Boolean(headers['x-vercel-id'] || headers['x-vercel-cache'] || /^vercel$/i.test(headers['server'] || '')),
  },
  {
    name: 'Netlify',
    match: (headers) => Boolean(headers['x-nf-request-id'] || /netlify/i.test(headers['server'] || '')),
  },
  {
    name: 'Akamai',
    match: (headers) => Boolean(headers['x-akamai-transformed'] || headers['akamai-grn'] || /akamaighost/i.test(headers['server'] || '')),
  },
  {
    name: 'Google Cloud CDN / Load Balancer',
    match: (headers) => Boolean(/1\.1 google/i.test(headers['via'] || '') || /^gws$|^ESF$/i.test(headers['server'] || '')),
  },
  {
    name: 'Azure Front Door',
    match: (headers) => Boolean(headers['x-azure-ref'] || headers['x-fd-healthprobe']),
  },
  {
    name: 'Fly.io',
    match: (headers) => Boolean(headers['fly-request-id'] || /^Fly\//i.test(headers['server'] || '')),
  },
  {
    name: 'Render',
    match: (headers) => Boolean(headers['x-render-origin-server']),
  },
  {
    name: 'Imperva (Incapsula)',
    match: (headers) => Boolean(headers['x-iinfo'] || /incapsula|imperva/i.test(headers['x-cdn'] || '')),
  },
  {
    name: 'Sucuri WAF',
    match: (headers) => Boolean(headers['x-sucuri-id'] || /sucuri/i.test(headers['server'] || '')),
  },
];

/**
 * First-64KB Static Homepage HTML Tech Stack Fingerprints (0-Browser).
 */
export const HTML_TECH_FINGERPRINTS = [
  { name: 'Segment', pattern: /cdn\.segment\.com\/analytics\.js/i },
  { name: 'PostHog', pattern: /(posthog\.com|i\.posthog\.com)/i },
  { name: 'Datadog RUM', pattern: /datadoghq-browser-agent\.com/i },
  { name: 'Sentry', pattern: /(browser\.sentry-cdn\.com|js\.sentry-cdn\.com)/i },
  { name: 'Google Tag Manager', pattern: /googletagmanager\.com\/gtm\.js/i },
  { name: 'Google Analytics 4', pattern: /googletagmanager\.com\/gtag\/js/i },
  { name: 'Amplitude', pattern: /cdn\.amplitude\.com/i },
  { name: 'Mixpanel', pattern: /cdn\.mxpnl\.com/i },
  { name: 'Heap Analytics', pattern: /cdn\.heapanalytics\.com/i },
  { name: 'FullStory', pattern: /fullstory\.com\/s\/fs\.js/i },
  { name: 'Hotjar', pattern: /static\.hotjar\.com/i },
  { name: 'Microsoft Clarity', pattern: /clarity\.ms\/tag/i },
  { name: 'Plausible Analytics', pattern: /plausible\.io\/js/i },
  { name: 'Fathom Analytics', pattern: /cdn\.usefathom\.com/i },
  { name: 'HubSpot Tracking / Forms', pattern: /(js\.hs-scripts\.com|js\.hsforms\.net|js\.hscollectedforms\.net)/i },
  { name: 'Intercom Messenger', pattern: /widget\.intercom\.io/i },
  { name: 'Crisp Chat', pattern: /client\.crisp\.chat/i },
  { name: 'Drift', pattern: /js\.driftt\.com/i },
  { name: 'Zendesk Web Widget', pattern: /static\.zdassets\.com/i },
  { name: 'Qualified', pattern: /js\.qualified\.com/i },
  { name: 'Marketo Munchkin', pattern: /munchkin\.marketo\.net/i },
  { name: 'Clearbit Reveal', pattern: /tag\.clearbitscripts\.com/i },
  { name: '6sense', pattern: /j\.6sc\.co/i },
  { name: 'RB2B', pattern: /rb2b\.com/i },
  { name: 'Chili Piper', pattern: /chilipiper\.com/i },
  { name: 'Calendly', pattern: /assets\.calendly\.com/i },
  { name: 'OneTrust Cookie Consent', pattern: /cdn\.cookielaw\.org/i },
  { name: 'Cookiebot', pattern: /consent\.cookiebot\.com/i },
  { name: 'Osano', pattern: /cmp\.osano\.com/i },
  { name: 'Transcend Consent', pattern: /transcend-cdn\.com/i },
  { name: 'Stripe.js', pattern: /js\.stripe\.com/i },
  { name: 'Next.js', pattern: /\/_next\/static\//i },
  { name: 'Webflow', pattern: /(data-wf-site=|website-files\.com)/i },
  { name: 'Framer', pattern: /framerusercontent\.com/i },
  { name: 'WordPress', pattern: /\/wp-content\/(themes|plugins)\//i },
  { name: 'Shopify', pattern: /cdn\.shopify\.com/i },
  { name: 'Astro', pattern: /astro-island/i },
];
