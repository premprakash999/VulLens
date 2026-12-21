import type { OsvAdvisory, Severity } from '@/src/types/vulnlens';

export const BUNDLED_OSV_ADVISORIES: OsvAdvisory[] = [
  {
    id: 'GHSA-jfh8-c2jp-5v3q',
    modified: '2025-11-12T10:00:00Z',
    published: '2021-12-10T12:00:00Z',
    aliases: ['CVE-2021-44228'],
    summary: 'Remote code injection in Apache Log4j2 via JNDI lookup features (Log4Shell)',
    details:
      'Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.',
    database_specific: { severity: 'CRITICAL', cvss_score: 10.0, cwe_ids: ['CWE-917', 'CWE-502'] },
    affected: [
      {
        package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0-beta9' }, { fixed: '2.17.1' }] }],
      },
    ],
    references: [
      { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' },
      { type: 'WEB', url: 'https://logging.apache.org/log4j/2.x/security.html' },
    ],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-mjmj-j48q-9wg2',
    modified: '2025-08-19T08:30:00Z',
    published: '2022-12-01T14:00:00Z',
    aliases: ['CVE-2022-1471'],
    summary: 'SnakeYAML Constructor Deserialization Remote Code Execution',
    details:
      'SnakeYAML Constructor() class does not restrict types which can be instantiated during deserialization, allowing arbitrary code execution when parsing attacker-controlled YAML documents.',
    database_specific: { severity: 'CRITICAL', cvss_score: 9.8, cwe_ids: ['CWE-502'] },
    affected: [
      {
        package: { ecosystem: 'Maven', name: 'org.yaml:snakeyaml' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-1471' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-599f-7c49-w659',
    modified: '2025-06-14T11:00:00Z',
    published: '2022-10-13T16:00:00Z',
    aliases: ['CVE-2022-42889'],
    summary: 'Apache Commons Text arbitrary code execution via unsafe interpolation (Text4Shell)',
    details:
      'Apache Commons Text performs variable interpolation enabling script, dns, and url lookups by default in versions 1.5 through 1.9.',
    database_specific: { severity: 'CRITICAL', cvss_score: 9.8, cwe_ids: ['CWE-94'] },
    affected: [
      {
        package: { ecosystem: 'Maven', name: 'org.apache.commons:commons-text' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.5' }, { fixed: '1.10.0' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-42889' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-jjjh-jjxp-wpff',
    modified: '2025-07-02T09:15:00Z',
    published: '2022-10-02T15:00:00Z',
    aliases: ['CVE-2022-42003'],
    summary: 'FasterXML jackson-databind deep wrapper array nesting resource exhaustion',
    details:
      'In FasterXML jackson-databind before 2.13.4.2, resource exhaustion can occur because of a lack of a check in primitive value deserializers to avoid deep wrapper array nesting.',
    database_specific: { severity: 'HIGH', cvss_score: 7.5, cwe_ids: ['CWE-502', 'CWE-400'] },
    affected: [
      {
        package: { ecosystem: 'Maven', name: 'com.fasterxml.jackson.core:jackson-databind' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0.0' }, { fixed: '2.14.0' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-42003' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-f8f6-2h34-2j79',
    modified: '2025-05-11T10:00:00Z',
    published: '2022-05-12T10:00:00Z',
    aliases: ['CVE-2022-22978'],
    summary: 'Spring Security RegexRequestMatcher Authorization Bypass',
    details:
      'Spring Security versions prior to 5.6.4 and 5.5.7 use RegexRequestMatcher that can easily be misconfigured to be bypassed on some servlet containers via newline characters.',
    database_specific: { severity: 'CRITICAL', cvss_score: 9.8, cwe_ids: ['CWE-863'] },
    affected: [
      {
        package: { ecosystem: 'Maven', name: 'org.springframework.security:spring-security-web' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '5.0.0' }, { fixed: '5.6.4' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://spring.io/security/cve-2022-22978' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-xpw8-rcwv-8f8p',
    modified: '2025-04-22T12:00:00Z',
    published: '2023-10-10T14:00:00Z',
    aliases: ['CVE-2023-44487'],
    summary: 'Netty HTTP/2 codec vulnerable to Rapid Reset Denial of Service',
    details:
      'Netty HTTP/2 codec does not limit rapid stream creation and reset bursts, enabling high-amplification denial of service attacks.',
    database_specific: { severity: 'HIGH', cvss_score: 7.5, cwe_ids: ['CWE-400'] },
    affected: [
      {
        package: { ecosystem: 'Maven', name: 'io.netty:netty-codec-http2' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '4.1.0' }, { fixed: '4.1.100.Final' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-wf5p-g6vw-rhxx',
    modified: '2025-09-01T14:00:00Z',
    published: '2023-11-08T18:00:00Z',
    aliases: ['CVE-2023-45857'],
    summary: 'Axios exposes confidential XSRF-TOKEN header to third-party origins',
    details:
      'An issue in Axios 0.8.1 through 1.5.1 inadvertently reveals the confidential XSRF-TOKEN stored in cookies by including it in the HTTP header X-XSRF-TOKEN for every host.',
    database_specific: { severity: 'HIGH', cvss_score: 7.5, cwe_ids: ['CWE-918', 'CWE-200'] },
    affected: [
      {
        package: { ecosystem: 'npm', name: 'axios' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0.8.1' }, { fixed: '1.6.0' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-45857' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-27h2-hvpr-p74q',
    modified: '2025-03-19T12:00:00Z',
    published: '2022-12-22T12:00:00Z',
    aliases: ['CVE-2022-23529'],
    summary: 'jsonwebtoken unrestricted key retrieval leads to remote code execution / signature bypass',
    details:
      'In versions <= 8.5.1 of jsonwebtoken, mismanaged secretOrPublicKey inputs can allow arbitrary file write or signature verification bypass.',
    database_specific: { severity: 'HIGH', cvss_score: 7.6, cwe_ids: ['CWE-347', 'CWE-20'] },
    affected: [
      {
        package: { ecosystem: 'npm', name: 'jsonwebtoken' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0.1.0' }, { fixed: '9.0.0' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-23529' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-rv95-896h-c2vc',
    modified: '2025-10-05T11:00:00Z',
    published: '2024-03-25T16:00:00Z',
    aliases: ['CVE-2024-29041'],
    summary: 'Express.js Open Redirect via malformed URLs passed to res.location / res.redirect',
    details:
      'Versions of Express.js prior to 4.19.2 allow attackers to trigger arbitrary redirects and XSS via malformed host/path encodings.',
    database_specific: { severity: 'MEDIUM', cvss_score: 6.1, cwe_ids: ['CWE-601', 'CWE-22'] },
    affected: [
      {
        package: { ecosystem: 'npm', name: 'express' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '4.0.0' }, { fixed: '4.19.2' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-29041' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-35jh-r3h4-6jhm',
    modified: '2025-02-14T10:00:00Z',
    published: '2021-02-15T10:00:00Z',
    aliases: ['CVE-2021-23337'],
    summary: 'Lodash Command Injection via template function and Prototype Pollution',
    details:
      'Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function and prototype pollution in merge helpers.',
    database_specific: { severity: 'HIGH', cvss_score: 7.2, cwe_ids: ['CWE-1321', 'CWE-94'] },
    affected: [
      {
        package: { ecosystem: 'npm', name: 'lodash' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0' }, { fixed: '4.17.21' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-xvch-5gv4-984h',
    modified: '2025-01-12T10:00:00Z',
    published: '2022-03-17T10:00:00Z',
    aliases: ['CVE-2021-44906'],
    summary: 'Minimist Prototype Pollution in dev/build CLI argument parsing',
    details:
      'Minimist <= 1.2.5 is vulnerable to Prototype Pollution via file index.js function setKey().',
    database_specific: { severity: 'HIGH', cvss_score: 7.8, cwe_ids: ['CWE-1321'] },
    affected: [
      {
        package: { ecosystem: 'npm', name: 'minimist' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0' }, { fixed: '1.2.6' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44906' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-34jh-p97f-mpxf',
    modified: '2025-09-20T09:00:00Z',
    published: '2024-06-17T12:00:00Z',
    aliases: ['CVE-2024-37891'],
    summary: 'urllib3 Proxy-Authorization header not stripped on cross-origin redirects',
    details:
      'When using urllib3 with Proxy-Authorization headers, cross-origin redirects do not strip sensitive proxy credentials unless explicitly configured.',
    database_specific: { severity: 'MEDIUM', cvss_score: 5.9, cwe_ids: ['CWE-200', 'CWE-918'] },
    affected: [
      {
        package: { ecosystem: 'PyPI', name: 'urllib3' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.26.0' }, { fixed: '2.2.2' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-37891' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-h4gh-qq45-vh27',
    modified: '2025-10-12T10:00:00Z',
    published: '2024-02-21T10:00:00Z',
    aliases: ['CVE-2024-26130'],
    summary: 'Python cryptography NULL pointer dereference in PKCS12 serialization',
    details:
      'Passing a mismatched certificate/key pair to serialize_key_and_certificates triggers a NULL pointer dereference crashing the Python process.',
    database_specific: { severity: 'HIGH', cvss_score: 7.5, cwe_ids: ['CWE-476', 'CWE-310'] },
    affected: [
      {
        package: { ecosystem: 'PyPI', name: 'cryptography' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '38.0.0' }, { fixed: '42.0.4' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-26130' }],
    source: 'BUNDLED_SNAPSHOT',
  },
  {
    id: 'GHSA-h75v-3vvj-5mfj',
    modified: '2025-08-29T10:00:00Z',
    published: '2024-05-06T12:00:00Z',
    aliases: ['CVE-2024-34064'],
    summary: 'Jinja2 HTML attribute injection via xmlattr filter keys containing whitespace',
    details:
      'Jinja2 xmlattr filter accepts keys containing non-attribute characters, permitting XSS injection when rendering untrusted mapping keys.',
    database_specific: { severity: 'MEDIUM', cvss_score: 6.1, cwe_ids: ['CWE-79'] },
    affected: [
      {
        package: { ecosystem: 'PyPI', name: 'jinja2' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0.0.0' }, { fixed: '3.1.4' }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-34064' }],
    source: 'BUNDLED_SNAPSHOT',
  },
];

export interface BaseImageRiskPolicy {
  imagePrefix: string;
  tagPattern: RegExp;
  severity: Severity;
  cvssScore: number;
  cveId: string;
  cweIds: string[];
  eolDate: string;
  recommendedTag: string;
  title: string;
  rationale: string;
}

export const BASE_IMAGE_RISK_POLICIES: BaseImageRiskPolicy[] = [
  {
    imagePrefix: 'node',
    tagPattern: /^(12|14|16|18)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 8.6,
    cveId: 'CVE-2023-38545',
    cweIds: ['CWE-1104', 'CWE-787'],
    eolDate: '2023-09-11',
    recommendedTag: 'node:22.11-alpine3.20',
    title: 'End-of-Life Node.js Container Base Image with Unpatched OpenSSL/libcurl CVEs',
    rationale:
      'Node.js 16 and earlier reached End-of-Life (Node 18 approaches EOL). Alpine/Debian layers ship unpatched OpenSSL and libcurl packages (including CISA KEV CVE-2023-38545).',
  },
  {
    imagePrefix: 'openjdk',
    tagPattern: /^(8|11|17).*?(slim|buster|stretch|bullseye|alpine|$)/i,
    severity: 'CRITICAL',
    cvssScore: 9.1,
    cveId: 'CVE-2023-44487',
    cweIds: ['CWE-1104', 'CWE-250'],
    eolDate: '2022-07-01 (Docker Official Image Deprecated)',
    recommendedTag: 'eclipse-temurin:21.0.5_11-jre-alpine',
    title: 'Deprecated Official OpenJDK Base Image — No Upstream Security Patches',
    rationale:
      'Docker Hub deprecated the official openjdk repository. Debian slim layers inherit unpatched glibc, OpenSSL, and HTTP/2 vulnerabilities. Migrate immediately to Eclipse Temurin or Distroless.',
  },
  {
    imagePrefix: 'python',
    tagPattern: /^(3\.6|3\.7|3\.8|3\.9)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 7.8,
    cveId: 'CVE-2024-21626',
    cweIds: ['CWE-1104'],
    eolDate: '2024-10-07',
    recommendedTag: 'python:3.12.7-slim-bookworm',
    title: 'End-of-Life Python Base Image Tag',
    rationale:
      'Python 3.8 and earlier no longer receive upstream security fixes. Upgrade to Python 3.12+ slim-bookworm or distroless.',
  },
  {
    imagePrefix: 'alpine',
    tagPattern: /^(3\.1[0-7]|latest)$/i,
    severity: 'MEDIUM',
    cvssScore: 6.5,
    cveId: 'CVE-2024-3094',
    cweIds: ['CWE-1104', 'CWE-16'],
    eolDate: '2024-11-22',
    recommendedTag: 'alpine:3.20.3',
    title: 'Outdated or Unpinned Alpine Linux Base Image Tag',
    rationale:
      'Alpine <= 3.17 is End-of-Life and unpinned :latest tags break reproducible builds. Pin to alpine:3.20.3 with digest.',
  },
  {
    imagePrefix: 'ubuntu',
    tagPattern: /^(18\.04|20\.04|bionic|focal|latest)$/i,
    severity: 'MEDIUM',
    cvssScore: 6.8,
    cveId: 'CVE-2023-38545',
    cweIds: ['CWE-1104'],
    eolDate: '2023-05-31',
    recommendedTag: 'ubuntu:24.04',
    title: 'Legacy or Unpinned Ubuntu Container Base Image',
    rationale:
      'Legacy Ubuntu LTS tags without ESM subscriptions accumulate OS package CVEs. Upgrade to ubuntu:24.04 or Chiseled Ubuntu.',
  },
  {
    imagePrefix: 'debian',
    tagPattern: /^(9|10|11|stretch|buster|bullseye|latest)(-slim)?$/i,
    severity: 'HIGH',
    cvssScore: 7.4,
    cveId: 'CVE-2024-6387',
    cweIds: ['CWE-1104'],
    eolDate: '2024-06-30',
    recommendedTag: 'debian:12.8-slim',
    title: 'End-of-Life or Legacy Debian Container Base Image',
    rationale:
      'Debian Buster/Bullseye standard support has ended; upgrade to Debian 12 (Bookworm) slim or distroless.',
  },
  {
    imagePrefix: 'golang',
    tagPattern: /^(1\.1[6-9]|1\.20|1\.21)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 7.5,
    cveId: 'CVE-2024-24790',
    cweIds: ['CWE-1104', 'CWE-20'],
    eolDate: '2024-08-13',
    recommendedTag: 'golang:1.23.4-alpine3.20',
    title: 'End-of-Life Go Toolchain Base Image',
    rationale:
      'Go 1.21 and earlier no longer receive stdlib security patches (net/http, crypto/tls, net/netip). Upgrade to Go 1.23+ multi-stage build with distroless/static runtime.',
  },
  {
    imagePrefix: 'aspnet',
    tagPattern: /^(3\.1|5\.0|6\.0|7\.0)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 7.8,
    cveId: 'CVE-2024-38095',
    cweIds: ['CWE-1104'],
    eolDate: '2024-11-12',
    recommendedTag: 'mcr.microsoft.com/dotnet/aspnet:8.0-noble-chiseled',
    title: 'End-of-Life .NET ASP.NET Runtime Base Image',
    rationale:
      '.NET 6.0 and 7.0 reached End-of-Life in 2024. Migrate to .NET 8.0 LTS chiseled runtime images.',
  },
  {
    imagePrefix: 'postgres',
    tagPattern: /^(10|11|12|13)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 8.1,
    cveId: 'CVE-2024-10979',
    cweIds: ['CWE-1104'],
    eolDate: '2024-11-14',
    recommendedTag: 'postgres:16.6-alpine3.20',
    title: 'End-of-Life or Near-EOL PostgreSQL Base Image',
    rationale:
      'PostgreSQL 12 and earlier are EOL without upstream security patches. Upgrade to PostgreSQL 16+ pinned tags.',
  },
  {
    imagePrefix: 'redis',
    tagPattern: /^(5|6\.0|6\.2)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 7.5,
    cveId: 'CVE-2024-31449',
    cweIds: ['CWE-1104', 'CWE-787'],
    eolDate: '2024-04-30',
    recommendedTag: 'redis:7.4.1-alpine3.20',
    title: 'Legacy Redis Base Image with Unpatched Lua/Memory CVEs',
    rationale:
      'Older Redis 5/6 images expose known Lua stack overflow and ACL bypass vulnerabilities. Upgrade to Redis 7.4+ or Valkey 8.',
  },
  {
    imagePrefix: 'nginx',
    tagPattern: /^(1\.1[89]|1\.2[0-3]|latest)(-alpine)?$/i,
    severity: 'HIGH',
    cvssScore: 7.5,
    cveId: 'CVE-2024-7347',
    cweIds: ['CWE-1104', 'CWE-125'],
    eolDate: '2024-05-29',
    recommendedTag: 'nginx:1.27.3-alpine3.20-slim',
    title: 'Outdated or Unpinned NGINX Container Base Image',
    rationale:
      'Legacy NGINX <= 1.23 tags contain HTTP/2 and mp4 module vulnerabilities. Pin to nginx:1.27+ alpine-slim and run non-root.',
  },
  {
    imagePrefix: 'ruby',
    tagPattern: /^(2\.7|3\.0|3\.1)(\.|-|$)/i,
    severity: 'HIGH',
    cvssScore: 7.5,
    cveId: 'CVE-2024-27280',
    cweIds: ['CWE-1104'],
    eolDate: '2024-04-23',
    recommendedTag: 'ruby:3.3.6-slim-bookworm',
    title: 'End-of-Life Ruby Container Base Image',
    rationale:
      'Ruby 3.0 and earlier are End-of-Life (3.1 reaches EOL in March 2025). Upgrade to Ruby 3.3+ slim-bookworm.',
  },
];
