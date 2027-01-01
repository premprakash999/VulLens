/**
 * NSA / CISA / NIST Dec 31, 2026 Cryptographic Transition & PQC-Readiness Auditor.
 *
 * Classifies runtime cryptographic dependencies against the accelerated U.S. federal
 * post-quantum transition schedule announced Dec 30–31, 2026:
 *   - Tier 1 (`IMMEDIATE` / `PQC-IMMEDIATE-MITIGATION`): DSA, deprecated finite-field DH/MQV
 *     (e.g., IKE groups 22–24), and elliptic-curve pairing-based cryptography — mitigate immediately.
 *   - Tier 2 (`CURVE_2027` / `PQC-CURVE-2027`): Elliptic curves under 384 bits (P-256, Ed25519,
 *     secp256k1) — deprecated now, disallowed for new signatures & key establishment after
 *     Dec 31, 2027 (Chrome P-256 CA distrust: Mar 15, 2027). Verifying legacy signatures remains allowed.
 */
import type { Ecosystem, ParsedPackage, Severity } from '@/src/types/vulnlens';

export type PqcRiskTier = 'IMMEDIATE' | 'CURVE_2027';

export interface PqcPackageMatch {
  readonly tier: PqcRiskTier;
  readonly advisoryId: 'PQC-IMMEDIATE-MITIGATION' | 'PQC-CURVE-2027';
  readonly severity: Severity;
  readonly cvssScore: number;
  readonly algorithmFamily: string;
  readonly cutoffDate: 'Immediate' | '2027-12-31';
  readonly recommendedReplacement: string;
  readonly matchedRuleId: 'pqc-immediate-deprecated-crypto' | 'pqc-curve-2027-migration';
  readonly plainSummary: string;
}

interface PqcRuleSpec {
  readonly tier: PqcRiskTier;
  readonly algorithmFamily: string;
  readonly recommendedReplacement: string;
  readonly ecosystems: ReadonlySet<Ecosystem>;
  readonly exactNames: ReadonlySet<string>;
}

const IMMEDIATE_SPECS: readonly PqcRuleSpec[] = [
  {
    tier: 'IMMEDIATE',
    algorithmFamily: 'Elliptic-Curve Pairing-Based Cryptography (BLS12-381 / BN254 / PBC)',
    recommendedReplacement: 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures; ML-KEM (FIPS 203) for key establishment',
    ecosystems: new Set<Ecosystem>(['npm', 'PyPI', 'crates.io', 'Go', 'Maven']),
    exactNames: new Set([
      '@noble/bls12-381',
      '@chainsafe/blst',
      '@chainsafe/bls',
      'mcl-wasm',
      'bls-eth-wasm',
      'py-ecc',
      'py_ecc',
      'blspy',
      'blst',
      'bls12_381',
      'ark-bls12-381',
      'ark-bn254',
      'pairing',
      'bn254',
      'bls-signatures',
    ]),
  },
  {
    tier: 'IMMEDIATE',
    algorithmFamily: 'Legacy DSA / Deprecated Finite-Field Diffie-Hellman',
    recommendedReplacement: 'ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) for signing; ML-KEM (FIPS 203) for key exchange',
    ecosystems: new Set<Ecosystem>(['npm', 'PyPI', 'crates.io']),
    // `diffie-hellman` and `create-ecdh` are left out on purpose: they are the Browserify shims for
    // Node's crypto API, pulled in transitively by most bundler stacks, and neither is specific to the
    // deprecated groups (`create-ecdh` is elliptic-curve DH, not finite-field DH).
    exactNames: new Set([
      'dsa.js',
      'dsa',
      'pydh',
    ]),
  },
];

const CURVE_2027_SPECS: readonly PqcRuleSpec[] = [
  {
    tier: 'CURVE_2027',
    algorithmFamily: 'Elliptic Curves Under 384 Bits (P-256 / Ed25519 / secp256k1)',
    recommendedReplacement: 'ML-KEM (FIPS 203) for new key establishment; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for new signatures (keep legacy verification separate)',
    ecosystems: new Set<Ecosystem>(['npm', 'PyPI', 'crates.io', 'Go']),
    // Only libraries limited to sub-384-bit curves. General-purpose EC libraries that also offer
    // P-384/P-521 (`elliptic`, PyPI `ecdsa`) cannot be classified from the package name alone.
    exactNames: new Set([
      '@noble/ed25519',
      '@noble/secp256k1',
      'tweetnacl',
      'ed25519',
      'secp256k1',
      'supercop.js',
      'pynacl',
      'starkbank-ecdsa',
      'ed25519-dalek',
      'x25519-dalek',
      'p256',
      'k256',
    ]),
  },
];

/**
 * True for the PQC-readiness advisories. These are migration notices, not vulnerabilities: their
 * CVSS score is an estimate, so they are kept out of the CVSS / AIVSS gates and AIVSS scoring, and
 * block a release only through the opt-in `blockOnImmediatePqcCrypto` policy rule.
 */
export function isPqcAdvisoryId(id: string | undefined): boolean {
  const upper = (id || '').toUpperCase();
  return upper === 'PQC-IMMEDIATE-MITIGATION' || upper === 'PQC-CURVE-2027';
}

function normalizePackageName(ecosystem: Ecosystem, name: string): string {
  const lower = name.trim().toLowerCase();
  return ecosystem === 'PyPI' ? lower.replace(/[_.]+/g, '-') : lower;
}

/**
 * Classifies a parsed package against the NSA/CISA/NIST Dec 2026 PQC transition schedule.
 * Returns null for dev-only dependencies or unaffected packages.
 */
export function detectPqcPackage(
  pkg: Pick<ParsedPackage, 'ecosystem' | 'name' | 'scope'>
): PqcPackageMatch | null {
  if (pkg.scope === 'dev') return null;
  const normalized = normalizePackageName(pkg.ecosystem, pkg.name);
  const rawLower = pkg.name.trim().toLowerCase();

  for (const spec of IMMEDIATE_SPECS) {
    if (!spec.ecosystems.has(pkg.ecosystem)) continue;
    if (spec.exactNames.has(normalized) || spec.exactNames.has(rawLower)) {
      return {
        tier: 'IMMEDIATE',
        advisoryId: 'PQC-IMMEDIATE-MITIGATION',
        severity: 'HIGH',
        cvssScore: 7.5,
        algorithmFamily: spec.algorithmFamily,
        cutoffDate: 'Immediate',
        recommendedReplacement: spec.recommendedReplacement,
        matchedRuleId: 'pqc-immediate-deprecated-crypto',
        plainSummary:
          `NSA/CISA/NIST (Dec 31, 2026) urge immediate mitigation for ${spec.algorithmFamily}. ` +
          `Migrate to ${spec.recommendedReplacement} or add compensating controls while replacing.`,
      };
    }
  }

  for (const spec of CURVE_2027_SPECS) {
    if (!spec.ecosystems.has(pkg.ecosystem)) continue;
    if (spec.exactNames.has(normalized) || spec.exactNames.has(rawLower)) {
      return {
        tier: 'CURVE_2027',
        advisoryId: 'PQC-CURVE-2027',
        severity: 'MEDIUM',
        cvssScore: 5.3,
        algorithmFamily: spec.algorithmFamily,
        cutoffDate: '2027-12-31',
        recommendedReplacement: spec.recommendedReplacement,
        matchedRuleId: 'pqc-curve-2027-migration',
        plainSummary:
          `NIST (Dec 31, 2026) deprecated curves under 384 bits (P-256, Ed25519) and will disallow them for new signatures & key exchange after Dec 31, 2027 (Chrome P-256 CA distrust: Mar 15, 2027). ` +
          `Separate new signing/key-exchange from legacy verification and plan migration to ${spec.recommendedReplacement}.`,
      };
    }
  }

  return null;
}
