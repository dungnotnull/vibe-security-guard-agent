import crypto from 'crypto';

const SECRET_PATTERNS = [
  /['"`]([A-Za-z0-9+\/=]{32,})['"`]/g,
  /(?:api[_-]?key|apikey|secret|password|token|jwt)\s*[:=]\s*['"`]([^'"`]{8,})['"`]/gi,
  /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH)?\s*PRIVATE\s+KEY-----/g,
];

export interface MaskResult {
  masked: string;
  mapping: Map<string, string>;
}

export function maskSecrets(code: string): MaskResult {
  const mapping = new Map<string, string>();
  let masked = code;
  let counter = 0;

  for (const pattern of SECRET_PATTERNS) {
    masked = masked.replace(pattern, (match) => {
      const hash = crypto.createHash('sha256').update(match).digest('hex').substring(0, 12);
      const placeholder = `MASKED_SECRET_${hash}`;
      mapping.set(placeholder, match);
      counter++;
      return placeholder;
    });
  }

  return { masked, mapping };
}

export function unmaskSecrets(masked: string, mapping: Map<string, string>): string {
  let result = masked;
  for (const [placeholder, original] of mapping.entries()) {
    result = result.replace(new RegExp(placeholder, 'g'), original);
  }
  return result;
}

export function hasSecrets(code: string): boolean {
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.test(code)) return true;
  }
  return false;
}
