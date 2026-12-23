/** Minimal, allocation-bounded XML helpers used by the XML-based parsers. */
import { MAX_PARSED_PACKAGES } from '@/src/lib/parsers/shared';

export function extractXmlTagBlocks(xml: string, tagName: string): string[] {
  const blocks: string[] = [];
  const lower = xml.toLowerCase();
  const openTag = `<${tagName.toLowerCase()}>`;
  const closeTag = `</${tagName.toLowerCase()}>`;
  let cursor = 0;
  while (cursor < lower.length && blocks.length < MAX_PARSED_PACKAGES) {
    const start = lower.indexOf(openTag, cursor);
    if (start === -1) break;
    const bodyStart = start + openTag.length;
    const end = lower.indexOf(closeTag, bodyStart);
    if (end === -1) break;
    blocks.push(xml.slice(bodyStart, end));
    cursor = end + closeTag.length;
  }
  return blocks;
}

export function extractSimpleXmlValue(block: string, tagName: string): string | undefined {
  const values = extractXmlTagBlocks(block, tagName);
  if (values.length === 0) return undefined;
  const val = values[0].trim();
  return val.includes('<') ? undefined : val;
}

// Helper for bounded, linear-time XML tag extraction with strict tag-boundary matching
export function findXmlOpenTag(xml: string, tagName: string, fromIndex = 0): number {
  const token = `<${tagName}`;
  let pos = fromIndex;
  while (pos < xml.length) {
    const idx = xml.indexOf(token, pos);
    if (idx === -1) return -1;
    const nextCh = xml[idx + token.length];
    if (
      nextCh === '>' ||
      nextCh === ' ' ||
      nextCh === '\t' ||
      nextCh === '\n' ||
      nextCh === '\r' ||
      nextCh === '/'
    ) {
      return idx;
    }
    pos = idx + token.length;
  }
  return -1;
}

export function extractXmlTagText(block: string, tagName: string): string {
  const closeToken = `</${tagName}>`;
  const start = findXmlOpenTag(block, tagName, 0);
  if (start === -1) return '';
  const gt = block.indexOf('>', start + tagName.length + 1);
  if (gt === -1) return '';
  const end = block.indexOf(closeToken, gt + 1);
  if (end === -1) return '';
  return block.slice(gt + 1, end).trim();
}

export function extractXmlAttr(tag: string, attrName: string): string {
  const rx = new RegExp(`\\b${attrName}\\s*=\\s*["']([^"']+)["']`, 'i');
  const m = tag.match(rx);
  return m ? m[1].trim() : '';
}
