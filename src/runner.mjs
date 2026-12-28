#!/usr/bin/env node
/**
 * CrossReq for GitHub — Zero-Source-Egress ReqIF 1.2 & Bidirectional Requirements Traceability Gate
 * Publisher: Gilman Apps (https://www.gilmanapps.com | support@gilmanapps.com)
 *
 * Executes 100% locally inside the customer's GitHub Actions runner with zero
 * external npm dependencies and zero outbound network calls.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const VENDOR_BRAND = Object.freeze({
  name: 'Gilman Apps',
  website: 'https://www.gilmanapps.com',
  supportEmail: 'support@gilmanapps.com'
});

const IGNORED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  'crossreq-reports',
  'crossfinops-reports',
  'crosssbom-reports',
  'crosssign-audit'
]);

const SOURCE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx',
  '.py', '.go', '.rs', '.java', '.kt', '.kts',
  '.c', '.cc', '.cpp', '.cxx', '.h', '.hpp',
  '.cs', '.rb', '.php', '.swift', '.scala', '.sql', '.sh'
]);

const DEFAULT_TEST_PATTERNS = [
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  '.test.',
  '.spec.',
  '_test.'
];

const RESERVED_REQIF_TOKENS = new Set([
  'REQ-IF',
  'REQ-IF-HEADER',
  'REQ-IF-CONTENT',
  'REQ-IF-TOOL-EXTENSION',
  'SPEC-OBJECT',
  'SPEC-OBJECTS',
  'SPEC-OBJECT-TYPE',
  'SPEC-OBJECT-REF',
  'SPEC-RELATION',
  'SPEC-RELATIONS',
  'SPEC-RELATION-TYPE',
  'SPEC-RELATION-REF',
  'SPEC-HIERARCHY',
  'SPEC-TYPES',
  'SPEC-TYPE'
]);

const NON_JIRA_PREFIXES = new Set([
  'REQ', 'SPEC', 'ISO', 'IEC', 'DO', 'CFR', 'NIST', 'SOC', 'RFC',
  'UTF', 'SHA', 'AES', 'RSA', 'TLS', 'SSL', 'HTTP', 'HTTPS', 'HTML',
  'XML', 'SPDX', 'SARIF', 'CVE', 'CWE', 'CVSS', 'ASIL', 'DAL', 'SIL',
  'IEEE', 'HIPAA', 'GDPR', 'CCPA', 'OWASP', 'MITRE', 'FIPS', 'PCI',
  'GILMAN', 'FIN', 'ASCII', 'BASE', 'UUID', 'GUID', 'ECMA', 'POSIX'
]);

const SAFETY_CRITICAL_VALUE_RE =
  /\b(?:ASIL[-_\s]?[A-D]|DAL[-_\s]?[A-C]|SIL[-_\s]?[1-4]|CLASS[-_\s]?[BC]|SAFETY[-_\s]?CRITICAL|CRITICAL|HIGH|P0|S0|S1)\b/i;

const NON_CRITICAL_OVERRIDE_RE = /\b(?:QM|CLASS[-_\s]?A|DAL[-_\s]?[DE]|LOW|MINOR|INFO|INFORMATIONAL)\b/i;

/**
 * Neutralizes CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) including
 * leading-whitespace bypasses, and applies strict RFC-4180 escaping.
 */
export function neutralizeCsvCell(value) {
  if (value === null || value === undefined) {
    return '';
  }
  let text = String(value);
  if (/^[\t\r=+\-@]/.test(text) || /^\s+[=+\-@]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function toSafeCsv(headers, rows) {
  const safeHeaderLine = headers.map((h) => neutralizeCsvCell(h)).join(',');
  const safeRows = (rows ?? []).map((row) => {
    const cells = Array.isArray(row) ? row : headers.map((h) => row?.[h]);
    return cells.map((cell) => neutralizeCsvCell(cell)).join(',');
  });
  return [safeHeaderLine, ...safeRows].join('\r\n');
}

/**
 * Canonical JSON serializer with recursively sorted keys for deterministic SHA-256 hashing.
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function parseTimestampMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw;
  }
  const parsed = Date.parse(String(raw ?? ''));
  return Number.isFinite(parsed) ? parsed : 0;
}

/**
 * Deterministic newest-first comparator using strict `>` (never `>=`) so
 * same-millisecond updates preserve index 0 as the latest entry.
 */
export function compareAuditEntriesNewestFirst(a, b) {
  const aMs = parseTimestampMs(a?.evaluatedAt ?? a?.timestamp ?? a?.recordedAt);
  const bMs = parseTimestampMs(b?.evaluatedAt ?? b?.timestamp ?? b?.recordedAt);
  if (bMs > aMs) return 1;
  if (aMs > bMs) return -1;
  return 0;
}

/**
 * Prepends a new audit entry and sorts newest-first while preserving arrival order
 * on same-millisecond timestamps (strict `>` invariant).
 */
export function mergeAuditHistory(newEntry, previousHistory = [], maxEntries = 50) {
  const prev = Array.isArray(previousHistory) ? previousHistory.filter(Boolean) : [];
  return [newEntry, ...prev]
    .sort(compareAuditEntriesNewestFirst)
    .slice(0, Math.max(1, Number(maxEntries) || 50));
}

function decodeXmlEntities(text) {
  return String(text ?? '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&amp;/g, '&');
}

function stripXmlTags(text) {
  return decodeXmlEntities(String(text ?? '').replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
}

function parseXmlAttributes(attrStr) {
  const attrs = {};
  const attrRe = /([A-Za-z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = attrRe.exec(String(attrStr ?? ''))) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] ?? m[3] ?? '');
  }
  return attrs;
}

function normalizeReqIdentifier(raw) {
  return String(raw ?? '').trim().toUpperCase();
}

function normalizeJiraKey(raw) {
  const trimmed = String(raw ?? '').trim().toUpperCase();
  if (!/^[A-Z]{2,10}-\d+$/.test(trimmed)) return '';
  const prefix = trimmed.split('-')[0];
  if (NON_JIRA_PREFIXES.has(prefix)) return '';
  return trimmed;
}

function inferSafetyCriticality({ safetyCritical, criticality, safetyLevel, priority, standard, title, description }) {
  if (typeof safetyCritical === 'boolean') {
    const label = String(safetyLevel || criticality || (safetyCritical ? 'CRITICAL' : priority || 'MEDIUM')).toUpperCase();
    return { safetyCritical, criticality: label };
  }
  if (typeof safetyCritical === 'string' && safetyCritical.trim() !== '') {
    const lower = safetyCritical.trim().toLowerCase();
    if (lower === 'true' || lower === 'yes' || lower === '1') {
      return {
        safetyCritical: true,
        criticality: String(safetyLevel || criticality || 'CRITICAL').toUpperCase()
      };
    }
    if (lower === 'false' || lower === 'no' || lower === '0') {
      return {
        safetyCritical: false,
        criticality: String(safetyLevel || criticality || priority || 'MEDIUM').toUpperCase()
      };
    }
  }

  const explicitLevel = String(safetyLevel || criticality || priority || '').trim();
  if (explicitLevel) {
    if (SAFETY_CRITICAL_VALUE_RE.test(explicitLevel) && !NON_CRITICAL_OVERRIDE_RE.test(explicitLevel)) {
      return { safetyCritical: true, criticality: explicitLevel.toUpperCase() };
    }
    if (NON_CRITICAL_OVERRIDE_RE.test(explicitLevel)) {
      return { safetyCritical: false, criticality: explicitLevel.toUpperCase() };
    }
  }

  const combinedText = `${explicitLevel} ${standard || ''} ${title || ''} ${description || ''}`;
  const safetyRatingMatch = combinedText.match(/\b(ASIL[-_\s]?[A-D]|DAL[-_\s]?[A-C]|SIL[-_\s]?[1-4]|CLASS[-_\s]?[BC]|SAFETY[-_\s]?CRITICAL)\b/i);
  if (safetyRatingMatch) {
    return {
      safetyCritical: true,
      criticality: safetyRatingMatch[1].toUpperCase().replace(/\s+/g, '-')
    };
  }

  return {
    safetyCritical: false,
    criticality: (explicitLevel || 'MEDIUM').toUpperCase()
  };
}

function normalizeStandardsList(raw, fallbackStandards = []) {
  const list = [];
  const addItems = (val) => {
    if (!val) return;
    if (Array.isArray(val)) {
      for (const item of val) addItems(item);
      return;
    }
    for (const part of String(val).split(/[,;|]/)) {
      const clean = part.trim();
      if (clean && !list.includes(clean)) list.push(clean);
    }
  };
  addItems(raw);
  if (list.length === 0) addItems(fallbackStandards);
  return list;
}

/**
 * Parses OMG ReqIF 1.2 XML (`<SPEC-OBJECT>`, `<SPEC-RELATION>`, safety criticality
 * attributes, enum values, XHTML bodies, and CrossReq Jira ReqIF exports).
 */
export function parseReqIfXml(xmlContent, sourceFile = 'requirements.reqif') {
  const xml = String(xmlContent ?? '');
  const requirements = [];
  const relations = [];

  // 1. Build lookup tables for ENUM-VALUE and ATTRIBUTE-DEFINITION names
  const enumValueMap = new Map();
  const enumRe = /<ENUM-VALUE\b([^>]*?)\/?>/gi;
  let m;
  while ((m = enumRe.exec(xml)) !== null) {
    const attrs = parseXmlAttributes(m[1]);
    if (attrs.IDENTIFIER) {
      enumValueMap.set(attrs.IDENTIFIER, attrs['LONG-NAME'] || attrs.IDENTIFIER);
    }
  }

  const attrDefMap = new Map();
  const attrDefRe = /<ATTRIBUTE-DEFINITION-(?:STRING|XHTML|INTEGER|REAL|BOOLEAN|DATE|ENUMERATION)\b([^>]*?)\/?>/gi;
  while ((m = attrDefRe.exec(xml)) !== null) {
    const attrs = parseXmlAttributes(m[1]);
    if (attrs.IDENTIFIER) {
      attrDefMap.set(attrs.IDENTIFIER, attrs['LONG-NAME'] || attrs.IDENTIFIER);
    }
  }

  const relTypeMap = new Map();
  const relTypeRe = /<SPEC-RELATION-TYPE\b([^>]*?)\/?>/gi;
  while ((m = relTypeRe.exec(xml)) !== null) {
    const attrs = parseXmlAttributes(m[1]);
    if (attrs.IDENTIFIER) {
      relTypeMap.set(attrs.IDENTIFIER, attrs['LONG-NAME'] || attrs.IDENTIFIER);
    }
  }

  // 2. Parse all <SPEC-OBJECT> blocks
  const objectIdToReqId = new Map();
  const specObjRe = /<SPEC-OBJECT\b([^>]*)>([\s\S]*?)<\/SPEC-OBJECT>/gi;
  while ((m = specObjRe.exec(xml)) !== null) {
    const objAttrs = parseXmlAttributes(m[1]);
    const body = m[2];
    const identifier = objAttrs.IDENTIFIER || '';
    const longName = objAttrs['LONG-NAME'] || '';
    const lastChange = objAttrs['LAST-CHANGE'] || '';

    const typeRefMatch = body.match(/<SPEC-OBJECT-TYPE-REF>\s*([^<]+?)\s*<\/SPEC-OBJECT-TYPE-REF>/i);
    const typeRef = typeRefMatch ? decodeXmlEntities(typeRefMatch[1]).trim() : '';

    // Skip folders/sections and external link placeholders
    if (/^(?:type-section|section|folder|heading)$/i.test(typeRef) || /^ext-/i.test(identifier)) {
      if (identifier && longName) {
        objectIdToReqId.set(identifier, longName);
      }
      continue;
    }

    const attributes = {};
    const assignAttr = (defRef, val) => {
      const defName = attrDefMap.get(defRef) || defRef || '';
      const key = defName.toLowerCase();
      if (val !== undefined && val !== null && String(val).trim() !== '') {
        attributes[key] = String(val).trim();
      }
    };

    // ATTRIBUTE-VALUE-STRING / INTEGER / BOOLEAN / REAL / DATE
    const scalarAttrRe =
      /<ATTRIBUTE-VALUE-(?:STRING|INTEGER|BOOLEAN|REAL|DATE)\b([^>]*)>([\s\S]*?)<\/ATTRIBUTE-VALUE-(?:STRING|INTEGER|BOOLEAN|REAL|DATE)>/gi;
    let am;
    while ((am = scalarAttrRe.exec(body)) !== null) {
      const aAttrs = parseXmlAttributes(am[1]);
      const defMatch = am[2].match(/<ATTRIBUTE-DEFINITION-[A-Z]+-REF>\s*([^<]+?)\s*<\/ATTRIBUTE-DEFINITION-[A-Z]+-REF>/i);
      const defRef = defMatch ? decodeXmlEntities(defMatch[1]).trim() : '';
      assignAttr(defRef, aAttrs['THE-VALUE'] ?? '');
    }

    // ATTRIBUTE-VALUE-XHTML
    const xhtmlAttrRe = /<ATTRIBUTE-VALUE-XHTML\b[^>]*>([\s\S]*?)<\/ATTRIBUTE-VALUE-XHTML>/gi;
    while ((am = xhtmlAttrRe.exec(body)) !== null) {
      const inner = am[1];
      const defMatch = inner.match(/<ATTRIBUTE-DEFINITION-XHTML-REF>\s*([^<]+?)\s*<\/ATTRIBUTE-DEFINITION-XHTML-REF>/i);
      const valMatch = inner.match(/<THE-VALUE[^>]*>([\s\S]*?)<\/THE-VALUE>/i);
      const defRef = defMatch ? decodeXmlEntities(defMatch[1]).trim() : '';
      const valText = valMatch ? stripXmlTags(valMatch[1]) : '';
      assignAttr(defRef, valText);
    }

    // ATTRIBUTE-VALUE-ENUMERATION
    const enumAttrRe = /<ATTRIBUTE-VALUE-ENUMERATION\b[^>]*>([\s\S]*?)<\/ATTRIBUTE-VALUE-ENUMERATION>/gi;
    while ((am = enumAttrRe.exec(body)) !== null) {
      const inner = am[1];
      const defMatch = inner.match(/<ATTRIBUTE-DEFINITION-ENUMERATION-REF>\s*([^<]+?)\s*<\/ATTRIBUTE-DEFINITION-ENUMERATION-REF>/i);
      const defRef = defMatch ? decodeXmlEntities(defMatch[1]).trim() : '';
      const enumValues = [];
      const refRe = /<ENUM-VALUE-REF>\s*([^<]+?)\s*<\/ENUM-VALUE-REF>/gi;
      let em;
      while ((em = refRe.exec(inner)) !== null) {
        const refId = decodeXmlEntities(em[1]).trim();
        enumValues.push(enumValueMap.get(refId) || refId);
      }
      if (enumValues.length > 0) {
        assignAttr(defRef, enumValues.join(', '));
      }
    }

    const pickAttr = (matchers) => {
      for (const [k, v] of Object.entries(attributes)) {
        if (matchers.some((rx) => rx.test(k))) return v;
      }
      return '';
    };

    const rawId =
      pickAttr([/req[-_]?id/, /foreignid/, /identifier/, /^id$/]) ||
      longName ||
      identifier;
    const reqId = normalizeReqIdentifier(rawId);
    if (!reqId) continue;

    if (identifier) {
      objectIdToReqId.set(identifier, reqId);
    }

    const title =
      pickAttr([/summary/, /title/, /reqif\.name/, /^name$/]) ||
      longName ||
      reqId;
    const description = pickAttr([/description/, /reqif\.text/, /text/, /rationale/]);
    const status = pickAttr([/status/, /state/]) || 'Approved';
    const rawCriticality = pickAttr([/safety[-_]?level/, /criticality/, /\basil\b/, /\bdal\b/, /\bsil\b/, /iec.?62304/, /severity/]);
    const rawPriority = pickAttr([/priority/]);
    const rawSafetyBool = pickAttr([/safety[-_]?critical/]);
    const rawStandard = pickAttr([/standard/, /compliance/, /regulation/, /framework/]);
    const rawJira = pickAttr([/jira/, /issue[-_]?key/]);

    const jiraKeys = [];
    for (const tok of String(rawJira).split(/[\s,;|]+/)) {
      const k = normalizeJiraKey(tok);
      if (k && !jiraKeys.includes(k)) jiraKeys.push(k);
    }

    const safety = inferSafetyCriticality({
      safetyCritical: rawSafetyBool || undefined,
      criticality: rawCriticality,
      priority: rawPriority,
      standard: rawStandard,
      title,
      description
    });

    requirements.push({
      id: reqId,
      reqifObjectId: identifier || reqId,
      title,
      description,
      status,
      criticality: safety.criticality,
      safetyCritical: safety.safetyCritical,
      standards: normalizeStandardsList(rawStandard),
      jiraKeys,
      sourceFile,
      format: 'reqif-1.2',
      lastChange: lastChange || null
    });
  }

  // 3. Parse all <SPEC-RELATION> blocks
  const relRe = /<SPEC-RELATION\b([^>]*)>([\s\S]*?)<\/SPEC-RELATION>/gi;
  while ((m = relRe.exec(xml)) !== null) {
    const relAttrs = parseXmlAttributes(m[1]);
    const body = m[2];
    const sourceMatch = body.match(/<SOURCE>[\s\S]*?<SPEC-OBJECT-REF>\s*([^<]+?)\s*<\/SPEC-OBJECT-REF>[\s\S]*?<\/SOURCE>/i);
    const targetMatch = body.match(/<TARGET>[\s\S]*?<SPEC-OBJECT-REF>\s*([^<]+?)\s*<\/SPEC-OBJECT-REF>[\s\S]*?<\/TARGET>/i);
    const typeMatch = body.match(/<SPEC-RELATION-TYPE-REF>\s*([^<]+?)\s*<\/SPEC-RELATION-TYPE-REF>/i);

    if (!sourceMatch || !targetMatch) continue;
    const rawSource = decodeXmlEntities(sourceMatch[1]).trim();
    const rawTarget = decodeXmlEntities(targetMatch[1]).trim();
    const rawType = typeMatch ? decodeXmlEntities(typeMatch[1]).trim() : 'RELATES_TO';

    relations.push({
      id: relAttrs.IDENTIFIER || `rel-${relations.length + 1}`,
      sourceObjectId: rawSource,
      targetObjectId: rawTarget,
      source: objectIdToReqId.get(rawSource) || rawSource,
      target: objectIdToReqId.get(rawTarget) || rawTarget,
      type: relTypeMap.get(rawType) || rawType,
      sourceFile
    });
  }

  return { requirements, relations };
}

function unquoteYamlScalar(raw) {
  const s = String(raw ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1).replace(/\\"/g, '"').replace(/\\'/g, "'");
  }
  return s;
}

function stripYamlInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line;
}

function parseYamlValue(raw) {
  const trimmed = String(raw ?? '').trim();
  if (trimmed === '' || trimmed === 'null' || trimmed === '~') return null;
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map((item) => unquoteYamlScalar(item)).filter((v) => v !== '');
  }
  return unquoteYamlScalar(trimmed);
}

/**
 * Pure zero-dependency YAML parser tailored for requirements.yml / requirements.yaml specs.
 */
export function parseRequirementsYaml(yamlContent, sourceFile = 'requirements.yml') {
  const lines = String(yamlContent ?? '').split(/\r?\n/);
  const topMeta = {};
  const rawItems = [];
  let inRequirements = false;
  let currentItem = null;
  let currentListProp = null;

  for (const rawLine of lines) {
    const cleaned = stripYamlInlineComment(rawLine);
    if (!cleaned.trim()) continue;

    const indent = cleaned.length - cleaned.trimStart().length;
    const trimmed = cleaned.trim();

    if (indent === 0) {
      currentListProp = null;
      if (/^requirements\s*:\s*$/.test(trimmed)) {
        inRequirements = true;
        continue;
      }
      if (/^-\s+/.test(trimmed)) {
        inRequirements = true;
      } else {
        inRequirements = false;
        const topMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (topMatch) {
          topMeta[topMatch[1]] = parseYamlValue(topMatch[2]);
        }
        continue;
      }
    }

    if (!inRequirements) continue;

    // New list item in requirements array (e.g. "  - id: REQ-001" or "- id: REQ-001")
    const itemStartMatch = trimmed.match(/^-\s*(.*)$/);
    if (itemStartMatch && (!currentListProp || indent <= 2)) {
      currentListProp = null;
      currentItem = {};
      rawItems.push(currentItem);
      const rest = itemStartMatch[1].trim();
      if (rest) {
        const kv = rest.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (kv) {
          const val = parseYamlValue(kv[2]);
          if (val === null && kv[2].trim() === '') {
            currentItem[kv[1]] = [];
            currentListProp = kv[1];
          } else {
            currentItem[kv[1]] = val;
          }
        }
      }
      continue;
    }

    // Continuation list value under an item property (e.g. "      - ISO 26262")
    if (currentItem && currentListProp && trimmed.startsWith('- ')) {
      const val = parseYamlValue(trimmed.slice(2));
      if (Array.isArray(currentItem[currentListProp]) && val !== null) {
        currentItem[currentListProp].push(val);
      }
      continue;
    }

    // Key-value property inside current requirement object
    if (currentItem) {
      const kv = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (kv) {
        const key = kv[1];
        const rawVal = kv[2].trim();
        if (rawVal === '') {
          currentItem[key] = [];
          currentListProp = key;
        } else {
          currentItem[key] = parseYamlValue(rawVal);
          currentListProp = null;
        }
      }
    }
  }

  return normalizeRequirementRecords(rawItems, {
    sourceFile,
    format: 'yaml',
    defaultStandards: normalizeStandardsList(topMeta.standards ?? topMeta.standard)
  });
}

/**
 * Parses requirements.json (flat arrays, `{ requirements: [...] }`, or CrossReq `{ nodes: [...] }`).
 */
export function parseRequirementsJson(jsonContent, sourceFile = 'requirements.json') {
  const parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
  const defaultStandards = normalizeStandardsList(parsed?.standards ?? parsed?.standard);
  const rawItems = [];

  const collect = (node) => {
    if (!node || typeof node !== 'object') return;
    const isFolder = node.type === 'folder' || node.nodeType === 'folder';
    if (!isFolder && (node.id || node.reqId || node.requirementId || node.key)) {
      rawItems.push(node);
    }
    if (Array.isArray(node.children)) {
      for (const child of node.children) collect(child);
    }
  };

  const roots = Array.isArray(parsed)
    ? parsed
    : parsed?.requirements ?? parsed?.nodes ?? parsed?.items ?? [];
  for (const item of roots) collect(item);

  return normalizeRequirementRecords(rawItems, {
    sourceFile,
    format: 'json',
    defaultStandards
  });
}

function normalizeRequirementRecords(rawItems, { sourceFile, format, defaultStandards = [] }) {
  const requirements = [];
  const relations = [];

  for (const item of rawItems ?? []) {
    if (!item || typeof item !== 'object') continue;
    const rawId = item.id ?? item.reqId ?? item.req_id ?? item.requirementId ?? item.key ?? '';
    const id = normalizeReqIdentifier(rawId);
    if (!id) continue;

    const title = String(item.title ?? item.summary ?? item.name ?? id).trim();
    const description = String(item.description ?? item.text ?? '').trim();
    const status = String(item.status ?? 'Approved').trim();

    const jiraKeys = [];
    const rawJiraSources = [
      item.jiraKey,
      item.jira_key,
      item.issueKey,
      ...(Array.isArray(item.jiraKeys) ? item.jiraKeys : []),
      ...(Array.isArray(item.jira_keys) ? item.jira_keys : [])
    ];
    for (const candidate of rawJiraSources) {
      if (!candidate) continue;
      for (const tok of String(candidate).split(/[\s,;|]+/)) {
        const k = normalizeJiraKey(tok);
        if (k && !jiraKeys.includes(k)) jiraKeys.push(k);
      }
    }

    const safety = inferSafetyCriticality({
      safetyCritical: item.safetyCritical ?? item.safety_critical,
      criticality: item.criticality ?? item.severity,
      safetyLevel: item.safetyLevel ?? item.safety_level ?? item.asil ?? item.dal ?? item.sil ?? item.iec62304Class,
      priority: item.priority,
      standard: Array.isArray(item.standards) ? item.standards.join(',') : item.standard,
      title,
      description
    });

    requirements.push({
      id,
      reqifObjectId: id,
      title,
      description,
      status,
      criticality: safety.criticality,
      safetyCritical: safety.safetyCritical,
      standards: normalizeStandardsList(item.standards ?? item.standard, defaultStandards),
      jiraKeys,
      sourceFile,
      format,
      lastChange: item.lastChange ?? item.last_change ?? null
    });

    if (item.parentId || item.parent_id) {
      relations.push({
        id: `rel-parent-${id}`,
        source: id,
        target: normalizeReqIdentifier(item.parentId ?? item.parent_id),
        type: 'REFINES',
        sourceFile
      });
    }
    const relTargets = item.dependsOn ?? item.depends_on ?? item.satisfies ?? [];
    for (const target of Array.isArray(relTargets) ? relTargets : [relTargets]) {
      if (!target) continue;
      relations.push({
        id: `rel-dep-${id}-${target}`,
        source: id,
        target: normalizeReqIdentifier(target),
        type: 'SATISFIES',
        sourceFile
      });
    }
  }

  return { requirements, relations };
}

export function isTestFilePath(relPath, testPatterns = DEFAULT_TEST_PATTERNS) {
  const normalized = String(relPath ?? '').replace(/\\/g, '/').toLowerCase();
  const base = path.basename(normalized);
  if (/^test_.*\.(?:py|js|mjs|ts)$/i.test(base) || /(?:test|spec)\.(?:java|kt|cs|go|rs|py|js|mjs|cjs|ts|tsx)$/i.test(base)) {
    return true;
  }
  const segments = normalized.split('/');
  for (const rawPattern of testPatterns ?? DEFAULT_TEST_PATTERNS) {
    const p = String(rawPattern ?? '').trim().toLowerCase();
    if (!p) continue;
    if (p.includes('.')) {
      if (normalized.includes(p)) return true;
    } else if (segments.includes(p)) {
      return true;
    }
  }
  return false;
}

function isRequirementsSpecFile(relPath) {
  const lower = path.basename(relPath).toLowerCase();
  if (lower.endsWith('.reqif') || lower.endsWith('.reqif.xml')) return true;
  if (/^requirements(?:\.[a-z0-9_-]+)?\.(?:json|ya?ml)$/i.test(lower)) return true;
  return false;
}

/**
 * Discovers ReqIF 1.2 XML, requirements.json, and requirements.yml/.yaml specs in scanDir.
 */
export function discoverSpecFiles(scanDir, explicitSpecPaths = []) {
  const root = path.resolve(scanDir);
  if (Array.isArray(explicitSpecPaths) && explicitSpecPaths.length > 0) {
    return explicitSpecPaths
      .map((p) => {
        const abs = path.isAbsolute(p) ? p : path.resolve(root, p);
        return { abs, rel: path.relative(root, abs).replace(/\\/g, '/') || path.basename(abs) };
      })
      .filter((entry) => fs.existsSync(entry.abs));
  }

  const found = [];
  const walk = (dir, depth) => {
    if (depth > 6 || !fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        const rel = path.relative(root, full).replace(/\\/g, '/');
        if (isRequirementsSpecFile(rel)) {
          found.push({ abs: full, rel });
        }
      }
    }
  };
  walk(root, 0);
  return found.sort((a, b) => a.rel.localeCompare(b.rel));
}

/**
 * Parses a single spec file (.reqif / .xml / .json / .yml / .yaml).
 */
export function parseSpecContent(content, fileName) {
  const lower = String(fileName ?? '').toLowerCase();
  if (lower.endsWith('.reqif') || lower.endsWith('.xml') || /^\s*<\?xml|REQ-IF/i.test(String(content).slice(0, 500))) {
    return parseReqIfXml(content, fileName);
  }
  if (lower.endsWith('.json')) {
    return parseRequirementsJson(content, fileName);
  }
  return parseRequirementsYaml(content, fileName);
}

/**
 * Scans a single source/test file's content line-by-line for `@req`, `REQ-*`,
 * `SPEC-*`, and Jira issue keys (`[A-Z]{2,10}-\d+`).
 */
export function scanFileForReferences(content, relFile, options = {}) {
  const isTest = options.isTest ?? isTestFilePath(relFile, options.testPatterns);
  const role = isTest ? 'test' : 'source';
  const reqReferences = [];
  const jiraReferences = [];

  const lines = String(content ?? '').split(/\r?\n/);

  // Explicit @req / @verifies / @satisfies / @spec / @requirement / @trace annotations
  const annotationRe = /@(req|requirement|spec|trace|satisfies|verifies)\b[\s(:=]*([A-Za-z0-9_.,\-\s/]+)/gi;
  // Standalone REQ-* or SPEC-* identifiers
  const reqTokenRe = /\b((?:REQ|SPEC)-[A-Z0-9][A-Z0-9._-]*\d)\b/g;
  // Jira issue keys ([A-Z]{2,10}-\d+)
  const jiraKeyRe = /\b([A-Z]{2,10}-\d+)\b/g;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const lineText = lines[i];
    const lineReqSeen = new Set();

    // 1. Explicit @req / @verifies annotations
    annotationRe.lastIndex = 0;
    let m;
    while ((m = annotationRe.exec(lineText)) !== null) {
      const tag = `@${m[1].toLowerCase()}`;
      const payload = m[2];
      const tokens = payload.match(/\b[A-Z]{2,10}-[A-Z0-9._-]*\d\b/gi) ?? [];
      for (const rawTok of tokens) {
        const id = rawTok.toUpperCase();
        if (RESERVED_REQIF_TOKENS.has(id)) continue;
        if (!lineReqSeen.has(id)) {
          lineReqSeen.add(id);
          reqReferences.push({
            id,
            file: relFile,
            line: lineNum,
            role,
            annotationType: tag,
            explicitAnnotation: true
          });
        }
      }
    }

    // 2. Direct REQ-* and SPEC-* tokens anywhere in code/comments/tests
    reqTokenRe.lastIndex = 0;
    while ((m = reqTokenRe.exec(lineText)) !== null) {
      const id = m[1].toUpperCase();
      if (RESERVED_REQIF_TOKENS.has(id)) continue;
      if (!lineReqSeen.has(id)) {
        lineReqSeen.add(id);
        reqReferences.push({
          id,
          file: relFile,
          line: lineNum,
          role,
          annotationType: 'token',
          explicitAnnotation: false
        });
      }
    }

    // 3. Jira issue keys ([A-Z]{2,10}-\d+)
    jiraKeyRe.lastIndex = 0;
    const lineJiraSeen = new Set();
    while ((m = jiraKeyRe.exec(lineText)) !== null) {
      const key = normalizeJiraKey(m[1]);
      if (!key || lineJiraSeen.has(key)) continue;
      lineJiraSeen.add(key);
      jiraReferences.push({
        key,
        file: relFile,
        line: lineNum,
        role
      });
    }
  }

  return { file: relFile, role, reqReferences, jiraReferences };
}

/**
 * Walks repository directories locally and extracts all requirement & Jira references.
 */
export function scanRepositoryReferences(scanDir, options = {}) {
  const root = path.resolve(scanDir);
  const {
    sourceDirs = [],
    testPatterns = DEFAULT_TEST_PATTERNS,
    excludeFiles = new Set()
  } = options;

  const excludedRelSet = new Set([...excludeFiles].map((f) => String(f).replace(/\\/g, '/')));
  const dirsToWalk =
    Array.isArray(sourceDirs) && sourceDirs.length > 0
      ? sourceDirs.map((d) => (path.isAbsolute(d) ? d : path.resolve(root, d)))
      : [root];

  const scannedSourceFiles = [];
  const scannedTestFiles = [];
  const allReqRefs = [];
  const allJiraRefs = [];
  const visitedFiles = new Set();

  const walk = (dir, depth) => {
    if (depth > 8 || !fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        const abs = path.resolve(full);
        if (visitedFiles.has(abs)) continue;
        visitedFiles.add(abs);

        const rel = path.relative(root, abs).replace(/\\/g, '/');
        if (excludedRelSet.has(rel) || isRequirementsSpecFile(rel)) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (!SOURCE_EXTENSIONS.has(ext)) continue;

        let stat;
        try {
          stat = fs.statSync(abs);
        } catch {
          continue;
        }
        if (stat.size > 1024 * 1024) continue;

        const content = fs.readFileSync(abs, 'utf8');
        const isTest = isTestFilePath(rel, testPatterns);
        if (isTest) scannedTestFiles.push(rel);
        else scannedSourceFiles.push(rel);

        const res = scanFileForReferences(content, rel, { isTest, testPatterns });
        allReqRefs.push(...res.reqReferences);
        allJiraRefs.push(...res.jiraReferences);
      }
    }
  };

  for (const dir of dirsToWalk) {
    walk(dir, 0);
  }

  return {
    scannedSourceFiles: scannedSourceFiles.sort(),
    scannedTestFiles: scannedTestFiles.sort(),
    reqReferences: allReqRefs,
    jiraReferences: allJiraRefs
  };
}

/**
 * Generates SARIF 2.1.0 output consumable by GitHub Code Scanning.
 */
export function buildCrossReqSarif({ violations, repository = 'unknown/repo' }) {
  const results = (violations ?? []).map((v) => ({
    ruleId: v.ruleId,
    level: v.level === 'warning' ? 'warning' : 'error',
    message: { text: v.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: v.file || 'requirements.reqif' },
          region: { startLine: Math.max(1, Number(v.line) || 1) }
        }
      }
    ],
    properties: {
      code: v.code,
      requirementId: v.requirementId ?? null,
      criticality: v.criticality ?? null,
      repository
    }
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CrossReq for GitHub',
            organization: VENDOR_BRAND.name,
            informationUri: 'https://www.gilmanapps.com/docs/crossreq-github',
            version: '1.0.0',
            rules: [
              {
                id: 'GILMAN-REQ-001',
                name: 'OrphanRequirement',
                shortDescription: { text: 'Requirement has no implementing source code references' },
                defaultConfiguration: { level: 'error' }
              },
              {
                id: 'GILMAN-REQ-002',
                name: 'UntestedSafetyCriticalRequirement',
                shortDescription: { text: 'Safety-critical requirement lacks unit/verification test coverage' },
                defaultConfiguration: { level: 'error' }
              },
              {
                id: 'GILMAN-REQ-003',
                name: 'UntestedRequirement',
                shortDescription: { text: 'Requirement lacks unit/verification test coverage' },
                defaultConfiguration: { level: 'warning' }
              },
              {
                id: 'GILMAN-REQ-004',
                name: 'DanglingCodeReference',
                shortDescription: { text: 'Code or test references an unknown or deleted requirement identifier' },
                defaultConfiguration: { level: 'error' }
              }
            ]
          }
        },
        results
      }
    ]
  };
}

export function buildTraceabilityCsv({ matrix, danglingReferences }) {
  const headers = [
    'record_type',
    'requirement_id',
    'title',
    'criticality',
    'safety_critical',
    'standards',
    'jira_keys',
    'source_files',
    'test_files',
    'coverage_status',
    'spec_file'
  ];

  const rows = [];
  for (const row of matrix ?? []) {
    rows.push([
      'REQUIREMENT',
      row.id,
      row.title,
      row.criticality,
      String(row.safetyCritical),
      row.standards.join('|'),
      row.jiraKeys.join('|'),
      row.sourceFiles.join('|'),
      row.testFiles.join('|'),
      row.coverageStatus,
      row.sourceFile
    ]);
  }

  for (const d of danglingReferences ?? []) {
    rows.push([
      'DANGLING_REFERENCE',
      d.id,
      `Unknown reference (${d.annotationType})`,
      'ERROR',
      'false',
      '',
      '',
      d.role === 'source' ? `${d.file}:${d.line}` : '',
      d.role === 'test' ? `${d.file}:${d.line}` : '',
      'DANGLING_REF',
      d.file
    ]);
  }

  return toSafeCsv(headers, rows);
}

export function renderStepSummary({ report, attestationSha256 }) {
  const s = report.summary;
  const lines = [
    `## CrossReq for GitHub — ReqIF 1.2 & Traceability Gate (${report.verdict})`,
    '',
    `- **Vendor:** ${VENDOR_BRAND.name} (Zero-Source-Egress Runner Execution)`,
    `- **Repository:** \`${report.repository}\`${report.prNumber ? ` · PR #${report.prNumber}` : ''}${report.headSha ? ` · \`${report.headSha.slice(0, 12)}\`` : ''}`,
    `- **Target Standards:** ${report.standards.join(', ')}`,
    `- **Specs Parsed:** ${report.specFiles.length > 0 ? report.specFiles.map((f) => `\`${f}\``).join(', ') : 'Inline / programmatic'}`,
    `- **Traceability Coverage:** \`${s.fullyCoveredCount}/${s.totalRequirements}\` fully covered (**${s.coveragePercent}%**) · Implemented: \`${s.implementedCount}\` · Tested: \`${s.testedCount}\``,
    `- **Violations:** Orphans: \`${s.orphanCount}\` · Untested Safety-Critical: \`${s.untestedSafetyCriticalCount}\` · Dangling Code Refs: \`${s.danglingRefCount}\``,
    `- **Attestation SHA-256:** \`${attestationSha256}\``,
    ''
  ];

  if (report.matrix.length > 0) {
    lines.push(
      '### Bidirectional Traceability Matrix (Requirement ↔ Code ↔ Test)',
      '',
      '| Req ID | Title | Criticality | Jira | Source Files | Test Files | Status |',
      '| :--- | :--- | :---: | :--- | :--- | :--- | :---: |',
      ...report.matrix.map((row) => {
        const jiraCell = row.jiraKeys.length > 0 ? row.jiraKeys.map((k) => `\`${k}\``).join(', ') : '—';
        const srcCell = row.sourceFiles.length > 0 ? row.sourceFiles.map((f) => `\`${f}\``).join(', ') : '—';
        const testCell = row.testFiles.length > 0 ? row.testFiles.map((f) => `\`${f}\``).join(', ') : '—';
        const critBadge = row.safetyCritical ? `**${row.criticality}** (Safety)` : row.criticality;
        return `| \`${row.id}\` | ${row.title.replace(/\|/g, '/')} | ${critBadge} | ${jiraCell} | ${srcCell} | ${testCell} | \`${row.coverageStatus}\` |`;
      }),
      ''
    );
  }

  if (report.violations.length > 0) {
    lines.push(
      '### Blocking & Advisory Traceability Findings',
      '',
      '| Severity | Rule | Code | Location | Detail |',
      '| :---: | :--- | :--- | :--- | :--- |',
      ...report.violations.map(
        (v) =>
          `| **${v.level.toUpperCase()}** | \`${v.ruleId}\` | \`${v.code}\` | \`${v.file}:${v.line}\` | ${v.message.replace(/\|/g, '/')} |`
      ),
      ''
    );
  }

  return lines.join('\n');
}

/**
 * Core deterministic evaluator for CrossReq for GitHub.
 */
export function evaluateCrossReqGate(options = {}) {
  const {
    scanDir = '.',
    specPaths = [],
    sourceDirs = [],
    testPatterns = DEFAULT_TEST_PATTERNS,
    standards = ['ISO 26262', 'IEC 62304', 'DO-178C', 'SOC 2'],
    requireAllImplemented = true,
    requireSafetyCriticalTested = true,
    requireAllTested = false,
    failOnDanglingRefs = true,
    repository = 'unknown/repo',
    prNumber = '',
    headSha = '',
    evaluatedAt = new Date().toISOString(),
    previousAuditHistory = [],
    // Programmatic overrides for unit testing
    specs: providedSpecs = null,
    requirements: providedRequirements = null,
    relations: providedRelations = [],
    sourceScan: providedSourceScan = null
  } = options;

  const parsedRequirements = [];
  const parsedRelations = [...(Array.isArray(providedRelations) ? providedRelations : [])];
  const specFiles = [];

  if (Array.isArray(providedRequirements)) {
    const normalized = normalizeRequirementRecords(providedRequirements, {
      sourceFile: 'inline-spec',
      format: 'inline',
      defaultStandards: standards
    });
    parsedRequirements.push(...normalized.requirements);
    parsedRelations.push(...normalized.relations);
    specFiles.push('inline-spec');
  } else if (Array.isArray(providedSpecs)) {
    for (const sp of providedSpecs) {
      const res = parseSpecContent(sp.content, sp.fileName || 'requirements.reqif');
      parsedRequirements.push(...res.requirements);
      parsedRelations.push(...res.relations);
      specFiles.push(sp.fileName || 'requirements.reqif');
    }
  } else {
    const discoveredSpecs = discoverSpecFiles(scanDir, specPaths);
    for (const sp of discoveredSpecs) {
      const raw = fs.readFileSync(sp.abs, 'utf8');
      const res = parseSpecContent(raw, sp.rel);
      parsedRequirements.push(...res.requirements);
      parsedRelations.push(...res.relations);
      specFiles.push(sp.rel);
    }
  }

  // Deduplicate requirements deterministically by uppercase ID
  const reqMap = new Map();
  const jiraToReqIds = new Map();
  for (const req of parsedRequirements) {
    if (!reqMap.has(req.id)) {
      reqMap.set(req.id, {
        ...req,
        standards: req.standards.length > 0 ? req.standards : [...standards]
      });
    }
    for (const jk of req.jiraKeys ?? []) {
      if (!jiraToReqIds.has(jk)) jiraToReqIds.set(jk, new Set());
      jiraToReqIds.get(jk).add(req.id);
    }
  }

  const scan =
    providedSourceScan ??
    scanRepositoryReferences(scanDir, {
      sourceDirs,
      testPatterns,
      excludeFiles: new Set(specFiles)
    });

  // Build bidirectional mappings:
  //   Forward: requirementId -> sourceRefs, testRefs, jiraRefs, relations
  //   Reverse: file -> requirementIds
  const forwardMap = new Map();
  for (const reqId of reqMap.keys()) {
    forwardMap.set(reqId, {
      sourceRefs: [],
      testRefs: [],
      linkedJiraRefs: []
    });
  }

  const reverseFileMap = new Map();
  const addReverseLink = (file, reqId) => {
    if (!reverseFileMap.has(file)) reverseFileMap.set(file, new Set());
    reverseFileMap.get(file).add(reqId);
  };

  const danglingReferences = [];
  const danglingDedup = new Set();

  for (const ref of scan.reqReferences ?? []) {
    if (reqMap.has(ref.id)) {
      const bucket = forwardMap.get(ref.id);
      if (ref.role === 'test') bucket.testRefs.push(ref);
      else bucket.sourceRefs.push(ref);
      addReverseLink(ref.file, ref.id);
    } else if (jiraToReqIds.has(ref.id)) {
      // Explicit @req JIRA-123 mapping back to requirement(s) carrying that Jira key
      for (const reqId of jiraToReqIds.get(ref.id)) {
        const bucket = forwardMap.get(reqId);
        if (ref.role === 'test') bucket.testRefs.push(ref);
        else bucket.sourceRefs.push(ref);
        bucket.linkedJiraRefs.push({ key: ref.id, file: ref.file, line: ref.line, role: ref.role });
        addReverseLink(ref.file, reqId);
      }
    } else {
      const dedupKey = `${ref.id}:${ref.file}:${ref.line}`;
      if (!danglingDedup.has(dedupKey)) {
        danglingDedup.add(dedupKey);
        danglingReferences.push(ref);
      }
    }
  }

  // Also link bare Jira issue keys in source/test files to requirements that declare those Jira keys
  const discoveredJiraKeys = new Set();
  for (const jref of scan.jiraReferences ?? []) {
    discoveredJiraKeys.add(jref.key);
    if (jiraToReqIds.has(jref.key)) {
      for (const reqId of jiraToReqIds.get(jref.key)) {
        const bucket = forwardMap.get(reqId);
        bucket.linkedJiraRefs.push(jref);
        const targetArr = jref.role === 'test' ? bucket.testRefs : bucket.sourceRefs;
        const alreadySameLine = targetArr.some((r) => r.file === jref.file && r.line === jref.line);
        if (!alreadySameLine) {
          targetArr.push({
            id: jref.key,
            file: jref.file,
            line: jref.line,
            role: jref.role,
            annotationType: 'jira-key',
            explicitAnnotation: false
          });
        }
        addReverseLink(jref.file, reqId);
      }
    }
  }

  // Construct sorted matrix & evaluate violations
  const sortedReqIds = [...reqMap.keys()].sort((a, b) => a.localeCompare(b));
  const matrix = [];
  const violations = [];
  let implementedCount = 0;
  let testedCount = 0;
  let fullyCoveredCount = 0;
  let orphanCount = 0;
  let untestedSafetyCriticalCount = 0;
  let untestedTotalCount = 0;

  for (const reqId of sortedReqIds) {
    const req = reqMap.get(reqId);
    const links = forwardMap.get(reqId);
    const sourceFiles = [...new Set(links.sourceRefs.map((r) => r.file))].sort();
    const testFiles = [...new Set(links.testRefs.map((r) => r.file))].sort();
    const reqRelations = parsedRelations.filter((r) => r.source === reqId || r.target === reqId);

    const hasSource = sourceFiles.length > 0;
    const hasTest = testFiles.length > 0;
    const isOrphan = !hasSource;

    if (hasSource) implementedCount += 1;
    if (hasTest) testedCount += 1;
    if (hasSource && hasTest) fullyCoveredCount += 1;
    if (isOrphan) orphanCount += 1;
    if (!hasTest) untestedTotalCount += 1;

    let coverageStatus = 'ORPHAN';
    if (hasSource && hasTest) coverageStatus = 'FULLY_COVERED';
    else if (hasSource) coverageStatus = 'IMPLEMENTED_UNTESTED';
    else if (hasTest) coverageStatus = 'TESTED_ONLY';

    matrix.push({
      id: req.id,
      title: req.title,
      description: req.description,
      status: req.status,
      criticality: req.criticality,
      safetyCritical: req.safetyCritical,
      standards: req.standards,
      jiraKeys: req.jiraKeys,
      sourceFile: req.sourceFile,
      format: req.format,
      sourceFiles,
      testFiles,
      sourceRefs: links.sourceRefs,
      testRefs: links.testRefs,
      relations: reqRelations,
      coverageStatus
    });

    if (isOrphan) {
      violations.push({
        ruleId: 'GILMAN-REQ-001',
        code: 'ORPHAN_REQUIREMENT',
        level: requireAllImplemented ? 'error' : 'warning',
        blocking: Boolean(requireAllImplemented),
        requirementId: req.id,
        criticality: req.criticality,
        file: req.sourceFile,
        line: 1,
        message: `Orphan requirement ${req.id} ("${req.title}") has zero implementing source references in the repository.`
      });
    }

    if (!hasTest && req.safetyCritical) {
      untestedSafetyCriticalCount += 1;
      violations.push({
        ruleId: 'GILMAN-REQ-002',
        code: 'UNTESTED_SAFETY_CRITICAL_REQUIREMENT',
        level: requireSafetyCriticalTested ? 'error' : 'warning',
        blocking: Boolean(requireSafetyCriticalTested),
        requirementId: req.id,
        criticality: req.criticality,
        file: sourceFiles[0] || req.sourceFile,
        line: links.sourceRefs[0]?.line || 1,
        message: `Safety-critical requirement ${req.id} [${req.criticality}] ("${req.title}") lacks unit or verification test coverage (${req.standards.join(', ')}).`
      });
    } else if (!hasTest) {
      violations.push({
        ruleId: 'GILMAN-REQ-003',
        code: 'UNTESTED_REQUIREMENT',
        level: requireAllTested ? 'error' : 'warning',
        blocking: Boolean(requireAllTested),
        requirementId: req.id,
        criticality: req.criticality,
        file: sourceFiles[0] || req.sourceFile,
        line: links.sourceRefs[0]?.line || 1,
        message: `Requirement ${req.id} ("${req.title}") has no linked unit or verification tests.`
      });
    }
  }

  // Flag dangling code/test references pointing to unknown/deleted requirement IDs
  danglingReferences.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.id.localeCompare(b.id));
  for (const d of danglingReferences) {
    violations.push({
      ruleId: 'GILMAN-REQ-004',
      code: 'DANGLING_CODE_REFERENCE',
      level: failOnDanglingRefs ? 'error' : 'warning',
      blocking: Boolean(failOnDanglingRefs),
      requirementId: d.id,
      criticality: 'HIGH',
      file: d.file,
      line: d.line,
      message: `Dangling requirement reference "${d.id}" (${d.annotationType}) in ${d.file}:${d.line} does not match any requirement in loaded specs.`
    });
  }

  const blockingViolations = violations.filter((v) => v.blocking);
  const passed = blockingViolations.length === 0;
  const totalRequirements = matrix.length;
  const coveragePercent =
    totalRequirements > 0 ? Number(((fullyCoveredCount / totalRequirements) * 100).toFixed(1)) : 100;

  const reverseMatrix = Object.fromEntries(
    [...reverseFileMap.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([file, reqSet]) => [file, [...reqSet].sort()])
  );

  const corePayload = {
    schemaVersion: 'gilman.crossreq.github.v1',
    vendor: VENDOR_BRAND,
    zeroSourceEgress: true,
    verdict: passed ? 'PASS' : 'FAIL',
    repository,
    prNumber: String(prNumber ?? ''),
    headSha: String(headSha ?? ''),
    evaluatedAt,
    standards: [...standards],
    specFiles: [...specFiles].sort(),
    summary: {
      totalRequirements,
      implementedCount,
      testedCount,
      fullyCoveredCount,
      coveragePercent,
      orphanCount,
      untestedSafetyCriticalCount,
      untestedTotalCount,
      danglingRefCount: danglingReferences.length,
      blockingViolationCount: blockingViolations.length,
      totalViolationCount: violations.length,
      scannedSourceFilesCount: scan.scannedSourceFiles.length,
      scannedTestFilesCount: scan.scannedTestFiles.length,
      discoveredJiraKeys: [...discoveredJiraKeys].sort()
    },
    matrix,
    reverseMatrix,
    relations: parsedRelations,
    danglingReferences,
    violations
  };

  const attestationSha256 = sha256Hex(canonicalJson(corePayload));
  const currentHistoryEntry = {
    evaluatedAt,
    headSha: String(headSha ?? ''),
    prNumber: String(prNumber ?? ''),
    verdict: corePayload.verdict,
    coveragePercent,
    blockingViolationCount: blockingViolations.length,
    attestationSha256
  };
  const auditHistory = mergeAuditHistory(currentHistoryEntry, previousAuditHistory);

  const report = {
    ...corePayload,
    attestationSha256,
    auditHistory
  };

  const sarif = buildCrossReqSarif({ violations, repository });
  const csv = buildTraceabilityCsv({ matrix, danglingReferences });
  const summaryMarkdown = renderStepSummary({ report, attestationSha256 });

  return {
    passed,
    attestationSha256,
    report,
    sarif,
    csv,
    summaryMarkdown
  };
}

function parseBooleanInput(raw, fallback) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  return String(raw).trim().toLowerCase() === 'true';
}

function splitCsvInput(raw) {
  return String(raw ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function appendGitHubOutput(outputFile, outputs) {
  if (!outputFile) return;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${String(v ?? '')}`);
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

export function runAction(env = process.env) {
  const getInput = (name, fallback = '') => {
    const key = `INPUT_${name.toUpperCase().replace(/ /g, '_')}`;
    const altKey = `INPUT_${name.toUpperCase().replace(/-/g, '_')}`;
    return env[key] ?? env[altKey] ?? fallback;
  };

  const scanDir = getInput('scan-dir', '.');
  const specPaths = splitCsvInput(getInput('spec-paths', ''));
  const sourceDirs = splitCsvInput(getInput('source-dirs', ''));
  const testPatterns = splitCsvInput(getInput('test-patterns', DEFAULT_TEST_PATTERNS.join(',')));
  const standards = splitCsvInput(getInput('standards', 'ISO 26262,IEC 62304,DO-178C,SOC 2'));
  const repository = getInput('repository') || env.GITHUB_REPOSITORY || 'unknown/repo';
  const prNumber = getInput('pr-number') || '';
  const headSha = getInput('head-sha') || env.GITHUB_SHA || '';

  const auditHistoryPath = getInput('audit-history-path', '');
  let previousAuditHistory = [];
  if (auditHistoryPath && fs.existsSync(auditHistoryPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(auditHistoryPath, 'utf8'));
      previousAuditHistory = Array.isArray(parsed) ? parsed : parsed?.auditHistory ?? [];
    } catch {
      previousAuditHistory = [];
    }
  }

  const result = evaluateCrossReqGate({
    scanDir,
    specPaths,
    sourceDirs,
    testPatterns,
    standards,
    requireAllImplemented: parseBooleanInput(getInput('require-all-implemented'), true),
    requireSafetyCriticalTested: parseBooleanInput(getInput('require-safety-critical-tested'), true),
    requireAllTested: parseBooleanInput(getInput('require-all-tested'), false),
    failOnDanglingRefs: parseBooleanInput(getInput('fail-on-dangling-refs'), true),
    repository,
    prNumber,
    headSha,
    previousAuditHistory
  });

  const outputDir = path.resolve(getInput('output-dir', 'crossreq-reports'));
  fs.mkdirSync(outputDir, { recursive: true });
  const reportPath = path.join(outputDir, 'crossreq-traceability.json');
  const sarifPath = path.join(outputDir, 'crossreq.sarif');
  const csvPath = path.join(outputDir, 'crossreq-matrix.csv');

  fs.writeFileSync(reportPath, `${JSON.stringify(result.report, null, 2)}\n`, 'utf8');
  fs.writeFileSync(sarifPath, `${JSON.stringify(result.sarif, null, 2)}\n`, 'utf8');
  fs.writeFileSync(csvPath, `${result.csv}\r\n`, 'utf8');

  if (auditHistoryPath) {
    fs.mkdirSync(path.dirname(path.resolve(auditHistoryPath)), { recursive: true });
    fs.writeFileSync(
      path.resolve(auditHistoryPath),
      `${JSON.stringify({ schemaVersion: 'gilman.crossreq.history.v1', auditHistory: result.report.auditHistory }, null, 2)}\n`,
      'utf8'
    );
  }

  if (env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${result.summaryMarkdown}\n`, 'utf8');
  }

  const s = result.report.summary;
  appendGitHubOutput(env.GITHUB_OUTPUT, {
    passed: String(result.passed),
    'requirement-count': String(s.totalRequirements),
    'covered-count': String(s.implementedCount),
    'tested-count': String(s.testedCount),
    'coverage-percent': String(s.coveragePercent),
    'orphan-count': String(s.orphanCount),
    'untested-critical-count': String(s.untestedSafetyCriticalCount),
    'dangling-ref-count': String(s.danglingRefCount),
    'violation-count': String(s.blockingViolationCount),
    'attestation-sha256': result.attestationSha256,
    'report-path': reportPath,
    'sarif-path': sarifPath,
    'csv-path': csvPath
  });

  const failOnViolation = parseBooleanInput(getInput('fail-on-violation'), true);
  return {
    ...result,
    reportPath,
    sarifPath,
    csvPath,
    exitCode: !result.passed && failOnViolation ? 1 : 0
  };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const outcome = runAction(process.env);
  const s = outcome.report.summary;
  console.log(
    `[CrossReq for GitHub] verdict=${outcome.report.verdict} reqs=${s.totalRequirements} coverage=${s.coveragePercent}% orphans=${s.orphanCount} untestedCritical=${s.untestedSafetyCriticalCount} dangling=${s.danglingRefCount}`
  );
  process.exit(outcome.exitCode);
}
