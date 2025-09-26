import {
  LlmClassificationInput,
  LlmClassificationResult,
  type DocumentCategory,
} from "../file-processor/universal-file-intake-agent";

export type PiiContextCategory = DocumentCategory;

export interface PiiScrubberInput {
  text?: string;
  structuredData?: Record<string, unknown>[];
  preserveFields?: string[];
  preservePatterns?: RegExp[];
  contextCategory?: PiiContextCategory;
}

export interface RedactionLog {
  type:
    | "email"
    | "phone"
    | "ssn"
    | "financial"
    | "ip"
    | "credential"
    | "genericId"
    | "name"
    | "custom";
  original: string;
  replacement: string;
  location: "text" | { row: number; field: string };
}

export interface PiiScrubberOutput {
  scrubbedText?: string;
  scrubbedStructuredData?: Record<string, unknown>[];
  redactions: RedactionLog[];
  hadFallback?: boolean;
  fallbackNotes?: string[];
}

export interface NameAssessment {
  name: string;
  is_person: boolean;
  confidence?: number;
}

export interface NameBatchResult {
  assessments?: NameAssessment[];
}

interface FallbackState {
  text: string;
  usedFallback: boolean;
  notes: string[];
}

interface ScrubberOptions {
  llmClassifier?: (
    input: LlmClassificationInput
  ) => Promise<(LlmClassificationResult & NameBatchResult) | undefined>;
  llmConfidenceThreshold?: number;
  enableNameRedaction?: boolean;
  technicalTermWhitelist?: string[];
}

const DEFAULT_LLM_THRESHOLD = 0.7;

const PATTERNS: Record<string, RegExp> = {
  email: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  phone:
    /(?:\+\d{1,3}[ \-.]?)?(?:\(\d{2,4}\)[ \-.]?|\d{2,4}[ \-.]?)(?:\d{2,4}[ \-.]?){2,3}\d{2,4}/g,
  ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
  financial: /\b(?:\d[ -]?){13,16}\b/g,
  ip: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
  ipv6: /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b/g,
  mac: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
  genericId: /\b[A-Z]{2,}-\d{2,}\b/g,
};

const NAME_PATTERN =
  /\b([A-Z][a-z]{2,}\s+[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,})?)\b/g;

const DEFAULT_TECHNICAL_TERMS = [
  "rockwell",
  "rockwell automation",
  "siemens",
  "schneider",
  "interviewer",
  "interviewee",
  "operator",
  "engineer",
  "analyst",
  "control room",
  "control system",
  "firewall rules",
  "incident response",
  "mitre",
  "cisa",
];

export class SecurePiiScrubber {
  private readonly llmClassifier?: ScrubberOptions["llmClassifier"];
  private readonly llmConfidenceThreshold: number;
  private readonly enableNameRedaction: boolean;
  private readonly technicalTerms: Set<string>;

  constructor(options: ScrubberOptions = {}) {
    this.llmClassifier = options.llmClassifier;
    this.llmConfidenceThreshold =
      options.llmConfidenceThreshold ?? DEFAULT_LLM_THRESHOLD;
    this.enableNameRedaction = options.enableNameRedaction ?? false;
    this.technicalTerms = new Set(
      [
        ...DEFAULT_TECHNICAL_TERMS,
        ...(options.technicalTermWhitelist ?? []),
      ].map((term) => term.toLowerCase())
    );
  }

  async scrub(input: PiiScrubberInput): Promise<PiiScrubberOutput> {
    const redactions: RedactionLog[] = [];

    const textResult = input.text
      ? await this.scrubText(input.text, redactions, input.contextCategory)
      : undefined;

    const structuredResult = input.structuredData
      ? this.scrubStructuredData(
          input.structuredData,
          redactions,
          input.contextCategory,
          {
            preserveFields: input.preserveFields,
            preservePatterns: input.preservePatterns,
          }
        )
      : undefined;

    return {
      scrubbedText: textResult?.text,
      scrubbedStructuredData: structuredResult,
      redactions,
      hadFallback: textResult?.usedFallback,
      fallbackNotes: textResult?.notes.length ? textResult.notes : undefined,
    };
  }

  private async scrubText(
    text: string,
    redactions: RedactionLog[],
    contextCategory: PiiContextCategory | undefined
  ): Promise<FallbackState> {
    const notes: string[] = [];
    let usedFallback = false;
    let working = text;

    const skipIp =
      contextCategory === "assets" ? new Set(["ip", "ipv6"]) : undefined;

    for (const [patternName, regex] of Object.entries(PATTERNS)) {
      if (skipIp?.has(patternName)) continue;

      const redactionType = this.mapPatternToRedactionType(patternName);
      working = working.replace(regex, (match) => {
        const replacement = this.makeReplacement(redactionType, match);
        redactions.push({
          type: redactionType,
          original: match,
          replacement,
          location: "text",
        });
        return replacement;
      });
    }

    if (this.enableNameRedaction) {
      const nameResult = await this.maybeRedactNames(
        working,
        redactions,
        contextCategory
      );
      working = nameResult.text;
      usedFallback = nameResult.usedFallback;
      notes.push(...nameResult.notes);
    }

    return { text: working, usedFallback, notes };
  }

  private scrubStructuredData(
    rows: Record<string, unknown>[],
    redactions: RedactionLog[],
    contextCategory: PiiContextCategory | undefined,
    options: {
      preserveFields?: string[];
      preservePatterns?: RegExp[];
    }
  ) {
    const preserveFieldsSet = new Set(
      options.preserveFields?.map((field) => field.toLowerCase()) ?? []
    );
    const skipIp =
      contextCategory === "assets" ? new Set(["ip", "ipv6"]) : undefined;

    return rows.map((row, rowIndex) => {
      const cloned: Record<string, unknown> = { ...row };

      for (const [key, value] of Object.entries(cloned)) {
        if (value === null || value === undefined) continue;

        const lowerKey = key.toLowerCase();
        const shouldPreserve =
          preserveFieldsSet.has(lowerKey) ||
          options.preservePatterns?.some((pattern) => pattern.test(lowerKey));

        if (shouldPreserve) continue;

        if (typeof value === "string") {
          let working = value;

          for (const [patternName, regex] of Object.entries(PATTERNS)) {
            if (skipIp?.has(patternName)) continue;

            const redactionType = this.mapPatternToRedactionType(patternName);
            working = working.replace(regex, (match) => {
              const replacement = this.makeReplacement(redactionType, match);
              redactions.push({
                type: redactionType,
                original: match,
                replacement,
                location: { row: rowIndex, field: key },
              });
              return replacement;
            });
          }

          cloned[key] = working;
        }
      }

      return cloned;
    });
  }

  private mapPatternToRedactionType(patternName: string): RedactionLog["type"] {
    switch (patternName) {
      case "email":
      case "phone":
      case "ssn":
      case "financial":
      case "genericId":
      case "ip":
        return patternName;
      case "ipv6":
        return "ip";
      case "mac":
        return "credential";
      default:
        return "custom";
    }
  }

  private makeReplacement(type: RedactionLog["type"], original: string) {
    return `[REDACTED_${type.toUpperCase()}]`;
  }

  private async maybeRedactNames(
    text: string,
    redactions: RedactionLog[],
    contextCategory: PiiContextCategory | undefined
  ): Promise<FallbackState> {
    const notes: string[] = [];
    let usedFallback = false;
    let working = text;

    const matches = [...working.matchAll(NAME_PATTERN)];
    if (!matches.length) {
      return { text: working, usedFallback, notes };
    }

    const candidates = new Set<string>();
    for (const match of matches) {
      const candidate = match[0].trim();
      if (!candidate) continue;
      if (this.shouldSkipNameCandidate(candidate)) continue;
      candidates.add(candidate);
    }

    if (!candidates.size) {
      return { text: working, usedFallback, notes };
    }

    if (!this.llmClassifier) {
      for (const name of candidates) {
        working = this.redactName(working, name, redactions);
      }
      return { text: working, usedFallback, notes };
    }

    const formattedCandidates = [...candidates]
      .map((name) => `- ${name}`)
      .join("\n");

    try {
      const candidateList = [...candidates];
      const requestPayload = JSON.stringify({ candidates: candidateList });

      const result = await this.llmClassifier({
        originalName: "pii-name-batch",
        mimeType: "application/json",
        textPreview: requestPayload,
      } as LlmClassificationInput);

      const assessments = (result as NameBatchResult)?.assessments?.filter(
        (entry): entry is NameAssessment =>
          typeof entry?.name === "string" &&
          typeof entry?.is_person === "boolean"
      );

      if (!assessments?.length) {
        usedFallback = true;
        notes.push(
          "Name disambiguation fallback returned no usable data; left names unredacted."
        );
        return { text: working, usedFallback, notes };
      }

      const decisionMap = new Map<string, NameAssessment>();
      assessments.forEach((assessment) => {
        decisionMap.set(this.normalizeCandidate(assessment.name), assessment);
      });

      const redactedNames = new Set<string>();
      for (const match of matches) {
        const candidate = match[0].trim();
        const normalized = this.normalizeCandidate(candidate);
        if (redactedNames.has(normalized)) continue;

        const decision = decisionMap.get(normalized);
        if (!decision?.is_person) continue;
        if (
          decision.confidence !== undefined &&
          decision.confidence < this.llmConfidenceThreshold
        ) {
          continue;
        }

        working = this.redactName(working, candidate, redactions);
        redactedNames.add(normalized);
      }

      usedFallback = true;
      notes.push("Name disambiguation validated via LLM.");
      return { text: working, usedFallback, notes };
    } catch (error) {
      notes.push(
        "Name disambiguation fallback failed; leaving names unredacted."
      );
      return { text: working, usedFallback, notes };
    }
  }

  private shouldSkipNameCandidate(candidate: string) {
    const normalized = this.normalizeCandidate(candidate);
    if (this.technicalTerms.has(normalized)) return true;

    return normalized
      .split(/\s+/)
      .some((token) => this.technicalTerms.has(token));
  }

  private normalizeCandidate(value: string) {
    return value.trim().toLowerCase();
  }

  private redactName(
    text: string,
    name: string,
    redactions: RedactionLog[]
  ): string {
    if (!text.includes(name)) return text;

    const replacement = this.makeReplacement("name", name);
    redactions.push({
      type: "name",
      original: name,
      replacement,
      location: "text",
    });

    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return text.replace(new RegExp(escaped, "g"), replacement);
  }
}
