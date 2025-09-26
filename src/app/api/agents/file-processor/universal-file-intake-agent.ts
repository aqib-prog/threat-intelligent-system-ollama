import path from "node:path";
import Papa from "papaparse";
import * as XLSX from "xlsx";
import { v4 as uuid } from "uuid";
import {
  ASSET_FIELD_KEYS,
  QUESTIONNAIRE_FIELD_KEYS,
  ASSET_KEYWORDS,
  TRANSCRIPT_KEYWORDS,
  QUESTIONNAIRE_KEYWORDS,
  SECURITY_KEYWORDS,
} from "./keyword-config";

export interface LlmClassificationInput {
  originalName: string;
  mimeType: string;
  textPreview: string;
  structuredData?: unknown;
}

export interface LlmClassificationResult {
  category: DocumentCategory;
  questionnaireSubtype?: "policy" | "assessment" | "other";
  confidence?: number;
  rationale?: string;
}

interface RuleClassification {
  category: DocumentCategory;
  questionnaireSubtype?: "policy" | "assessment" | "other";
  confidence: number;
}

export type DocumentCategory =
  | "assets"
  | "transcripts"
  | "questionnaires"
  | "unknown";

export interface UploadedFile {
  filename: string;
  mimeType?: string;
  encoding?: BufferEncoding | "base64";
  size?: number;
  data: Buffer | ArrayBuffer | Uint8Array | string;
}

export interface ProcessedDocument {
  id: string;
  category: DocumentCategory;
  originalName: string;
  detectedMimeType: string;
  size: number;
  text: string;
  filteredText: string;
  structuredData?: unknown;
  warnings: string[];
  securitySignals: string[];
  questionnaireSubtype?: "policy" | "assessment" | "other";
  metadata?: Record<string, unknown>;
  agentRouting?: {
    targetAgent: 5 | 6;
    dataType:
      | "assetInventory"
      | "securityControls"
      | "interviewData"
      | "questionnaireContext";
  };
}

export interface ExtractedContent {
  assets: ProcessedDocument[];
  transcripts: ProcessedDocument[];
  questionnaires: ProcessedDocument[];
  unknown: ProcessedDocument[];
}

export type ProcessingStatus =
  | "complete"
  | "requires_clarification"
  | "incomplete";

export interface FileIntakeSummary {
  processingStatus: ProcessingStatus;
  filesProcessed: ProcessedDocument[];
  missingFileTypes: DocumentCategory[];
  userQuestions: string[];
  extractedContent: ExtractedContent;
  relevanceFiltered: boolean;
}

export interface UniversalFileIntakeOptions {
  requiredTypes?: DocumentCategory[];
  llmClassifier?: (
    input: LlmClassificationInput
  ) => Promise<LlmClassificationResult | undefined>;
  llmConfidenceThreshold?: number;
}

const DEFAULT_REQUIRED_TYPES: DocumentCategory[] = [
  "assets",
  "transcripts",
  "questionnaires",
];

const EXTENSION_MIME_MAP: Record<string, string> = {
  ".csv": "text/csv",
  ".tsv": "text/tab-separated-values",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".xls": "application/vnd.ms-excel",
  ".json": "application/json",
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".yml": "text/yaml",
  ".yaml": "text/yaml",
  ".log": "text/plain",
};

export class UniversalFileIntakeAgent {
  private readonly requiredTypes: DocumentCategory[];
  private readonly llmClassifier?: UniversalFileIntakeOptions["llmClassifier"];
  private readonly llmConfidenceThreshold: number;

  constructor(options?: UniversalFileIntakeOptions) {
    this.requiredTypes = options?.requiredTypes ?? DEFAULT_REQUIRED_TYPES;
    this.llmClassifier = options?.llmClassifier;
    this.llmConfidenceThreshold =
      options?.llmConfidenceThreshold ?? 0.6;
  }

  async process(files: UploadedFile[]): Promise<FileIntakeSummary> {
    if (!files.length) {
      const missing = [...this.requiredTypes];
      return {
        processingStatus: "requires_clarification",
        filesProcessed: [],
        missingFileTypes: missing,
        userQuestions: this.generateMissingFileQuestions(missing),
        extractedContent: this.emptyExtractedContent(),
        relevanceFiltered: true,
      };
    }

    const processed = await Promise.all(
      files.map((file) => this.processSingleFile(file))
    );

    const grouped = this.groupByCategory(processed);
    const missing = this.computeMissing(grouped);
    const status: ProcessingStatus = missing.length
      ? "requires_clarification"
      : "complete";

    return {
      processingStatus: status,
      filesProcessed: processed,
      missingFileTypes: missing,
      userQuestions: missing.length
        ? this.generateMissingFileQuestions(missing)
        : [],
      extractedContent: grouped,
      relevanceFiltered: true,
    };
  }
  // It takes one uploaded file, analyzes it, extracts its text + metadata, and turns it into a structured object the system can work with.
  private async processSingleFile(
    file: UploadedFile
  ): Promise<ProcessedDocument> {
    const buffer = this.normalizeBuffer(file.data, file.encoding);
    const detectedMimeType = this.detectMimeType(file, buffer);
    const textual = this.extractContent(
      buffer,
      detectedMimeType,
      file.filename
    );

    const ruleClassification = this.classifyWithRules({
      originalName: file.filename,
      mimeType: detectedMimeType,
      text: textual.text,
      structuredData: textual.structuredData,
    });

    let finalCategory = ruleClassification.category;
    let questionnaireSubtype = ruleClassification.questionnaireSubtype;
    let llmMeta: Record<string, unknown> | undefined;

    if (
      this.llmClassifier &&
      (finalCategory === "unknown" ||
        ruleClassification.confidence < this.llmConfidenceThreshold)
    ) {
      const preview = this.buildTextPreview(textual.text);
      llmMeta = this.mergeMetadata(llmMeta, { llmAttempted: true });
      try {
        const llmResult = await this.llmClassifier({
          originalName: file.filename,
          mimeType: detectedMimeType,
          textPreview: preview,
          structuredData: textual.structuredData,
        });

        if (llmResult) {
          const normalizedCategory = this.normalizeCategory(llmResult.category);
          const normalizedSubtype = this.normalizeSubtype(
            llmResult.questionnaireSubtype
          );
          const llmConfidence = this.normalizeConfidence(
            llmResult.confidence
          );

          llmMeta = this.mergeMetadata(llmMeta, {
            ...(llmResult.rationale ? { rationale: llmResult.rationale } : {}),
            llmConfidence,
            suggestedCategory: normalizedCategory ?? llmResult.category,
            suggestedSubtype: normalizedSubtype ?? llmResult.questionnaireSubtype,
          });

          if (
            normalizedCategory &&
            llmConfidence > ruleClassification.confidence &&
            (normalizedCategory !== "unknown" || ruleClassification.confidence === 0)
          ) {
            finalCategory = normalizedCategory;
            if (normalizedSubtype) {
              questionnaireSubtype = normalizedSubtype;
            }
            llmMeta = this.mergeMetadata(llmMeta, { llmUsed: true });
          }
        }
      } catch (error) {
        llmMeta = this.mergeMetadata(llmMeta, {
          llmError: (error as Error).message,
        });
      }
    }

    const filtered = this.filterSecurityText(textual.text, finalCategory);
    const size = file.size ?? buffer.byteLength;

    const agentRouting = this.computeAgentRouting(
      finalCategory,
      questionnaireSubtype
    );

    return {
      id: uuid(),
      category: finalCategory,
      originalName: file.filename,
      detectedMimeType,
      size,
      text: textual.text,
      filteredText: filtered.filteredText,
      structuredData: textual.structuredData,
      warnings: textual.warnings,
      securitySignals: filtered.signals,
      questionnaireSubtype,
      metadata: this.mergeMetadata(
        this.buildMetadata(textual),
        this.mergeMetadata({ ruleConfidence: ruleClassification.confidence }, llmMeta)
      ),
      agentRouting,
    };
  }

  private filterSecurityText(
    text: string,
    category: DocumentCategory
  ): { filteredText: string; signals: string[] } {
    if (!text.trim()) {
      return { filteredText: text, signals: [] };
    }
    if (category === "assets" || category === "questionnaires") {
      return { filteredText: text, signals: [] };
    }

    const lines = text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    const matched: string[] = [];
    const signals = new Set<string>();

    for (const line of lines) {
      for (const keyword of SECURITY_KEYWORDS) {
        if (line.toLowerCase().includes(keyword) && !matched.includes(line)) {
          matched.push(line);
          signals.add(keyword);
        }
      }
    }

    if (!matched.length) {
      const fallback = lines.slice(0, 40).join("\n");
      return { filteredText: fallback, signals: [] };
    }

    return { filteredText: matched.join("\n"), signals: Array.from(signals) };
  }

  private normalizeBuffer(
    data: UploadedFile["data"],
    encoding?: UploadedFile["encoding"]
  ): Buffer {
    if (Buffer.isBuffer(data)) {
      return data;
    }
    if (data instanceof ArrayBuffer) {
      return Buffer.from(data);
    }
    if (ArrayBuffer.isView(data)) {
      return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    }
    if (typeof data === "string") {
      if (encoding === "base64" || this.looksLikeBase64(data)) {
        try {
          return Buffer.from(data, "base64");
        } catch {
          return Buffer.from(data, "utf8");
        }
      }
      return Buffer.from(data, "utf8");
    }
    return Buffer.alloc(0);
  }

  private looksLikeBase64(value: string): boolean {
    return value.length % 4 === 0 && /^[0-9A-Za-z+/=\r\n]+$/.test(value.trim());
  }

  private detectMimeType(file: UploadedFile, buffer: Buffer): string {
    if (file.mimeType && file.mimeType.trim().length) {
      return file.mimeType;
    }
    const ext = path.extname(file.filename || "").toLowerCase();
    if (EXTENSION_MIME_MAP[ext]) {
      return EXTENSION_MIME_MAP[ext];
    }
    if (buffer.length >= 4) {
      const signature = buffer.subarray(0, 4).toString("hex");
      if (signature.startsWith("504b03")) {
        return "application/zip";
      }
      if (signature.startsWith("25504446")) {
        return "application/pdf";
      }
    }
    return "application/octet-stream";
  }

  private extractContent(
    buffer: Buffer,
    mimeType: string,
    filename: string
  ): {
    text: string;
    structuredData?: unknown;
    warnings: string[];
    truncated?: boolean;
    rawRowCount?: number;
  } {
    const warnings: string[] = [];
    const ext = path.extname(filename).toLowerCase();
    const lowerMime = mimeType.toLowerCase();

    const parseAsCsv = () => {
      const csvText = buffer.toString("utf8");
      const result = Papa.parse<Record<string, string>>(csvText, {
        header: true,
        skipEmptyLines: true,
      });
      const rows = Array.isArray(result.data) ? result.data : [];
      const truncated = rows.length > 200;
      const text =
        rows.length > 0
          ? rows.map((row) => Object.values(row).join(" | ")).join("\n")
          : csvText;
      if (result.errors?.length) {
        warnings.push(`CSV parser reported ${result.errors.length} issue(s).`);
      }
      return {
        text,
        structuredData: this.truncateStructuredData(rows, warnings),
        warnings,
        truncated,
        rawRowCount: rows.length,
      };
    };

    const parseAsXlsx = () => {
      try {
        const workbook = XLSX.read(buffer, { type: "buffer" });
        const sheetName = workbook.SheetNames[0];
        const sheet = workbook.Sheets[sheetName];
        const json = XLSX.utils.sheet_to_json<Record<string, unknown>>(sheet, {
          defval: "",
        });
        const truncated = json.length > 200;
        const text = json
          .map((row) =>
            Object.entries(row)
              .map(([key, value]) => `${key}: ${value}`)
              .join(" | ")
          )
          .join("\n");
        return {
          text,
          structuredData: this.truncateStructuredData(json, warnings),
          warnings,
          truncated,
          rawRowCount: json.length,
        };
      } catch (error) {
        warnings.push(
          `Failed to parse spreadsheet: ${(error as Error).message}`
        );
        const fallback = buffer.toString("utf8");
        return { text: fallback, structuredData: undefined, warnings };
      }
    };

    const parseAsJson = () => {
      const jsonText = buffer.toString("utf8");
      try {
        const parsed = JSON.parse(jsonText);
        return {
          text: JSON.stringify(parsed, null, 2),
          structuredData: this.truncateStructuredData(parsed, warnings),
          warnings,
          truncated: Array.isArray(parsed) && parsed.length > 200,
          rawRowCount: Array.isArray(parsed) ? parsed.length : undefined,
        };
      } catch (error) {
        warnings.push(`Invalid JSON: ${(error as Error).message}`);
        return { text: jsonText, structuredData: undefined, warnings };
      }
    };

    if (lowerMime.includes("csv") || ext === ".csv" || ext === ".tsv") {
      return parseAsCsv();
    }
    if (lowerMime.includes("excel") || ext === ".xlsx" || ext === ".xls") {
      return parseAsXlsx();
    }
    if (lowerMime.includes("json") || ext === ".json") {
      return parseAsJson();
    }
    if (
      lowerMime.startsWith("text/") ||
      [".txt", ".md", ".log", ".yml", ".yaml"].includes(ext)
    ) {
      return {
        text: buffer.toString("utf8"),
        structuredData: undefined,
        warnings,
      };
    }

    warnings.push(
      "Unsupported binary format detected. Falling back to UTF-8 interpretation."
    );
    return {
      text: buffer.toString("utf8"),
      structuredData: undefined,
      warnings,
    };
  }
  private truncateStructuredData(data: unknown, warnings: string[]): unknown {
    if (Array.isArray(data) && data.length > 200) {
      warnings.push(
        `Structured data truncated from ${data.length} to 200 entries for downstream processing.`
      );
      return data.slice(0, 200);
    }
    return data;
  }

  private buildMetadata(textual: {
    truncated?: boolean;
    rawRowCount?: number;
  }): Record<string, unknown> | undefined {
    const metadata: Record<string, unknown> = {};
    if (typeof textual.truncated === "boolean") {
      metadata.truncated = textual.truncated;
    }
    if (typeof textual.rawRowCount === "number") {
      metadata.rawRowCount = textual.rawRowCount;
    }
    return Object.keys(metadata).length ? metadata : undefined;
  }

  private mergeMetadata(
    base?: Record<string, unknown>,
    extra?: Record<string, unknown>
  ): Record<string, unknown> | undefined {
    if (!base && !extra) {
      return undefined;
    }
    return { ...(base ?? {}), ...(extra ?? {}) };
  }

  private buildTextPreview(text: string, maxLength = 1500): string {
    const normalized = text.replace(/\s+/g, " ").trim();
    if (normalized.length <= maxLength) {
      return normalized;
    }
    return `${normalized.slice(0, maxLength)}...`;
  }

  private computeAgentRouting(
    category: DocumentCategory,
    questionnaireSubtype?: "policy" | "assessment" | "other"
  ): ProcessedDocument["agentRouting"] {
    if (category === "assets") {
      return { targetAgent: 6, dataType: "assetInventory" };
    }
    if (category === "transcripts") {
      return { targetAgent: 5, dataType: "interviewData" };
    }
    if (category === "questionnaires") {
      if (questionnaireSubtype === "policy") {
        return { targetAgent: 6, dataType: "securityControls" };
      }
      return { targetAgent: 5, dataType: "questionnaireContext" };
    }
    return undefined;
  }

  private classifyWithRules(args: {
    originalName: string;
    mimeType: string;
    text: string;
    structuredData?: unknown;
  }): RuleClassification {
    const scores: Record<DocumentCategory, number> = {
      assets: 0,
      transcripts: 0,
      questionnaires: 0,
      unknown: 0,
    };

    const textLower = (args.text || "").toLowerCase();
    const nameLower = (args.originalName || "").toLowerCase();
    const ext = path.extname(args.originalName || "").toLowerCase();

    const bump = (category: DocumentCategory, amount = 1) => {
      scores[category] += amount;
    };

    if ([".csv", ".xlsx", ".xls", ".tsv"].includes(ext)) {
      bump("assets", 0.5);
    }
    if (nameLower.includes("inventory") || nameLower.includes("asset")) {
      bump("assets", 0.75);
    }
    if (nameLower.includes("transcript")) {
      bump("transcripts", 1);
    }
    if (
      nameLower.includes("questionnaire") ||
      nameLower.includes("assessment")
    ) {
      bump("questionnaires", 1);
    }

    if (Array.isArray(args.structuredData)) {
      const preview = args.structuredData.slice(0, 5);
      for (const record of preview) {
        if (!record || typeof record !== "object") continue;
        const keys = Object.keys(record).map((key) => key.toLowerCase());
        if (keys.some((key) => ASSET_FIELD_KEYS.includes(key))) {
          bump("assets", 1);
        }
        if (keys.some((key) => QUESTIONNAIRE_FIELD_KEYS.includes(key))) {
          bump("questionnaires", 1);
        }
      }
    } else if (args.structuredData && typeof args.structuredData === "object") {
      const keys = Object.keys(
        args.structuredData as Record<string, unknown>
      ).map((key) => key.toLowerCase());
      if (keys.some((key) => ASSET_FIELD_KEYS.includes(key))) {
        bump("assets", 1);
      }
      if (keys.some((key) => QUESTIONNAIRE_FIELD_KEYS.includes(key))) {
        bump("questionnaires", 1);
      }
    }

    if (ASSET_KEYWORDS.some((keyword) => textLower.includes(keyword))) {
      bump("assets", 1.5);
    }
    if (
      TRANSCRIPT_KEYWORDS.some((keyword) => textLower.includes(keyword)) ||
      /\b(q|question)\s*[:\-]/.test(textLower)
    ) {
      bump("transcripts", 1.5);
    }
    if (QUESTIONNAIRE_KEYWORDS.some((keyword) => textLower.includes(keyword))) {
      bump("questionnaires", 1.5);
    }

    if (nameLower.includes("policy") || nameLower.includes("standard")) {
      bump("questionnaires", 2);
    }
    if (
      textLower.includes("isa/iec") ||
      textLower.includes("nist 800-82") ||
      textLower.includes("62443")
    ) {
      bump("questionnaires", 1.5);
    }

    const sorted = Object.entries(scores).sort((a, b) => b[1] - a[1]);
    const [bestCategoryRaw, bestScore] = sorted[0] as [DocumentCategory, number];
    const secondScore = sorted[1]?.[1] ?? 0;

    let category: DocumentCategory = "unknown";
    if (bestScore > 0) {
      category = bestCategoryRaw;
    }

    const confidence = bestScore > 0
      ? bestScore / (bestScore + secondScore + 1e-6)
      : 0;

    let questionnaireSubtype: "policy" | "assessment" | "other" | undefined;
    if (category === "questionnaires") {
      questionnaireSubtype = this.inferQuestionnaireSubtype(args);
    }

    return { category, questionnaireSubtype, confidence };
  }

  private inferQuestionnaireSubtype(args: {
    originalName: string;
    text: string;
    structuredData?: unknown;
  }): "policy" | "assessment" | "other" {
    const textLower = (args.text || "").toLowerCase();
    const nameLower = (args.originalName || "").toLowerCase();

    const looksLikePolicy =
      nameLower.includes("policy") ||
      nameLower.includes("procedure") ||
      textLower.includes("policy") ||
      textLower.includes("framework") ||
      textLower.includes("control objective");

    if (looksLikePolicy) {
      return "policy";
    }

    const looksLikeAssessment =
      textLower.includes("question:") ||
      textLower.includes("response:") ||
      /q\d+/i.test(textLower) ||
      (Array.isArray(args.structuredData) &&
        (args.structuredData as unknown[]).some(
          (entry) =>
            typeof entry === "object" &&
            entry !== null &&
            Object.keys(entry as Record<string, unknown>).some(
              (key) =>
                key.toLowerCase().includes("response") ||
                key.toLowerCase().includes("answer")
            )
        ));

    if (looksLikeAssessment) {
      return "assessment";
    }

    return "other";
  }

  private normalizeCategory(value: unknown): DocumentCategory | undefined {
    if (typeof value !== "string") {
      return undefined;
    }
    const lower = value.toLowerCase();
    if (lower === "assets") return "assets";
    if (lower === "transcripts") return "transcripts";
    if (lower === "questionnaires") return "questionnaires";
    if (lower === "unknown") return "unknown";
    return undefined;
  }

  private normalizeSubtype(
    value: unknown
  ): "policy" | "assessment" | "other" | undefined {
    if (typeof value !== "string") {
      return undefined;
    }
    const lower = value.toLowerCase();
    if (lower === "policy" || lower === "assessment" || lower === "other") {
      return lower as "policy" | "assessment" | "other";
    }
    return undefined;
  }

  private normalizeConfidence(value: unknown): number {
    if (typeof value !== "number" || Number.isNaN(value)) {
      return 0;
    }
    if (value < 0) return 0;
    if (value > 1) return 1;
    return value;
  }

  private groupByCategory(processed: ProcessedDocument[]): ExtractedContent {
    const result: ExtractedContent = this.emptyExtractedContent();
    for (const item of processed) {
      result[item.category].push(item);
    }
    return result;
  }
  private emptyExtractedContent(): ExtractedContent {
    return {
      assets: [],
      transcripts: [],
      questionnaires: [],
      unknown: [],
    };
  }
  private computeMissing(grouped: ExtractedContent): DocumentCategory[] {
    return this.requiredTypes.filter((type) => grouped[type].length === 0);
  }

  private generateMissingFileQuestions(types: DocumentCategory[]): string[] {
    const questions: string[] = [];
    for (const type of types) {
      if (type === "assets") {
        questions.push(
          "Could you upload an asset inventory or system list so we can map vulnerabilities to your environment?"
        );
      }
      if (type === "transcripts") {
        questions.push(
          "We’re missing interview or discussion transcripts. Do you have meeting notes or transcripts that describe security practices?"
        );
      }
      if (type === "questionnaires") {
        questions.push(
          "Please provide a security questionnaire or assessment so we can align findings with your control framework."
        );
      }
    }
    return questions;
  }
}
