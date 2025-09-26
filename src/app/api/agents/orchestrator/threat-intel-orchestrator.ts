import {
  UniversalFileIntakeAgent,
  type UploadedFile,
  type ProcessedDocument,
  type LlmClassificationInput,
  type LlmClassificationResult,
} from "../file-processor/universal-file-intake-agent";
import {
  SecurePiiScrubber,
  type RedactionLog,
  type NameBatchResult,
  type NameAssessment,
} from "../pii-scrubber/secure-pii-scrubber";

type LlmClient = (prompt: string) => Promise<string>;

interface ThreatIntelOrchestratorOptions {
  llmClient?: LlmClient;
  llmConfidenceThreshold?: number;
  piiPreserveFields?: Partial<
    Record<"assets" | "transcripts" | "questionnaires", string[]>
  >;
  piiEnableNameRedaction?: boolean;
}

export interface OrchestratedOutput {
  intakeSummary: Awaited<ReturnType<UniversalFileIntakeAgent["process"]>>;
  scrubbedDocuments: ProcessedDocument[];
  redactions: RedactionLog[];
}

export class ThreatIntelOrchestrator {
  private readonly intake: UniversalFileIntakeAgent;
  private readonly scrubber: SecurePiiScrubber;
  private readonly preserveFields: Record<string, string[]>;

  constructor(options: ThreatIntelOrchestratorOptions = {}) {
    const llmClassifier = options.llmClient
      ? this.buildIntakeClassifier(options.llmClient)
      : undefined;

    const nameDisambiguator = options.llmClient
      ? this.buildNameDisambiguator(options.llmClient)
      : undefined;

    this.intake = new UniversalFileIntakeAgent({
      llmClassifier,
      llmConfidenceThreshold: options.llmConfidenceThreshold ?? 0.65,
    });

    this.scrubber = new SecurePiiScrubber({
      llmClassifier: nameDisambiguator,
      llmConfidenceThreshold: options.llmConfidenceThreshold ?? 0.7,
      enableNameRedaction: options.piiEnableNameRedaction ?? false,
    });

    this.preserveFields = {
      assets: ["device", "asset", "ip", "ip_address", "zone", "protocol"],
      transcripts: ["system", "device"],
      questionnaires: ["control_id", "requirement"],
      ...options.piiPreserveFields,
    };
  }

  async process(files: UploadedFile[]): Promise<OrchestratedOutput> {
    const intakeSummary = await this.intake.process(files);
    const redactions: RedactionLog[] = [];

    const scrubbedDocuments = await Promise.all(
      intakeSummary.filesProcessed.map(async (doc) => {
        const preserve = this.preserveFields[doc.category] ?? [];

        const structuredRows =
          Array.isArray(doc.structuredData) &&
          doc.structuredData.every(
            (row) => typeof row === "object" && row !== null
          )
            ? (doc.structuredData as Record<string, unknown>[])
            : undefined;

        const scrubbed = await this.scrubber.scrub({
          text: doc.filteredText ?? doc.text,
          structuredData: structuredRows,
          preserveFields: preserve,
          contextCategory: doc.category,
        });

        redactions.push(...scrubbed.redactions);

        return {
          ...doc,
          filteredText: scrubbed.scrubbedText ?? doc.filteredText,
          structuredData: scrubbed.scrubbedStructuredData ?? doc.structuredData,
          metadata: {
            ...doc.metadata,
            redactionCount: scrubbed.redactions.length,
            piiScrubbed: scrubbed.redactions.length > 0,
            ...(scrubbed.hadFallback ? { piiFallbackUsed: true } : {}),
            ...(scrubbed.fallbackNotes?.length
              ? { piiFallbackNotes: scrubbed.fallbackNotes }
              : {}),
          },
        };
      })
    );

    return { intakeSummary, scrubbedDocuments, redactions };
  }

  private buildIntakeClassifier(
    llmClient: LlmClient
  ): (
    input: LlmClassificationInput
  ) => Promise<LlmClassificationResult | undefined> {
    return async (input) => {
      const prompt = [
        "You are classifying an uploaded document for a threat-intelligence pipeline.",
        `Filename: ${input.originalName}`,
        `MIME: ${input.mimeType}`,
        "Preview:",
        input.textPreview || "(no preview)",
        "",
        "Respond with strict JSON:",
        '{"category":"assets|transcripts|questionnaires|unknown","questionnaireSubtype":"policy|assessment|other|null","confidence":0-1,"rationale":string}',
      ].join("\n");

      try {
        const response = await llmClient(prompt);
        const match = response.match(/\{[\s\S]*\}/);
        if (!match) return undefined;

        const parsed = JSON.parse(match[0]) as LlmClassificationResult & {
          questionnaireSubtype?: string | null;
        };

        const rawSubtype = parsed.questionnaireSubtype;
        if (
          rawSubtype === "policy" ||
          rawSubtype === "assessment" ||
          rawSubtype === "other"
        ) {
          parsed.questionnaireSubtype = rawSubtype;
        } else {
          delete parsed.questionnaireSubtype; // drops "null", null, undefined, or stray values
        }

        return parsed;
      } catch (error) {
        console.warn("LLM intake classification failed:", error);
        return undefined;
      }
    };
  }

  private buildNameDisambiguator(
    llmClient: LlmClient
  ): (
    input: LlmClassificationInput
  ) => Promise<(LlmClassificationResult & NameBatchResult) | undefined> {
    return async (input) => {
      let candidates: string[] = [];
      try {
        const parsed = JSON.parse(input.textPreview ?? "null");
        if (Array.isArray(parsed?.candidates)) {
          candidates = parsed.candidates.filter(
            (entry: unknown): entry is string =>
              typeof entry === "string" && entry.trim().length > 0
          );
        }
      } catch {
        return undefined;
      }

      if (!candidates.length) return undefined;

      const prompt = [
        "Classify each candidate string as a PERSON name.",
        'Respond ONLY with JSON like: {"assessments":[{"name":"Alice","is_person":true,"confidence":0.9}]}',
        `candidates: ${JSON.stringify(candidates)}`,
      ].join("\n");

      try {
        const raw = (await llmClient(prompt)).trim();

        // Extract either an object or plain array from the response
        const objMatch = raw.match(/\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}/);
        const arrMatch = raw.match(/\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]/);

        if (!objMatch && !arrMatch) {
          console.warn("No JSON found in LLM response:", raw.slice(0, 200));
          return undefined;
        }

        const jsonSlice =
          objMatch?.[0] ??
          (arrMatch ? `{"assessments":${arrMatch[0]}}` : undefined);
        if (!jsonSlice) return undefined;

        const parsedJson = JSON.parse(jsonSlice) as NameBatchResult | unknown[];

        const maybeAssessments = (parsedJson as NameBatchResult).assessments;
        const rawAssessments: unknown[] = Array.isArray(maybeAssessments)
          ? maybeAssessments
          : Array.isArray(parsedJson)
          ? (parsedJson as unknown[])
          : [];

        const assessments = rawAssessments
          .map((entry) => {
            const obj = entry as Record<string, unknown>;

            const name =
              typeof obj.name === "string"
                ? obj.name
                : typeof obj.candidate === "string"
                ? obj.candidate
                : typeof obj.text === "string"
                ? obj.text
                : undefined;
            if (!name) return undefined;

            const personFlag =
              typeof obj.is_person === "boolean"
                ? obj.is_person
                : typeof obj.isPerson === "boolean"
                ? obj.isPerson
                : typeof obj.person === "boolean"
                ? obj.person
                : typeof obj.label === "string"
                ? obj.label.toLowerCase() === "person"
                : undefined;
            if (personFlag === undefined) return undefined;

            const rawConfidence =
              typeof obj.confidence === "number"
                ? obj.confidence
                : typeof obj.confidence === "string"
                ? Number(obj.confidence)
                : typeof obj.score === "number"
                ? obj.score
                : typeof obj.score === "string"
                ? Number(obj.score)
                : undefined;

            const confidence =
              rawConfidence !== undefined && !Number.isNaN(rawConfidence)
                ? Math.max(0, Math.min(1, rawConfidence))
                : undefined;

            return {
              name,
              is_person: personFlag,
              confidence,
            } as NameAssessment;
          })
          .filter((item): item is NameAssessment => Boolean(item));

        if (!assessments.length) return undefined;

        const avgConfidence =
          assessments.reduce((sum, { confidence = 0 }) => sum + confidence, 0) /
          assessments.length;

        return {
          category: "questionnaires",
          confidence: avgConfidence,
          rationale: "Batch person-name classification",
          assessments,
        } as LlmClassificationResult & NameBatchResult;
      } catch (error) {
        console.warn("LLM name disambiguination failed:", error);
        return undefined;
      }
    };
  }
}
