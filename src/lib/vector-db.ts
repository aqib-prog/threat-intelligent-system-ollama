import {
  ChromaClient,
  type Collection,
  ChromaNotFoundError,
  type CollectionMetadata,
  type Metadata,
  type EmbeddingFunction,
} from "chromadb";

type MetadataRecord = Metadata;
import Database from "better-sqlite3";
import { v4 as uuid } from "uuid";

type VectorCollectionName =
  | "mitre_techniques"
  | "cve_vulnerabilities"
  | "relationships"
  | "analysis_history";

interface VectorDocument {
  id: string;
  document: string;
  metadata?: MetadataRecord;
  embedding?: number[];
}

interface SearchOptions {
  limit?: number;
  similarityThreshold?: number;
}

interface ThreatIntelligenceVectorDBOptions {
  sqliteDbPath: string;
  chromaUrl: string;
  embeddingModel: string;
  ollamaUrl: string;
  batchSize: number;
}

export interface MitreTechniqueRow {
  stix_id: string;
  external_id: string;
  name: string;
  description: string | null;
  tactics: string | null;
  platforms: string | null;
  domain: string | null;
  detection: string | null;
  user_interaction: string | null;
  permissions_required: string | null;
  network_requirements: number | null;
}

export interface MitigationRow {
  stix_id: string;
  external_id: string;
  name: string;
  description: string | null;
  platforms: string | null;
  domain: string | null;
}

export interface CveRow {
  cve_id: string;
  description: string;
  cvss_v31_score: number | null;
  cvss_v31_attack_vector: string | null;
  cvss_v31_attack_complexity: string | null;
  cvss_v31_user_interaction: string | null;
  affected_products: string | null;
  weakness: string | null;
  platforms: string | null;
  cpe_configurations: string | null;
}

export interface MitreCveRelationshipRow {
  id: number;
  mitre_id: string;
  cve_id: string;
  relationship_type: string | null;
  confidence: number | null;
  created_at: string;
}

export interface AnalysisSessionRow {
  id: number;
  session_id: string;
  files_analyzed: string | null;
  mitre_techniques_found: string | null;
  cve_vulnerabilities_found: string | null;
  risk_score: number | null;
  report_data: string | null;
  created_at: string;
}

// Ollama-powered embedding generator
class OllamaEmbeddingFunction {
  private readonly model: string;
  private readonly ollamaUrl: string;
  private readonly fallbackVectorLength: number;

  constructor(
    model: string = "all-minilm:l6-v2",
    ollamaUrl: string = "http://localhost:11434",
    fallbackVectorLength = 384
  ) {
    this.model = model;
    this.ollamaUrl = ollamaUrl;
    this.fallbackVectorLength = fallbackVectorLength;
  }

  async generate(texts: string[]): Promise<number[][]> {
    if (!texts.length) {
      return [];
    }

    const embeddings: number[][] = [];
    for (const text of texts) {
      try {
        const response = await fetch(`${this.ollamaUrl}/api/embeddings`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ model: this.model, prompt: text }),
        });

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        const data = (await response.json()) as { embedding?: number[] };
        if (Array.isArray(data.embedding)) {
          embeddings.push(data.embedding);
        } else {
          console.error(
            `Ollama embedding missing for text: ${text.slice(0, 50)}...`
          );
          embeddings.push(this.zeroVector());
        }
      } catch (error) {
        console.error(
          `Embedding generation failed: ${(error as Error).message}`
        );
        embeddings.push(this.zeroVector());
      }
    }

    return embeddings;
  }

  private zeroVector() {
    return Array.from({ length: this.fallbackVectorLength }, () => 0);
  }
}

export class ThreatIntelligenceVectorDB {
  private readonly chroma: ChromaClient;
  private readonly sqlite: Database.Database;
  private readonly embeddingFunction: OllamaEmbeddingFunction;
  private readonly batchSize: number;
  private readonly collections: Partial<
    Record<VectorCollectionName, Collection>
  > = {};
  private readonly ready: Promise<void>;

  constructor(options: Partial<ThreatIntelligenceVectorDBOptions> = {}) {
    const resolved: ThreatIntelligenceVectorDBOptions = {
      sqliteDbPath: options.sqliteDbPath ?? "./data/threats.db",
      chromaUrl: options.chromaUrl ?? "http://localhost:8000",
      embeddingModel: options.embeddingModel ?? "all-minilm:l6-v2",
      ollamaUrl: options.ollamaUrl ?? "http://localhost:11434",
      batchSize: options.batchSize ?? 50,
    };

    this.sqlite = new Database(resolved.sqliteDbPath);
    this.chroma = new ChromaClient({ path: resolved.chromaUrl });
    this.embeddingFunction = new OllamaEmbeddingFunction(
      resolved.embeddingModel,
      resolved.ollamaUrl
    );
    this.batchSize = resolved.batchSize;

    this.ready = this.initialize();
  }

  async initialize() {
    const definitions: Record<VectorCollectionName, CollectionMetadata> = {
      mitre_techniques: {
        description: "MITRE ATT&CK techniques for semantic search",
      },
      cve_vulnerabilities: {
        description: "CVE vulnerability embeddings (all severities)",
      },
      relationships: {
        description: "Technique↔CVE relationship embeddings for validation",
      },
      analysis_history: {
        description: "Historical analysis summaries for quality checks",
      },
    };

    for (const name of Object.keys(definitions) as VectorCollectionName[]) {
      const metadata = definitions[name];
      this.collections[name] = await this.ensureCollection(name, metadata);
    }

    console.log("--- ThreatIntelligenceVectorDB initialized ---");
  }

  async upsertDocuments(
    collectionName: VectorCollectionName,
    docs: VectorDocument[]
  ) {
    //Check if anything is there to insert
    if (!docs.length) return;

    //Wait for the connection to be ready
    await this.ready;
    const collection = await this.requireCollection(collectionName);

    //Creates an empty array to store embeddings
    const embeddings: number[][] = new Array(docs.length);
    const indicesNeedingEmbeddings: number[] = [];

    docs.forEach((doc, idx) => {
      if (doc.embedding?.length) {
        embeddings[idx] = doc.embedding; // already has embedding
      } else {
        indicesNeedingEmbeddings.push(idx); // requires embedding
      }
    });

    //Generates embeddings for documents that need them
    if (indicesNeedingEmbeddings.length) {
      const texts = indicesNeedingEmbeddings.map((idx) => docs[idx].document);
      const generated = await this.embeddingFunction.generate(texts);
      indicesNeedingEmbeddings.forEach((docIdx, idx) => {
        embeddings[docIdx] = generated[idx];
      });
    }
    //Adds to vector db
    const metadatas = docs.map((doc) => doc.metadata ?? {});
    await collection.upsert({
      ids: docs.map((doc) => doc.id),
      documents: docs.map((doc) => doc.document),
      metadatas,
      embeddings,
    });
  }

  //Searches a collection
  async searchCollection(
    collectionName: VectorCollectionName,
    query: string | string[],
    options: SearchOptions = {}
  ) {
    // DB is ready and then get the collection
    await this.ready;
    const collection = await this.requireCollection(collectionName);

    //Allow both the queries to be a string or an array of strings
    const queryTexts = Array.isArray(query) ? query : [query];

    //Run the query on the collection
    const nResults = options.limit ?? 10;
    const result = await collection.query({
      queryTexts,
      nResults,
    });

    //Prepare the empty results container
    const hits: {
      id: string;
      document: string | null;
      metadata: Record<string, unknown> | null;
      distance: number | null;
    }[] = [];

    //Results of array
    //Actual stored texts
    const documents = result.documents?.[0] ?? [];
    //Extra informations
    const metadatas = result.metadatas?.[0] ?? [];
    //Unique ID's
    const ids = result.ids?.[0] ?? [];
    //Similarity Score Lower closer match
    const distances = result.distances?.[0] ?? [];

    // Filter and push valid hits
    documents.forEach((document, idx) => {
      const distance = distances[idx] ?? null;
      if (
        options.similarityThreshold !== undefined &&
        distance !== null &&
        distance > options.similarityThreshold
      ) {
        return; // Skip if its too far away
      }
      hits.push({
        id: ids[idx] ?? "",
        document,
        metadata: (metadatas[idx] ?? null) as Record<string, unknown> | null,
        distance,
      });
    });

    return hits;
  }

  // Ingest Techniques from SQLite to ChromaDB

  async ingestTechniques(records: MitreTechniqueRow[]) {
    // Wait for the DB connection
    await this.ready;
    // Batch process
    for (let i = 0; i < records.length; i += this.batchSize) {
      const batch = records.slice(i, i + this.batchSize);
      const docs: VectorDocument[] = batch.map((tech) => {
        const platforms =
          tech.platforms && tech.platforms !== "[]"
            ? JSON.parse(tech.platforms)
            : [];
        const tactics =
          tech.tactics && tech.tactics !== "[]" ? JSON.parse(tech.tactics) : [];
        const domain =
          tech.domain && tech.domain !== "[]" ? JSON.parse(tech.domain) : [];

        return {
          id: `technique_${tech.stix_id}`,
          document: [
            tech.name,
            tech.description ?? "",
            `Platforms: ${platforms.join(", ")}`,
            `Tactics: ${tactics.join(", ")}`,
            `Domain: ${domain.join(", ")}`,
            `Detection: ${tech.detection ?? ""}`,
          ]
            .map((part) => part.trim())
            .filter(Boolean)
            .join(". "),
          metadata: {
            stix_id: tech.stix_id,
            external_id: tech.external_id,
            name: tech.name,
            type: "technique",
          },
        };
      });

      // Send to Vector DB
      await this.upsertDocuments("mitre_techniques", docs);
    }
  }

  // Ingest Mitigations from SQLite to ChromaDB
  async ingestMitigations(records: MitigationRow[]) {
    // Wait for the DB connection
    await this.ready;
    // Batch process
    for (let i = 0; i < records.length; i += this.batchSize) {
      const batch = records.slice(i, i + this.batchSize);
      const docs: VectorDocument[] = batch.map((mit) => ({
        id: `mitigation_${mit.stix_id}`,
        document: [
          mit.name,
          mit.description ?? "",
          `Platforms: ${mit.platforms ?? ""}`,
          `Domain: ${mit.domain ?? ""}`,
        ]
          .map((part) => part.trim())
          .filter(Boolean)
          .join(". "),
        metadata: {
          stix_id: mit.stix_id,
          external_id: mit.external_id,
          name: mit.name,
          type: "mitigation",
        },
      }));
      // Send to Vector DB
      await this.upsertDocuments("relationships", docs);
    }
  }

  // Ingest Cves from SQLite to ChromaDB
  async ingestCves(records: CveRow[]) {
    // Wait for the DB connection
    await this.ready;
    for (let i = 0; i < records.length; i += this.batchSize) {
      const batch = records.slice(i, i + this.batchSize);
      const docs: VectorDocument[] = batch.map((cve) => ({
        id: `cve_${cve.cve_id}`,
        document: [
          cve.cve_id,
          cve.description,
          `Attack Vector: ${cve.cvss_v31_attack_vector ?? ""}`,
          `Attack Complexity: ${cve.cvss_v31_attack_complexity ?? ""}`,
          `User Interaction: ${cve.cvss_v31_user_interaction ?? ""}`,
          `Products: ${cve.affected_products ?? ""}`,
          `Weakness: ${cve.weakness ?? ""}`,
        ]
          .map((part) => part.trim())
          .filter(Boolean)
          .join(". "),
        metadata: {
          cve_id: cve.cve_id,
          type: "cve",
          cvss_v31_score: cve.cvss_v31_score,
        },
      }));
      // Send to Vector DB
      await this.upsertDocuments("cve_vulnerabilities", docs);
    }
  }

  // Ingest Relationships from SQLite to ChromaDB
  async ingestRelationshipSummaries(summaries: VectorDocument[]) {
    if (!summaries.length) return;
    await this.upsertDocuments("relationships", summaries);
  }

  // Ingest Analysis History from SQLite to ChromaDB
  async ingestAnalysisHistory(entries: VectorDocument[]) {
    if (!entries.length) return;
    await this.upsertDocuments("analysis_history", entries);
  }
  createAnalysisSession(params: {
    // Start new analysis session
    filesAnalyzed?: string[]; //Files the system looked at
    mitreTechniquesFound?: string[]; // techniques found
    cveVulnerabilitiesFound?: string[]; // CVE detected
    riskScore?: number; // Risk score calculated
    reportData?: unknown; // Report data
  }) {
    const sessionId = uuid();
    const stmt = this.sqlite.prepare(`
      INSERT INTO analysis_sessions (
        session_id,
        files_analyzed,
        mitre_techniques_found,
        cve_vulnerabilities_found,
        risk_score,
        report_data
      ) VALUES (?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      sessionId,
      params.filesAnalyzed ? JSON.stringify(params.filesAnalyzed) : null,
      params.mitreTechniquesFound
        ? JSON.stringify(params.mitreTechniquesFound)
        : null,
      params.cveVulnerabilitiesFound
        ? JSON.stringify(params.cveVulnerabilitiesFound)
        : null,
      params.riskScore ?? null,
      params.reportData ? JSON.stringify(params.reportData) : null
    );

    return sessionId;
  }

  // Saving the updated analysis session to db
  updateAnalysisSession(
    sessionId: string,
    updates: Partial<{
      filesAnalyzed: string[];
      mitreTechniquesFound: string[];
      cveVulnerabilitiesFound: string[];
      riskScore: number;
      reportData: unknown;
    }>
  ) {
    const existing = this.getAnalysisSession(sessionId);
    if (!existing) {
      throw new Error(`analysis session ${sessionId} not found`);
    }

    const stmt = this.sqlite.prepare(`
      UPDATE analysis_sessions
      SET files_analyzed = ?, mitre_techniques_found = ?, cve_vulnerabilities_found = ?, risk_score = ?, report_data = ?
      WHERE session_id = ?
    `);

    stmt.run(
      updates.filesAnalyzed
        ? JSON.stringify(updates.filesAnalyzed)
        : existing.files_analyzed,
      updates.mitreTechniquesFound
        ? JSON.stringify(updates.mitreTechniquesFound)
        : existing.mitre_techniques_found,
      updates.cveVulnerabilitiesFound
        ? JSON.stringify(updates.cveVulnerabilitiesFound)
        : existing.cve_vulnerabilities_found,
      updates.riskScore ?? existing.risk_score,
      updates.reportData
        ? JSON.stringify(updates.reportData)
        : existing.report_data,
      sessionId
    );
  }

  getAnalysisSession(sessionId: string) {
    const stmt = this.sqlite.prepare<unknown[], AnalysisSessionRow>(`
      SELECT * FROM analysis_sessions WHERE session_id = ?
    `);
    return stmt.get(sessionId);
  }

  /*
  
  This function makes sure that for every MITRE technique ↔ CVE link:

You don’t create duplicates.

You always keep the strongest confidence score.
  */
  recordRelationship(
    params: {
      mitreId: string;
      cveId: string;
      relationshipType: string;
      confidence: number;
    } // Check if a relationship already exists
  ) {
    const findStmt = this.sqlite.prepare<unknown[], MitreCveRelationshipRow>(`
      SELECT * FROM mitre_cve_relationships
      WHERE mitre_id = ? AND cve_id = ? AND relationship_type = ?
      ORDER BY confidence DESC
      LIMIT 1
    `);

    const existing = findStmt.get(
      params.mitreId,
      params.cveId,
      params.relationshipType
    );

    if (existing && existing.confidence !== null) {
      if (params.confidence <= existing.confidence) {
        return existing.id;
      }
      const updateStmt = this.sqlite.prepare(`
        UPDATE mitre_cve_relationships
        SET confidence = ?, created_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `);
      updateStmt.run(params.confidence, existing.id);
      return existing.id;
    }

    const insertStmt = this.sqlite.prepare(`
      INSERT INTO mitre_cve_relationships (
        mitre_id,
        cve_id,
        relationship_type,
        confidence
      ) VALUES (?, ?, ?, ?)
    `);

    const info = insertStmt.run(
      params.mitreId,
      params.cveId,
      params.relationshipType,
      params.confidence
    );

    return Number(info.lastInsertRowid);
  }

  // Fetches MITRE ATT&CK techniques from database by their external_id
  fetchMitreTechniquesByExternalIds(ids: string[]) {
    //Check input: If no ids are passed, return empty list
    if (!ids.length) return [];
    // Build SQL placeholder
    const placeholders = this.makePlaceholders(ids.length);
    // Prepare SQL query
    const stmt = this.sqlite.prepare<unknown[], MitreTechniqueRow>(`
      SELECT
        stix_id,
        external_id,
        name,
        description,
        tactics,
        platforms,
        domain,
        detection,
        user_interaction,
        permissions_required,
        network_requirements
      FROM mitre_techniques
      WHERE external_id IN ${placeholders}
        AND revoked = 0
        AND deprecated = 0
    `);
    // Run query
    return stmt.all(...ids);
  }

  // Fetches MITRE TechniquesByStixIds
  fetchMitreTechniquesByStixIds(ids: string[]) {
    if (!ids.length) return [];
    const placeholders = this.makePlaceholders(ids.length);
    const stmt = this.sqlite.prepare<unknown[], MitreTechniqueRow>(`
      SELECT
        stix_id,
        external_id,
        name,
        description,
        tactics,
        platforms,
        domain,
        detection,
        user_interaction,
        permissions_required,
        network_requirements
      FROM mitre_techniques
      WHERE stix_id IN ${placeholders}
        AND revoked = 0
        AND deprecated = 0
    `);
    return stmt.all(...ids);
  }

  //MitigationsByStixIds
  fetchMitigationsByStixIds(ids: string[]) {
    if (!ids.length) return [];
    const placeholders = this.makePlaceholders(ids.length);
    const stmt = this.sqlite.prepare<unknown[], MitigationRow>(`
      SELECT
        stix_id,
        external_id,
        name,
        description,
        platforms,
        domain
      FROM mitre_mitigations
      WHERE stix_id IN ${placeholders}
        AND revoked = 0
        AND deprecated = 0
    `);
    return stmt.all(...ids);
  }

  //MitigationsForTechnique
  fetchMitigationsForTechnique(stixId: string) {
    const stmt = this.sqlite.prepare<
      unknown[],
      {
        technique_id: string;
        mitigation_id: string;
        description: string | null;
      }
    >(`
      SELECT
        tmr.technique_id,
        tmr.mitigation_id,
        tmr.description
      FROM technique_mitigation_relationships tmr
      WHERE tmr.technique_id = ?
    `);
    return stmt.all(stixId);
  }

  //Fetch CVEs by their IDs
  fetchCvesByIds(ids: string[]) {
    if (!ids.length) return [];
    const placeholders = this.makePlaceholders(ids.length);
    const stmt = this.sqlite.prepare<unknown[], CveRow>(`
      SELECT
        cve_id,
        description,
        cvss_v31_score,
        cvss_v31_attack_vector,
        cvss_v31_attack_complexity,
        cvss_v31_user_interaction,
        affected_products,
        weakness,
        platforms,
        cpe_configurations
      FROM cve_vulnerabilities
      WHERE cve_id IN ${placeholders}
    `);
    return stmt.all(...ids);
  }

  //MitreCveRelationships
  fetchMitreCveRelationships(params: {
    mitreIds?: string[];
    cveIds?: string[];
    since?: string;
  }) {
    const clauses: string[] = [];
    const values: unknown[] = [];

    if (params.mitreIds?.length) {
      clauses.push(
        `mitre_id IN ${this.makePlaceholders(params.mitreIds.length)}`
      );
      values.push(...params.mitreIds);
    }

    if (params.cveIds?.length) {
      clauses.push(`cve_id IN ${this.makePlaceholders(params.cveIds.length)}`);
      values.push(...params.cveIds);
    }

    if (params.since) {
      clauses.push("created_at >= ?");
      values.push(params.since);
    }

    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const stmt = this.sqlite.prepare<unknown[], MitreCveRelationshipRow>(`
      SELECT
        id,
        mitre_id,
        cve_id,
        relationship_type,
        confidence,
        created_at
      FROM mitre_cve_relationships
      ${where}
      ORDER BY created_at DESC
    `);

    return stmt.all(...values);
  }
  recordAnalysisHistoryVector(entries: VectorDocument[]) {
    return this.ingestAnalysisHistory(entries);
  }
  async close() {
    try {
      await this.ready;
    } catch {
      // ignore init errors when shutting down
    }
    this.sqlite.close();
  }

  private async ensureCollection(
    name: VectorCollectionName,
    metadata: CollectionMetadata
  ) {
    try {
      return await this.chroma.getCollection({ name });
    } catch (error) {
      if (!(error instanceof ChromaNotFoundError)) {
        throw error;
      }
      return this.chroma.createCollection({
        name,
        metadata,
        embeddingFunction: this
          .embeddingFunction as unknown as EmbeddingFunction,
      });
    }
  }

  private async requireCollection(name: VectorCollectionName) {
    await this.ready;
    const collection = this.collections[name];
    if (!collection) {
      throw new Error(`Collection ${name} is not initialized`);
    }
    return collection;
  }

  private makePlaceholders(length: number) {
    return `(${Array.from({ length }, () => "?").join(", ")})`;
  }
}
