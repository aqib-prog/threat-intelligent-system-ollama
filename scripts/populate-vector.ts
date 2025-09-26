import path from "node:path";
import Database from "better-sqlite3";
import cliProgress from "cli-progress";
import {
  ThreatIntelligenceVectorDB,
  type MitreTechniqueRow,
  type MitigationRow,
  type CveRow,
} from "../src/lib/vector-db";

const DB_PATH = process.env.THREATS_DB_PATH
  ? path.resolve(process.env.THREATS_DB_PATH)
  : path.resolve(process.cwd(), "data/threats.db");

const CHROMA_URL = process.env.CHROMA_URL ?? "http://localhost:8000";
const OLLAMA_URL = process.env.OLLAMA_URL ?? "http://localhost:11434";
const EMBED_MODEL = process.env.OLLAMA_EMBED_MODEL ?? "all-minilm:l6-v2";
const CHUNK_SIZE = Number(process.env.VECTOR_CHUNK_SIZE ?? 200);

// Define types for database rows
type RelationshipRow = {
  mitre_id: string;
  technique_name: string | null;
  cve_id: string;
  cve_description: string | null;
  relationship_type: string | null;
  confidence: number | null;
};

type AnalysisRow = {
  session_id: string;
  files_analyzed: string | null;
  mitre_techniques_found: string | null;
  cve_vulnerabilities_found: string | null;
  risk_score: number | null;
  report_data: string | null;
  created_at: string;
};

//Process in batches
function* chunk<T>(iterable: Iterable<T>, size: number): Generator<T[]> {
  let batch: T[] = [];
  for (const item of iterable) {
    batch.push(item);
    if (batch.length >= size) {
      yield batch;
      batch = [];
    }
  }
  if (batch.length) {
    yield batch;
  }
}

//Mentioning the progress bar for loading
async function withProgress<T>(
  label: string,
  total: number,
  iterable: Iterable<T[]>,
  handler: (slice: T[]) => Promise<void>
) {
  if (total === 0) {
    console.log(`• ${label}: nothing to ingest`);
    return;
  }

  const bar = new cliProgress.SingleBar(
    {
      format: `${label.padEnd(
        26
      )} |{bar}| {value}/{total} • {duration_formatted}`,
    },
    cliProgress.Presets.shades_classic
  );

  bar.start(total, 0);
  let processed = 0;

  for (const slice of iterable) {
    await handler(slice);
    processed += slice.length;
    bar.update(processed);
  }

  bar.stop();
  console.log(` ${label} complete`);
}

// Ingesting Mitre Techniques
async function ingestMitreTechniques(
  sqlite: Database.Database,
  vectorDb: ThreatIntelligenceVectorDB
) {
  const countStmt = sqlite.prepare(
    `SELECT COUNT(*) as count FROM mitre_techniques WHERE revoked = 0 AND deprecated = 0`
  );
  const total = (countStmt.get() as { count: number }).count;

  const stmt = sqlite.prepare<unknown[], MitreTechniqueRow>(`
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
      WHERE revoked = 0 AND deprecated = 0
    `);

  await withProgress(
    "MITRE techniques",
    total,
    chunk(stmt.iterate(), CHUNK_SIZE),
    (slice) => vectorDb.ingestTechniques(slice)
  );
}

// Ingesting Mitigations
async function ingestMitigations(
  sqlite: Database.Database,
  vectorDb: ThreatIntelligenceVectorDB
) {
  const countStmt = sqlite.prepare(
    `SELECT COUNT(*) as count FROM mitre_mitigations WHERE revoked = 0 AND deprecated = 0`
  );
  const total = (countStmt.get() as { count: number }).count;

  const stmt = sqlite.prepare<unknown[], MitigationRow>(`
      SELECT
        stix_id,
        external_id,
        name,
        description,
        platforms,
        domain
      FROM mitre_mitigations
      WHERE revoked = 0 AND deprecated = 0
    `);

  await withProgress(
    "MITRE mitigations",
    total,
    chunk(stmt.iterate(), CHUNK_SIZE),
    (slice) => vectorDb.ingestMitigations(slice)
  );
}

// Ingesting CVEs
async function ingestCves(
  sqlite: Database.Database,
  vectorDb: ThreatIntelligenceVectorDB
) {
  const countStmt = sqlite.prepare(
    `SELECT COUNT(*) as count FROM cve_vulnerabilities`
  );
  const total = (countStmt.get() as { count: number }).count;

  const stmt = sqlite.prepare<unknown[], CveRow>(`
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
    `);

  await withProgress(
    "CVE vulnerabilities",
    total,
    chunk(stmt.iterate(), CHUNK_SIZE),
    (slice) => vectorDb.ingestCves(slice)
  );
}

// Ingesting relationships
async function ingestRelationships(
  sqlite: Database.Database,
  vectorDb: ThreatIntelligenceVectorDB
) {
  const countStmt = sqlite.prepare(
    `SELECT COUNT(*) as count FROM mitre_cve_relationships`
  );
  const total = (countStmt.get() as { count: number }).count;

  if (total === 0) {
    console.log("--- Technique - --CVE relationships: nothing to ingest");
    return;
  }

  const stmt = sqlite.prepare<unknown[], RelationshipRow>(`
      SELECT
        mcr.mitre_id,
        mt.name AS technique_name,
        mcr.cve_id,
        cv.description AS cve_description,
        mcr.relationship_type,
        mcr.confidence
      FROM mitre_cve_relationships mcr
      LEFT JOIN mitre_techniques mt ON mt.external_id = mcr.mitre_id
      LEFT JOIN cve_vulnerabilities cv ON cv.cve_id = mcr.cve_id
    `);

  const iterator = stmt.iterate();
  const bar = new cliProgress.SingleBar(
    {
      format:
        "Technique↔CVE relationships |{bar}| {value}/{total} • {duration_formatted}",
    },
    cliProgress.Presets.shades_classic
  );

  bar.start(total, 0);
  let processed = 0;
  let batch: Array<{
    id: string;
    document: string;
    metadata: Record<string, string | number | boolean | null>;
  }> = [];

  for (const row of iterator) {
    const title = row.technique_name
      ? `${row.mitre_id} – ${row.technique_name}`
      : row.mitre_id;

    batch.push({
      id: `mitre_cve_${row.mitre_id}_${row.cve_id}`,
      document: [
        `Technique: ${title}`,
        `CVE: ${row.cve_id}`,
        row.cve_description ? `Vulnerability: ${row.cve_description}` : "",
        row.relationship_type ? `Relationship: ${row.relationship_type}` : "",
        row.confidence !== null
          ? `Confidence: ${row.confidence.toFixed(2)}`
          : "",
      ]
        .filter(Boolean)
        .join(". "),
      metadata: {
        mitre_id: row.mitre_id,
        cve_id: row.cve_id,
        relationship_type: row.relationship_type ?? "related",
        confidence: row.confidence ?? 0,
        type: "mitre_cve_relationship",
      },
    });

    if (batch.length >= CHUNK_SIZE) {
      await vectorDb.ingestRelationshipSummaries(batch);
      processed += batch.length;
      bar.update(processed);
      batch = [];
    }
  }

  if (batch.length) {
    await vectorDb.ingestRelationshipSummaries(batch);
    processed += batch.length;
    bar.update(processed);
  }

  bar.stop();
  console.log("---- Technique↔CVE relationships complete");
}

// Ingesting Analyses
async function ingestAnalysisHistory(
  sqlite: Database.Database,
  vectorDb: ThreatIntelligenceVectorDB
) {
  const countStmt = sqlite.prepare(
    `SELECT COUNT(*) as count FROM analysis_sessions`
  );
  const total = (countStmt.get() as { count: number }).count;

  if (total === 0) {
    console.log("--- Analysis history: nothing to ingest");
    return;
  }

  const stmt = sqlite.prepare<unknown[], AnalysisRow>(`
      SELECT
        session_id,
        files_analyzed,
        mitre_techniques_found,
        cve_vulnerabilities_found,
        risk_score,
        report_data,
        created_at
      FROM analysis_sessions
    `);

  const iterator = stmt.iterate();
  const bar = new cliProgress.SingleBar(
    {
      format:
        "Analysis history          |{bar}| {value}/{total} • {duration_formatted}",
    },
    cliProgress.Presets.shades_classic
  );

  bar.start(total, 0);
  let processed = 0;
  let batch: Array<{
    id: string;
    document: string;
    metadata: Record<string, string | number | boolean | null>;
  }> = [];

  for (const row of iterator) {
    const reportSummary = (() => {
      if (!row.report_data) return "";
      try {
        const parsed = JSON.parse(row.report_data);
        if (typeof parsed === "string") return parsed.slice(0, 300);
        if (parsed?.executive_summary) {
          return String(parsed.executive_summary).slice(0, 300);
        }
      } catch {
        return row.report_data.slice(0, 300);
      }
      return "";
    })();

    batch.push({
      id: `analysis_${row.session_id}`,
      document: [
        `Analysis session ${row.session_id}`,
        row.risk_score !== null
          ? `Risk score: ${row.risk_score.toFixed(2)}`
          : "",
        row.files_analyzed ? `Files: ${row.files_analyzed}` : "",
        row.mitre_techniques_found
          ? `Techniques: ${row.mitre_techniques_found}`
          : "",
        row.cve_vulnerabilities_found
          ? `CVEs: ${row.cve_vulnerabilities_found}`
          : "",
        reportSummary ? `Summary: ${reportSummary}` : "",
      ]
        .filter(Boolean)
        .join(". "),
      metadata: {
        session_id: row.session_id,
        risk_score: row.risk_score ?? 0,
        created_at: row.created_at,
        type: "analysis_history",
      },
    });

    if (batch.length >= CHUNK_SIZE) {
      await vectorDb.ingestAnalysisHistory(batch);
      processed += batch.length;
      bar.update(processed);
      batch = [];
    }
  }

  if (batch.length) {
    await vectorDb.ingestAnalysisHistory(batch);
    processed += batch.length;
    bar.update(processed);
  }

  bar.stop();
  console.log("---- Analysis history complete");
}

async function main() {
  console.log(" ----- Threat intelligence vector population");
  console.log(`---- SQLite: ${DB_PATH}`);
  console.log(`---- Chroma: ${CHROMA_URL}`);
  console.log(`---- Ollama: ${OLLAMA_URL}`);
  console.log("");

  const sqlite = new Database(DB_PATH, { readonly: true });
  const vectorDb = new ThreatIntelligenceVectorDB({
    sqliteDbPath: DB_PATH,
    chromaUrl: CHROMA_URL,
    ollamaUrl: OLLAMA_URL,
    embeddingModel: EMBED_MODEL,
  });

  try {
    await ingestMitreTechniques(sqlite, vectorDb);
    await ingestMitigations(sqlite, vectorDb);
    await ingestCves(sqlite, vectorDb);
    await ingestRelationships(sqlite, vectorDb);
    await ingestAnalysisHistory(sqlite, vectorDb);
    console.log("\n ----- Vector database population finished!");
  } catch (error) {
    console.error("\n----- Vector population failed:", error);
    process.exitCode = 1;
  } finally {
    sqlite.close();
    await vectorDb.close();
  }
}

main().catch((error) => {
  console.error("Unexpected failure:", error);
  process.exit(1);
});
