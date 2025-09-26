import Database from "better-sqlite3";
import fs from "fs";
import { exec } from "child_process";
import { promisify } from "util";
import cliProgress from "cli-progress";

const execAsync = promisify(exec);

// Create data directory
if (!fs.existsSync("data")) {
  fs.mkdirSync("data");
}

const db = Database("data/threats.db");

// Ultra-safe SQLite value conversion
function sqliteValue(
  value: any,
  type: "string" | "boolean" | "json"
): string | number | null {
  if (value === null || value === undefined) {
    if (type === "string") return "";
    if (type === "boolean") return 0;
    if (type === "json") return "[]";
  }

  if (type === "string") {
    return String(value);
  }

  if (type === "boolean") {
    return value ? 1 : 0;
  }

  if (type === "json") {
    try {
      if (Array.isArray(value)) return JSON.stringify(value);
      if (typeof value === "object") return JSON.stringify(value);
      if (typeof value === "string") return value;
      return JSON.stringify([value]);
    } catch {
      return "[]";
    }
  }

  return String(value);
}

// Initialize database with schema
function initializeDatabase() {
  console.log("------ Creating database schema ------");
  const schema = fs.readFileSync("scripts/setup-database.sql", "utf8");
  db.exec(schema);
  console.log(" ----- Database schema created -----");
}

// Complete MITRE ATT&CK Data Sync - ALL TABLES
async function syncCompleteMitreData() {
  console.log("---- Downloading Complete MITRE ATT&CK Data ----");

  const collections = [
    {
      id: "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019",
      name: "Enterprise",
    },
    {
      id: "x-mitre-collection--dac0d2d7-8653-445c-9bff-82f934c1e858",
      name: "Mobile",
    },
    {
      id: "x-mitre-collection--90c00720-636b-4485-b342-8751d232bf09",
      name: "ICS",
    },
  ];

  const collectionBar = new cliProgress.SingleBar({
    format:
      "Collections |{bar}| {percentage}% | {value}/{total} | {collection}",
    barCompleteChar: "\u2588",
    barIncompleteChar: "\u2591",
    hideCursor: true,
  });

  collectionBar.start(collections.length, 0, { collection: "Starting..." });

  // Prepared statements for all tables
  const insertTechnique = db.prepare(`
    INSERT OR REPLACE INTO mitre_techniques (
      stix_id, external_id, name, description, detection, procedure_examples,
      permissions_required, user_interaction, platforms, effective_permissions,
      remote_support, network_requirements, impact_type, domain, is_subtechnique,
      tactics, data_sources, defenses_bypassed, system_requirements, attack_complexity,
      version, created, modified, revoked, deprecated
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertMitigation = db.prepare(`
    INSERT OR REPLACE INTO mitre_mitigations (
      stix_id, external_id, name, description, platforms, domain,
      version, created, modified, revoked, deprecated
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertTechMitRelation = db.prepare(`
    INSERT OR REPLACE INTO technique_mitigation_relationships (
      technique_id, mitigation_id, description
    ) VALUES (?, ?, ?)
  `);

  let totalTechniques = 0;
  let totalMitigations = 0;
  let totalRelationships = 0;
  let techniqueSuccess = 0;
  let mitigationSuccess = 0;
  let relationshipSuccess = 0;

  // Store all techniques and mitigations for relationship mapping
  const allTechniques = new Map(); // stix_id -> external_id
  const allMitigations = new Map(); // stix_id -> external_id

  for (let i = 0; i < collections.length; i++) {
    const collection = collections[i];
    collectionBar.update(i, { collection: `Fetching ${collection.name}...` });

    try {
      const curlCommand = `curl -s --location 'https://attack-taxii.mitre.org/api/v21/collections/${collection.id}/objects/' --header 'Accept: application/taxii+json;version=2.1'`;

      const { stdout, stderr } = await execAsync(curlCommand, {
        maxBuffer: 50 * 1024 * 1024,
      });

      if (stderr) {
        console.error(`\nError fetching ${collection.name}:`, stderr);
        continue;
      }

      const data = JSON.parse(stdout);

      // Filter objects by type
      const attackPatterns = data.objects.filter(
        (obj: any) =>
          obj.type === "attack-pattern" &&
          obj.external_references?.some(
            (ref: any) => ref.source_name === "mitre-attack"
          )
      );

      const mitigations = data.objects.filter(
        (obj: any) =>
          obj.type === "course-of-action" &&
          obj.external_references?.some(
            (ref: any) => ref.source_name === "mitre-attack"
          )
      );

      const relationships = data.objects.filter(
        (obj: any) =>
          obj.type === "relationship" && obj.relationship_type === "mitigates"
      );

      console.log(`\n${collection.name}:`);
      console.log(`  Techniques: ${attackPatterns.length}`);
      console.log(`  Mitigations: ${mitigations.length}`);
      console.log(`  Relationships: ${relationships.length}`);

      // Process techniques
      for (const technique of attackPatterns) {
        try {
          const externalRef = technique.external_references?.find(
            (ref: any) => ref.source_name === "mitre-attack"
          );
          const externalId = externalRef?.external_id || "";

          // Store for relationship mapping
          allTechniques.set(technique.id, externalId);

          const tactics =
            technique.kill_chain_phases
              ?.filter((phase: any) =>
                [
                  "mitre-attack",
                  "mitre-mobile-attack",
                  "mitre-ics-attack",
                ].includes(phase.kill_chain_name)
              )
              .map((phase: any) => phase.phase_name) || [];

          const values = [
            sqliteValue(technique.id, "string"),
            sqliteValue(externalId, "string"),
            sqliteValue(technique.name, "string"),
            sqliteValue(technique.description, "string"),
            sqliteValue(technique.x_mitre_detection, "string"),
            sqliteValue([], "json"), // procedure_examples
            sqliteValue(technique.x_mitre_permissions_required, "json"),
            sqliteValue(technique.x_mitre_user_interaction, "string"),
            sqliteValue(technique.x_mitre_platforms, "json"),
            sqliteValue(technique.x_mitre_effective_permissions, "json"),
            sqliteValue(technique.x_mitre_remote_support, "boolean"),
            sqliteValue(technique.x_mitre_network_requirements, "boolean"),
            sqliteValue(technique.x_mitre_impact_type, "json"),
            sqliteValue(technique.x_mitre_domains, "json"),
            sqliteValue(technique.x_mitre_is_subtechnique, "boolean"),
            sqliteValue(tactics, "json"),
            sqliteValue(technique.x_mitre_data_sources, "json"),
            sqliteValue(technique.x_mitre_defenses_bypassed, "json"),
            sqliteValue(technique.x_mitre_system_requirements, "json"),
            sqliteValue(technique.x_mitre_attack_complexity, "string"),
            sqliteValue(technique.x_mitre_version, "string"),
            sqliteValue(technique.created, "string"),
            sqliteValue(technique.modified, "string"),
            sqliteValue(technique.revoked, "boolean"),
            sqliteValue(technique.x_mitre_deprecated, "boolean"),
          ];

          insertTechnique.run(...values);
          techniqueSuccess++;
        } catch (error) {
          console.error(`Error inserting technique ${technique.id}:`, error);
        }
      }

      // Process mitigations
      for (const mitigation of mitigations) {
        try {
          const externalRef = mitigation.external_references?.find(
            (ref: any) => ref.source_name === "mitre-attack"
          );
          const externalId = externalRef?.external_id || "";

          // Store for relationship mapping
          allMitigations.set(mitigation.id, externalId);

          const values = [
            sqliteValue(mitigation.id, "string"),
            sqliteValue(externalId, "string"),
            sqliteValue(mitigation.name, "string"),
            sqliteValue(mitigation.description, "string"),
            sqliteValue(mitigation.x_mitre_platforms, "json"),
            sqliteValue(mitigation.x_mitre_domains, "json"),
            sqliteValue(mitigation.x_mitre_version, "string"),
            sqliteValue(mitigation.created, "string"),
            sqliteValue(mitigation.modified, "string"),
            sqliteValue(mitigation.revoked, "boolean"),
            sqliteValue(mitigation.x_mitre_deprecated, "boolean"),
          ];

          insertMitigation.run(...values);
          mitigationSuccess++;
        } catch (error) {
          console.error(`Error inserting mitigation ${mitigation.id}:`, error);
        }
      }

      // Process relationships - FIXED: correct technique/mitigation mapping
      for (const relationship of relationships) {
        try {
          // CORRECT mapping: source_ref is mitigation, target_ref is technique
          insertTechMitRelation.run(
            sqliteValue(relationship.target_ref, "string"), // technique_id
            sqliteValue(relationship.source_ref, "string"), // mitigation_id
            sqliteValue(relationship.description, "string")
          );
          relationshipSuccess++;
        } catch (error) {
          console.error(`Error inserting relationship:`, error);
        }
      }

      totalTechniques += attackPatterns.length;
      totalMitigations += mitigations.length;
      totalRelationships += relationships.length;

      collectionBar.update(i + 1, {
        collection: `${collection.name} complete`,
      });
    } catch (error) {
      console.error(`\nError syncing ${collection.name}:`, error);
    }
  }

  collectionBar.stop();
  console.log(`\n ---- MITRE Sync Complete ----`);
  console.log(`  Techniques: ${techniqueSuccess}/${totalTechniques}`);
  console.log(`  Mitigations: ${mitigationSuccess}/${totalMitigations}`);
  console.log(`  Relationships: ${relationshipSuccess}/${totalRelationships}`);
}

// ===== Types for NVD API (minimal but safe) =====
interface NvdCvssDataV31 {
  baseScore?: number;
  vectorString?: string;
  attackVector?: string;
  attackComplexity?: string;
  privilegesRequired?: string;
  userInteraction?: string;
  scope?: string;
  confidentialityImpact?: string;
  integrityImpact?: string;
  availabilityImpact?: string;
}

interface NvdCvssMetricV31 {
  cvssData?: NvdCvssDataV31;
  exploitabilityScore?: number;
  impactScore?: number;
}

interface NvdCvssDataV2 {
  baseScore?: number;
  vectorString?: string;
  accessVector?: string;
  accessComplexity?: string;
  authentication?: string;
  confidentialityImpact?: string;
  integrityImpact?: string;
  availabilityImpact?: string;
}

interface NvdCvssMetricV2 {
  cvssData?: NvdCvssDataV2;
  exploitabilityScore?: number;
  impactScore?: number;
}

interface NvdReference {
  url: string;
  tags?: string[];
}

interface NvdWeaknessDesc {
  value?: string;
}
interface NvdWeakness {
  description?: NvdWeaknessDesc[];
}

interface NvdCve {
  id: string;
  published?: string;
  lastModified?: string;
  vulnStatus?: string;
  descriptions?: { value?: string }[];
  metrics?: {
    cvssMetricV31?: NvdCvssMetricV31[];
    cvssMetricV2?: NvdCvssMetricV2[];
  };
  references?: NvdReference[];
  configurations?: unknown;
  weaknesses?: NvdWeakness[];
}

interface NvdVulnerabilityItem {
  cve: NvdCve;
}

interface NvdResponse {
  totalResults?: number;
  vulnerabilities?: NvdVulnerabilityItem[];
}

// ===== CVE Sync — fixed for NVD v2.0 constraints =====
const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const NVD_WINDOW_DAYS = 120; // NVD hard limit per request window
const NVD_RESULTS_PER_PAGE = 2000; // Up to 5000 allowed
const NVD_RETRY_ATTEMPTS = 3;

/** Format to 'YYYY-MM-DDTHH:mm:ss.SSSZ' */
function isoZ(d: string | number | Date): string {
  return new Date(d).toISOString(); // ends with 'Z'
}

/** Yield consecutive ≤120-day windows between startISO and endISO (inclusive) */
function* dateWindows(
  startISO: string,
  endISO: string,
  stepDays: number = NVD_WINDOW_DAYS
): Generator<[string, string], void, unknown> {
  let s = new Date(startISO);
  const e = new Date(endISO);
  const dayMs = 24 * 60 * 60 * 1000;

  while (s <= e) {
    const wEnd = new Date(
      Math.min(e.getTime(), s.getTime() + stepDays * dayMs - 1)
    );
    yield [isoZ(s), isoZ(wEnd)];
    s = new Date(wEnd.getTime() + 1);
  }
}

/** Fetch JSON from NVD with retries/backoff for 429/5xx */
async function fetchNvdJson(
  params: Record<string, string>
): Promise<NvdResponse> {
  const qs = new URLSearchParams(params).toString();
  const url = `${NVD_BASE}?${qs}`;

  for (let attempt = 0; attempt < NVD_RETRY_ATTEMPTS; attempt++) {
    const res = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": "Mozilla/5.0 (compatible; ThreatIntelSystem/1.0)",
        ...(process.env.NVD_API_KEY
          ? { apiKey: process.env.NVD_API_KEY as string }
          : {}),
      },
    } as RequestInit);

    if (res.status === 429 || res.status >= 500) {
      const backoff = 2000 * (attempt + 1);
      await new Promise((r) => setTimeout(r, backoff));
      continue;
    }
    if (!res.ok) throw new Error(`NVD error ${res.status} for ${url}`);

    // res.json() is unknown by default; cast to NvdResponse
    const data = (await res.json()) as unknown as NvdResponse;
    return data;
  }
  throw new Error(`NVD retries exhausted for ${url}`);
}

// --------- Complete CVE Data Sync (TypeScript safe) ----------
export async function syncCompleteCveData(): Promise<void> {
  console.log("---- Downloading CVE Data (NVD v2.0) ----");

  // Quick connectivity test (no date filters)
  try {
    const ping = await fetch(`${NVD_BASE}?resultsPerPage=1`, {
      headers: {
        Accept: "application/json",
        "User-Agent": "Mozilla/5.0 (compatible; ThreatIntelSystem/1.0)",
        ...(process.env.NVD_API_KEY
          ? { apiKey: process.env.NVD_API_KEY as string }
          : {}),
      },
    } as RequestInit);
    if (!ping.ok) {
      console.error("CVE API not accessible, skipping CVE sync");
      return;
    }
  } catch {
    console.error("CVE API connection failed, skipping CVE sync");
    return;
  }

  const insertCve = db.prepare(`
    INSERT OR REPLACE INTO cve_vulnerabilities (
      cve_id, description, published, last_modified, vuln_status,
      cvss_v31_score, cvss_v31_vector, cvss_v31_attack_vector, cvss_v31_attack_complexity,
      cvss_v31_privileges_required, cvss_v31_user_interaction, cvss_v31_scope,
      cvss_v31_confidentiality_impact, cvss_v31_integrity_impact, cvss_v31_availability_impact,
      cvss_v31_exploitability_score, cvss_v31_impact_score,
      cvss_v2_score, cvss_v2_vector, cvss_v2_access_vector, cvss_v2_access_complexity,
      cvss_v2_authentication, cvss_v2_confidentiality_impact, cvss_v2_integrity_impact,
      cvss_v2_availability_impact, cvss_v2_exploitability_score, cvss_v2_impact_score,
      attack_vector, network_requirements, platforms, affected_products,
      weakness, reference_urls, cpe_configurations
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  // Years to sync (full-year coverage via ≤120-day windows)
  const years: number[] = [2024]; // adjust or compute dynamically
  let cveSuccess = 0;

  for (const year of years) {
    const yearStart = `${year}-01-01T00:00:00.000Z`;
    const yearEnd = `${year}-12-31T23:59:59.999Z`;

    console.log(`Processing CVEs last-modified in ${year}...`);

    // Build window list upfront so we can show a window-level progress bar
    const windows: [string, string][] = Array.from(
      dateWindows(yearStart, yearEnd)
    );

    // Window-level bar
    const winBar = new cliProgress.SingleBar({
      format: `NVD ${year} windows |{bar}| {percentage}% | {value}/{total} windows | {label}`,
      barCompleteChar: "█",
      barIncompleteChar: "░",
      hideCursor: true,
    });
    winBar.start(windows.length, 0, { label: "starting..." });

    for (let w = 0; w < windows.length; w++) {
      const [winStart, winEnd] = windows[w];

      // Per-window records bar (initialized once we know totalResults)
      let recBar: cliProgress.SingleBar | null = null;
      let totalForWindow = 0;
      let processedForWindow = 0;

      let startIndex = 0;

      while (true) {
        const params: Record<string, string> = {
          lastModStartDate: winStart,
          lastModEndDate: winEnd,
          startIndex: String(startIndex),
          resultsPerPage: String(NVD_RESULTS_PER_PAGE),
        };

        let data: NvdResponse;
        try {
          data = await fetchNvdJson(params);
        } catch (e: unknown) {
          const msg = e instanceof Error ? e.message : String(e);
          console.error(msg);
          break; // move to next window
        }

        const vulns = data.vulnerabilities ?? [];

        // Init per-window bar the first time we have totals
        if (!recBar) {
          totalForWindow = data.totalResults ?? 0;
          recBar = new cliProgress.SingleBar({
            format: `  {label} |{bar}| {percentage}% | {value}/{total} CVEs`,
            barCompleteChar: "█",
            barIncompleteChar: "░",
            hideCursor: true,
          });
          recBar.start(totalForWindow || 1, 0, {
            label: `${winStart.slice(0, 10)} → ${winEnd.slice(0, 10)}`,
          });
        }

        if (vulns.length === 0) break;

        for (const item of vulns) {
          try {
            const cve = item.cve;
            const cvss31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
            const cvss31Meta = cve.metrics?.cvssMetricV31?.[0];
            const cvss2 = cve.metrics?.cvssMetricV2?.[0]?.cvssData;
            const cvss2Meta = cve.metrics?.cvssMetricV2?.[0];

            const attackVector =
              cvss31?.attackVector || cvss2?.accessVector || "UNKNOWN";
            const networkRequirements = attackVector === "NETWORK";

            const weaknesses =
              cve.weaknesses?.flatMap((w) =>
                (w.description ?? []).map((d) => d.value).filter(Boolean)
              ) ?? [];

            const references =
              (cve.references ?? []).map((r) => ({
                url: r.url,
                tags: r.tags,
              })) ?? [];

            const values: unknown[] = [
              sqliteValue(cve.id, "string"),
              sqliteValue(cve.descriptions?.[0]?.value, "string"),
              sqliteValue(cve.published, "string"),
              sqliteValue(cve.lastModified, "string"),
              sqliteValue(cve.vulnStatus, "string"),
              cvss31?.baseScore ?? null,
              sqliteValue(cvss31?.vectorString, "string"),
              sqliteValue(cvss31?.attackVector, "string"),
              sqliteValue(cvss31?.attackComplexity, "string"),
              sqliteValue(cvss31?.privilegesRequired, "string"),
              sqliteValue(cvss31?.userInteraction, "string"),
              sqliteValue(cvss31?.scope, "string"),
              sqliteValue(cvss31?.confidentialityImpact, "string"),
              sqliteValue(cvss31?.integrityImpact, "string"),
              sqliteValue(cvss31?.availabilityImpact, "string"),
              cvss31Meta?.exploitabilityScore ?? null,
              cvss31Meta?.impactScore ?? null,
              cvss2?.baseScore ?? null,
              sqliteValue(cvss2?.vectorString, "string"),
              sqliteValue(cvss2?.accessVector, "string"),
              sqliteValue(cvss2?.accessComplexity, "string"),
              sqliteValue(cvss2?.authentication, "string"),
              sqliteValue(cvss2?.confidentialityImpact, "string"),
              sqliteValue(cvss2?.integrityImpact, "string"),
              sqliteValue(cvss2?.availabilityImpact, "string"),
              cvss2Meta?.exploitabilityScore ?? null,
              cvss2Meta?.impactScore ?? null,
              sqliteValue(attackVector, "string"),
              sqliteValue(networkRequirements, "boolean"),
              sqliteValue([], "json"), // platforms (optional: derive from CPEs)
              sqliteValue([], "json"), // affected_products
              sqliteValue(weaknesses, "json"),
              sqliteValue(references, "json"),
              sqliteValue(cve.configurations ?? [], "json"),
            ];

            insertCve.run(...values);
            cveSuccess++;
            processedForWindow++;
          } catch (err: unknown) {
            const idSafe = item?.cve?.id ?? "(unknown CVE id)";
            const msg = err instanceof Error ? err.message : String(err);
            console.error(`Error inserting CVE ${idSafe}: ${msg}`);
          }
        }

        // Update per-window progress
        if (recBar) {
          recBar.update(
            Math.min(processedForWindow, totalForWindow || processedForWindow)
          );
        }

        startIndex += NVD_RESULTS_PER_PAGE;

        // Polite pacing to avoid 429 rate limits
        await new Promise((r) => setTimeout(r, 1500));

        if (startIndex >= (data.totalResults ?? 0)) break;
      }

      if (recBar) recBar.stop();

      // Advance window-level bar
      winBar.update(w + 1, {
        label: `${winStart.slice(0, 10)} → ${winEnd.slice(0, 10)} done`,
      });
    }

    winBar.stop();
  }

  console.log(`CVE sync complete: ${cveSuccess} vulnerabilities`);
}

// -------------------- Analysis session (unchanged) --------------------
export function initializeAnalysisSession(): void {
  const sessionId = `sync-${new Date().toISOString()}`;
  const insertSession = db.prepare(`
    INSERT INTO analysis_sessions (
      session_id, files_analyzed, mitre_techniques_found, cve_vulnerabilities_found, 
      risk_score, report_data
    ) VALUES (?, ?, ?, ?, ?, ?)
  `);

  const mitreCount = db
    .prepare("SELECT COUNT(*) as count FROM mitre_techniques")
    .get() as { count: number };
  const cveCount = db
    .prepare("SELECT COUNT(*) as count FROM cve_vulnerabilities")
    .get() as { count: number };

  insertSession.run(
    sessionId,
    "MITRE ATT&CK and CVE Database Sync",
    JSON.stringify({ total_techniques: mitreCount.count }),
    JSON.stringify({ total_cves: cveCount.count }),
    0.0,
    JSON.stringify({
      sync_date: new Date().toISOString(),
      data_sources: ["MITRE ATT&CK", "NVD CVE"],
      status: "complete",
    })
  );

  console.log(`Analysis session created: ${sessionId}`);
}

// -------------------- Main setup (unchanged) --------------------
export async function setupCompleteDatabase(): Promise<void> {
  console.log("----- Complete Database Setup -----");
  try {
    // Check for jq (as in your original)
    try {
      await execAsync("jq --version");
    } catch (error) {
      console.error("jq is required. Install with: brew install jq");
      return;
    }

    // 1. Initialize database schema
    initializeDatabase();

    // 2. Sync complete MITRE data
    await syncCompleteMitreData();

    // 3. Sync CVE data (fixed)
    await syncCompleteCveData();

    // 4. Create analysis session
    initializeAnalysisSession();

    // 5. Complete verification
    const techniqueCount = db
      .prepare("SELECT COUNT(*) as count FROM mitre_techniques")
      .get() as { count: number };

    const mitigationCount = db
      .prepare("SELECT COUNT(*) as count FROM mitre_mitigations")
      .get() as { count: number };
    const relationshipCount = db
      .prepare(
        "SELECT COUNT(*) as count FROM technique_mitigation_relationships"
      )
      .get() as { count: number };
    const cveCount = db
      .prepare("SELECT COUNT(*) as count FROM cve_vulnerabilities")
      .get() as { count: number };
    const sessionCount = db
      .prepare("SELECT COUNT(*) as count FROM analysis_sessions")
      .get() as { count: number };

    console.log(`\n ---- Database Complete ----`);
    console.log(`  Techniques: ${techniqueCount.count}`);
    console.log(`  Mitigations: ${mitigationCount.count}`);
    console.log(`  Relationships: ${relationshipCount.count}`);
    console.log(`  CVEs: ${cveCount.count}`);
    console.log(`  Sessions: ${sessionCount.count}`);
    console.log(` ---- Ready for AI Agents ----`);
  } catch (error) {
    console.error("Setup failed:", error);
  } finally {
    db.close();
  }
}

// -------------------- Entrypoint (unchanged) --------------------
if (require.main === module) {
  setupCompleteDatabase();
}
