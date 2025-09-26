import { ThreatIntelOrchestrator } from "../src/app/api/agents/orchestrator/threat-intel-orchestrator";
import type { UploadedFile } from "../src/app/api/agents/file-processor/universal-file-intake-agent";
import * as XLSX from "xlsx";

const LLM_MODEL = "qwen2:7b-instruct-q4_K_M";

async function llmClient(prompt: string): Promise<string> {
  await new Promise((resolve) => setTimeout(resolve, 250));

  const resp = await fetch("http://localhost:11434/api/generate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: LLM_MODEL,
      prompt,
      stream: false,
      options: { temperature: 0.2 },
    }),
  });

  const payload = await resp.json();

  if ("error" in payload) {
    throw new Error(String(payload.error));
  }

  const text = payload?.response;
  if (typeof text !== "string" || !text.trim()) {
    console.warn("Unexpected LLM payload:", payload);
    return "{}";
  }

  return text;
}

function buildXlsxBuffer() {
  const wb = XLSX.utils.book_new();
  const data = [
    {
      Device: "Remote HMI",
      Vendor: "Siemens",
      Zone: "Zone 2",
      Criticality: "High",
    },
    {
      Device: "Mobile Tablet",
      Vendor: "Zebra",
      Zone: "Zone 3",
      Criticality: "Medium",
    },
  ];
  const ws = XLSX.utils.json_to_sheet(data);
  XLSX.utils.book_append_sheet(wb, ws, "Assets");
  return XLSX.write(wb, { type: "buffer", bookType: "xlsx" });
}

const scenarios: Record<string, UploadedFile[]> = {
  "Transcript with personal names": [
    {
      filename: "ops-briefing.txt",
      mimeType: "text/plain",
      data: `Operations log:
Alice Morgan met with Bob Rivers to review the OT firewall rules.
No configuration changes were made.`,
    },
  ],

  "Happy path (ICS CSV + transcript + questionnaire JSON)": [
    {
      filename: "ics-assets.csv",
      mimeType: "text/csv",
      data: `Device,PLC,IP,Zone,Criticality
Pump Controller,Siemens S7,10.1.10.5,Zone 2,High
Feeder PLC,Rockwell ControlLogix,10.1.11.12,Zone 3,Medium`,
    },
    {
      filename: "incident-transcript.txt",
      mimeType: "text/plain",
      data: `Interviewer: Walk me through the detection on the HMI.
Interviewee: The control room operator saw a suspicious firmware update notification.`,
    },
    {
      filename: "mobile-policy.json",
      mimeType: "application/json",
      data: JSON.stringify(
        {
          title: "OT Mobile Device Policy",
          frameworks: ["NIST 800-82", "ISA/IEC 62443"],
          contacts: ["jane.smith@example.com"],
        },
        null,
        2
      ),
    },
  ],
  "Questionnaire disguised as .log file": [
    {
      filename: "control-review.log",
      mimeType: "text/plain",
      data: `ISA/IEC 62443 Control Checklist
Control: Access Management
Response: Implemented
Evidence: MDM screenshots`,
    },
  ],
  "Excel spreadsheet (XLSX)": [
    {
      filename: "ics-hardware.xlsx",
      mimeType:
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      data: buildXlsxBuffer(),
    },
  ],
};

(async () => {
  const orchestrator = new ThreatIntelOrchestrator({
    llmClient,
    llmConfidenceThreshold: 0.65,
    piiEnableNameRedaction: true,
  });

  for (const [label, files] of Object.entries(scenarios)) {
    console.log("\n=== Scenario:", label, "===\n");
    const { intakeSummary, scrubbedDocuments, redactions } =
      await orchestrator.process(files);

    console.log("Processing status:", intakeSummary.processingStatus);
    console.log("Missing types:", intakeSummary.missingFileTypes);
    console.log("Redaction count:", redactions.length);

    scrubbedDocuments.forEach((doc, idx) => {
      console.log(`  [${idx + 1}] ${doc.originalName}`);
      console.log("     category:", doc.category);
      console.log("     questionnaireSubtype:", doc.questionnaireSubtype);
      console.log("     metadata:", doc.metadata);
      console.log(
        "     filtered preview:",
        doc.filteredText.slice(0, 120).replace(/\n/g, "\\n"),
        "...\n"
      );
    });

    if (redactions.length) {
      console.log("Redactions:");
      redactions.forEach((entry, i) => {
        console.log(
          `  ${i + 1}. type=${entry.type}, replacement=${
            entry.replacement
          }, location=${JSON.stringify(entry.location)}`
        );
      });
    }
  }
})();
