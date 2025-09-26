// scripts/test-file-intake.ts
import {
  UniversalFileIntakeAgent,
  UploadedFile,
  LlmClassificationResult,
} from "../src/app/api/agents/file-processor/universal-file-intake-agent";
import * as XLSX from "xlsx";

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
  Interviewee: The control room operator saw a suspicious firmware update notification.
  Q: Was the OT intrusion detection system triggered?
  A: Yes, the IDS flagged a Modbus anomaly on the plant network.`,
    },
    {
      filename: "mobile-policy.json",
      mimeType: "application/json",
      data: JSON.stringify(
        {
          title: "OT Mobile Device Policy",
          frameworks: ["NIST 800-82", "ISA/IEC 62443"],
          controls: [
            {
              id: "MDM-1",
              requirement: "All handhelds enrolled in MDM",
              status: "implemented",
            },
            {
              id: "BYOD-2",
              requirement: "No BYOD on control network",
              status: "enforced",
            },
          ],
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
  Evidence: MDM screenshots
  Risk Rating: Medium`,
    },
  ],
  "Transcript without clear keywords (fallback to top lines)": [
    {
      filename: "shift-briefing.txt",
      mimeType: "text/plain",
      data: `Monday shift update.
  Operators discussed routine maintenance and personnel scheduling.
  No explicit security actions recorded.`,
    },
  ],
  "Corrupted JSON and Base64 upload": [
    {
      filename: "broken-config.json",
      mimeType: "application/json",
      data: `{"title": "Broken JSON", "controls": [invalid}`,
    },
    {
      filename: "base64-mobile.csv",
      encoding: "base64",
      data: Buffer.from("Device,Vendor\nHandheld,Zebra\nPhone,Apple").toString(
        "base64"
      ),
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
  "Unknown junk file": [
    {
      filename: "random.txt",
      mimeType: "text/plain",
      data: "Lorem ipsum dolor sit amet. No security context here.",
    },
  ],
  "Empty submission": [],
};

(async () => {
  const agent = new UniversalFileIntakeAgent({
    llmClassifier: async (input) => {
      const prompt = `You are classifying an uploaded document for a threat intelligence pipeline.
Filename: ${input.originalName}
MIME: ${input.mimeType}
Preview:
${input.textPreview}
Respond with JSON: {"category":"assets|transcripts|questionnaires|unknown","questionnaireSubtype":"policy|assessment|other","confidence":0-1}`;

      const resp = await fetch("http://localhost:11434/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "qwen2.5:14b",
          prompt,
          stream: false,
          options: { temperature: 0.2 },
        }),
      });

      const { response } = await resp.json();
      try {
        if (!response || typeof response !== "string") {
          return undefined;
        }
        const match = response.match(/\{[\s\S]*\}/);
        if (!match) {
          return undefined;
        }
        const parsed = JSON.parse(match[0]) as LlmClassificationResult;
        return parsed;
      } catch (error) {
        console.warn("Failed to parse LLM response", error);
        return undefined;
      }
    },
    llmConfidenceThreshold: 0.65,
  });

  for (const [label, files] of Object.entries(scenarios)) {
    console.log("\n=== Scenario:", label, "===\n");
    const summary = await agent.process(files);

    console.log("processingStatus:", summary.processingStatus);
    console.log("missingFileTypes:", summary.missingFileTypes);
    console.log("userQuestions:", summary.userQuestions);

    summary.filesProcessed.forEach((doc, idx) => {
      console.log(`  [${idx + 1}] ${doc.originalName}`);
      console.log("     category:", doc.category);
      console.log("     detectedMimeType:", doc.detectedMimeType);
      console.log("     agentRouting:", doc.agentRouting);
      console.log("     questionnaireSubtype:", doc.questionnaireSubtype);
      console.log("     metadata:", doc.metadata);
      if (doc.warnings.length) {
        console.log("     warnings:", doc.warnings);
      }
      console.log(
        "     text preview:",
        doc.text.slice(0, 120).replace(/\n/g, "\\n"),
        "...\n"
      );
    });
  }
})();
