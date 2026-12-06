const vscode = require("vscode");
const { execFile } = require("child_process");

/** @type {vscode.DiagnosticCollection} */
let diagnosticCollection;
/** @type {Map<string, Array<object>>} */
const findingsByUri = new Map();

function mapSeverity(sev) {
  switch ((sev || "").toLowerCase()) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function scanDocument(doc) {
  if (!doc || doc.uri.scheme !== "file" || doc.isUntitled) {
    return;
  }
  const cfg = vscode.workspace.getConfiguration("vibegate");
  const exe = cfg.get("executablePath") || "vibegate";
  const filePath = doc.uri.fsPath;

  execFile(
    exe,
    ["scan", filePath, "--json", "--no-ai"],
    { timeout: 60000, maxBuffer: 4 * 1024 * 1024 },
    (err, stdout) => {
      if (!stdout || !stdout.trim()) {
        return;
      }
      let report;
      try {
        report = JSON.parse(stdout);
      } catch (_parseErr) {
        return;
      }
      const findings = (report.findings || []).filter(
        (f) => !f.suppressed && !f.dismissed
      );
      findingsByUri.set(doc.uri.toString(), findings);

      const diags = findings.map((f) => {
        const startLine = Math.max(0, (f.start_line || 1) - 1);
        const endLine = Math.max(startLine, (f.end_line || startLine + 1) - 1);
        const range = new vscode.Range(startLine, 0, endLine, 200);
        const msg = `[${(f.severity || "info").toUpperCase()}] ${f.title} — ${f.remediation || f.explanation || ""}`;
        const d = new vscode.Diagnostic(range, msg, mapSeverity(f.severity));
        d.source = "VibeGate";
        d.code = f.rule_id || f.id;
        return d;
      });
      diagnosticCollection.set(doc.uri, diags);
    }
  );
}

class VibeGateCodeActionProvider {
  provideCodeActions(document, range) {
    const findings = findingsByUri.get(document.uri.toString()) || [];
    const actions = [];
    for (const f of findings) {
      const startLine = Math.max(0, (f.start_line || 1) - 1);
      const endLine = Math.max(startLine, (f.end_line || startLine + 1) - 1);
      if (range.start.line >= startLine && range.start.line <= endLine) {
        if (f.suggested_patch) {
          const fixAction = new vscode.CodeAction(
            `VibeGate: Apply Safe Fix (${f.rule_id})`,
            vscode.CodeActionKind.QuickFix
          );
          fixAction.command = {
            command: "vibegate.applyFix",
            title: "Apply VibeGate Safe Fix",
            arguments: [document.uri, f],
          };
          actions.push(fixAction);
        }
      }
    }
    return actions;
  }
}

function activate(context) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("vibegate");
  context.subscriptions.push(diagnosticCollection);

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const scanOnSave = vscode.workspace.getConfiguration("vibegate").get("scanOnSave", true);
      if (scanOnSave) {
        scanDocument(doc);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("vibegate.scanFile", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) {
        scanDocument(editor.document);
        vscode.window.showInformationMessage("VibeGate: Scanning current file...");
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("vibegate.applyFix", async (uri) => {
      const cfg = vscode.workspace.getConfiguration("vibegate");
      const exe = cfg.get("executablePath") || "vibegate";
      const filePath = uri && uri.fsPath ? uri.fsPath : (vscode.window.activeTextEditor ? vscode.window.activeTextEditor.document.uri.fsPath : "");
      if (!filePath) return;
      execFile(exe, ["scan", filePath, "--auto-fix", "--no-ai", "--no-tui"], { timeout: 60000 }, () => {
        if (vscode.window.activeTextEditor) {
          scanDocument(vscode.window.activeTextEditor.document);
        }
      });
    })
  );

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      [{ language: "python" }, { language: "javascript" }, { language: "typescript" }],
      new VibeGateCodeActionProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    )
  );
}

function deactivate() {
  if (diagnosticCollection) {
    diagnosticCollection.dispose();
  }
}

module.exports = { activate, deactivate };

