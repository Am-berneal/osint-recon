import * as vscode from 'vscode';
import { CaseStore } from './storage/caseStore';
import { CaseExplorerProvider } from './views/caseExplorer';
import { showReportPanel } from './views/reportPanel';
import { investigateTarget } from './services/investigator';
import { makeTarget } from './utils/target';
import { setApiKeysCommand } from './commands/apiKeys';
import { Target } from './types';
import { toMarkdown } from './export/markdown';

export function activate(context: vscode.ExtensionContext): void {
  const store = new CaseStore(context.globalState);
  const treeProvider = new CaseExplorerProvider(store);

  vscode.window.registerTreeDataProvider('osintRecon.caseExplorer', treeProvider);

  async function runInvestigation(target: Target): Promise<void> {
    await store.upsertTarget(target);
    treeProvider.refresh();

    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `OSINT Recon: investigating ${target.value}`,
        cancellable: false,
      },
      async (progress) => {
        const report = await investigateTarget(target, context.secrets, (msg) => {
          progress.report({ message: msg });
        });
        await store.saveReport(report);
        treeProvider.refresh();
        showReportPanel(report, () => runInvestigation(target));
      },
    );
  }

  context.subscriptions.push(
    vscode.commands.registerCommand('osintRecon.investigateTarget', async () => {
      const input = await vscode.window.showInputBox({
        prompt: 'Enter a domain, IP address, or email to investigate',
        placeHolder: 'example.com, 8.8.8.8, user@example.com',
        ignoreFocusOut: true,
      });
      if (!input) return;

      const target = makeTarget(input);
      if (target.type === 'unknown') {
        vscode.window.showWarningMessage(
          `OSINT Recon couldn't tell what "${input}" is. Supported: domain, IP, email, username.`,
        );
        return;
      }
      await runInvestigation(target);
    }),

    vscode.commands.registerCommand('osintRecon.investigateSelection', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.selection.isEmpty) {
        vscode.window.showWarningMessage('Select a domain, IP, email, or username first.');
        return;
      }
      const selectedText = editor.document.getText(editor.selection).trim();
      const target = makeTarget(selectedText);
      if (target.type === 'unknown') {
        vscode.window.showWarningMessage(`OSINT Recon couldn't identify "${selectedText}" as a valid target.`);
        return;
      }
      await runInvestigation(target);
    }),

    vscode.commands.registerCommand('osintRecon.openReport', async (target: Target) => {
      const report = store.getReport(target.id);
      if (!report) {
        await runInvestigation(target);
        return;
      }
      showReportPanel(report, () => runInvestigation(target));
    }),

    vscode.commands.registerCommand('osintRecon.refreshTarget', async (item: { target: Target }) => {
      await runInvestigation(item.target);
    }),

    vscode.commands.registerCommand('osintRecon.removeTarget', async (item: { target: Target }) => {
      await store.removeTarget(item.target.id);
      treeProvider.refresh();
    }),

    vscode.commands.registerCommand('osintRecon.newCase', async () => {
      const confirm = await vscode.window.showWarningMessage(
        'Start a new case file? This clears all current targets and reports from the sidebar (API keys are kept).',
        { modal: true },
        'Clear Case File',
      );
      if (confirm === 'Clear Case File') {
        await store.clearAll();
        treeProvider.refresh();
      }
    }),

    vscode.commands.registerCommand('osintRecon.exportCase', async () => {
      const targets = store.getTargets();
      if (targets.length === 0) {
        vscode.window.showInformationMessage('No investigated targets to export yet.');
        return;
      }
      const format = await vscode.window.showQuickPick(['Markdown', 'JSON'], {
        placeHolder: 'Export format',
      });
      if (!format) return;

      const reports = targets.map((t) => store.getReport(t.id)).filter(Boolean);
      const content =
        format === 'Markdown'
          ? reports.map((r) => toMarkdown(r!)).join('\n\n---\n\n')
          : JSON.stringify(reports, null, 2);

      const uri = await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(`osint-recon-case.${format === 'Markdown' ? 'md' : 'json'}`),
      });
      if (!uri) return;

      await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
      vscode.window.showInformationMessage(`Case file exported to ${uri.fsPath}`);
    }),

    vscode.commands.registerCommand('osintRecon.setApiKeys', async () => {
      await setApiKeysCommand(context.secrets);
    }),
  );
}

export function deactivate(): void {
  // No background resources to tear down — all state lives in globalState/secrets.
}
