import * as vscode from 'vscode';
import { InvestigationReport } from '../types';
import { toMarkdown } from '../export/markdown';
import { renderHtml } from './reportTemplate';

const panels = new Map<string, vscode.WebviewPanel>();

export function showReportPanel(
  report: InvestigationReport,
  onRefresh: () => Promise<void>,
): void {
  const key = report.target.id;
  let panel = panels.get(key);

  if (panel) {
    panel.reveal(vscode.ViewColumn.Active);
  } else {
    panel = vscode.window.createWebviewPanel(
      'osintRecon.report',
      `OSINT: ${report.target.value}`,
      vscode.ViewColumn.Active,
      { enableScripts: true, retainContextWhenHidden: true },
    );
    panels.set(key, panel);
    panel.onDidDispose(() => panels.delete(key));

    panel.webview.onDidReceiveMessage(async (message) => {
      if (message.type === 'refresh') {
        await onRefresh();
      } else if (message.type === 'export') {
        await exportReport(report, message.format);
      }
    });
  }

  panel.webview.html = renderHtml(report);
}

export function updateReportPanel(report: InvestigationReport): void {
  const panel = panels.get(report.target.id);
  if (panel) {
    panel.webview.html = renderHtml(report);
  }
}

async function exportReport(report: InvestigationReport, format: 'markdown' | 'json'): Promise<void> {
  const ext = format === 'markdown' ? 'md' : 'json';
  const content = format === 'markdown' ? toMarkdown(report) : JSON.stringify(report, null, 2);

  const uri = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(`osint-recon-${report.target.value}.${ext}`),
    filters: format === 'markdown' ? { Markdown: ['md'] } : { JSON: ['json'] },
  });
  if (!uri) return;

  await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
  vscode.window.showInformationMessage(`OSINT Recon report exported to ${uri.fsPath}`);
}
