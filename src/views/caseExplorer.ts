import * as vscode from 'vscode';
import { CaseStore } from '../storage/caseStore';
import { Target } from '../types';

const TYPE_ICON: Record<string, string> = {
  domain: 'globe',
  ip: 'server',
  email: 'mail',
  username: 'account',
  unknown: 'question',
};

export class TargetTreeItem extends vscode.TreeItem {
  constructor(public readonly target: Target, lastRunLabel: string) {
    super(target.value, vscode.TreeItemCollapsibleState.None);
    this.description = `${target.type} · ${lastRunLabel}`;
    this.contextValue = 'osintTarget';
    this.iconPath = new vscode.ThemeIcon(TYPE_ICON[target.type] ?? 'question');
    this.command = {
      command: 'osintRecon.openReport',
      title: 'Open Report',
      arguments: [target],
    };
    this.tooltip = `${target.type.toUpperCase()}: ${target.value}`;
  }
}

export class CaseExplorerProvider implements vscode.TreeDataProvider<TargetTreeItem> {
  private readonly onDidChangeTreeDataEmitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.onDidChangeTreeDataEmitter.event;

  constructor(private readonly store: CaseStore) {}

  refresh(): void {
    this.onDidChangeTreeDataEmitter.fire();
  }

  getTreeItem(element: TargetTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(): TargetTreeItem[] {
    const targets = this.store.getTargets();
    return targets.map((t) => {
      const report = this.store.getReport(t.id);
      const label = report ? new Date(report.finishedAt).toLocaleString() : 'not yet run';
      return new TargetTreeItem(t, label);
    });
  }
}
