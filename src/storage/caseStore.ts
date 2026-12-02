import * as vscode from 'vscode';
import { InvestigationReport, Target } from '../types';

const KEY_TARGETS = 'osintRecon.targets';
const KEY_REPORTS = 'osintRecon.reports';

export class CaseStore {
  constructor(private readonly memento: vscode.Memento) {}

  getTargets(): Target[] {
    return this.memento.get<Target[]>(KEY_TARGETS, []);
  }

  getReport(targetId: string): InvestigationReport | undefined {
    const reports = this.memento.get<Record<string, InvestigationReport>>(KEY_REPORTS, {});
    return reports[targetId];
  }

  async upsertTarget(target: Target): Promise<void> {
    const targets = this.getTargets();
    const existingIdx = targets.findIndex((t) => t.id === target.id);
    if (existingIdx >= 0) {
      targets[existingIdx] = target;
    } else {
      targets.unshift(target);
    }
    await this.memento.update(KEY_TARGETS, targets);
  }

  async saveReport(report: InvestigationReport): Promise<void> {
    const reports = this.memento.get<Record<string, InvestigationReport>>(KEY_REPORTS, {});
    reports[report.target.id] = report;
    await this.memento.update(KEY_REPORTS, reports);
  }

  async removeTarget(targetId: string): Promise<void> {
    const targets = this.getTargets().filter((t) => t.id !== targetId);
    await this.memento.update(KEY_TARGETS, targets);

    const reports = this.memento.get<Record<string, InvestigationReport>>(KEY_REPORTS, {});
    delete reports[targetId];
    await this.memento.update(KEY_REPORTS, reports);
  }

  async clearAll(): Promise<void> {
    await this.memento.update(KEY_TARGETS, []);
    await this.memento.update(KEY_REPORTS, {});
  }
}
