import * as vscode from 'vscode';

const KEY_OPTIONS: { label: string; secretKey: string; settingKey: string; helpUrl: string }[] = [
  {
    label: 'Shodan',
    secretKey: 'osintRecon.shodanApiKey',
    settingKey: 'osintRecon.sources.shodan',
    helpUrl: 'https://account.shodan.io/',
  },
  {
    label: 'VirusTotal',
    secretKey: 'osintRecon.virustotalApiKey',
    settingKey: 'osintRecon.sources.virustotal',
    helpUrl: 'https://www.virustotal.com/gui/my-apikey',
  },
  {
    label: 'Have I Been Pwned',
    secretKey: 'osintRecon.hibpApiKey',
    settingKey: 'osintRecon.sources.hibp',
    helpUrl: 'https://haveibeenpwned.com/API/Key',
  },
];

export async function setApiKeysCommand(secrets: vscode.SecretStorage): Promise<void> {
  const picked = await vscode.window.showQuickPick(
    KEY_OPTIONS.map((o) => ({ label: o.label, description: o.helpUrl, option: o })),
    { placeHolder: 'Select which API key to configure' },
  );
  if (!picked) return;

  const existing = await secrets.get(picked.option.secretKey);
  const value = await vscode.window.showInputBox({
    prompt: `Enter your ${picked.option.label} API key (get one at ${picked.option.helpUrl})`,
    password: true,
    value: existing ? '••••••••' : '',
    ignoreFocusOut: true,
  });

  if (value === undefined) return;
  if (value === '••••••••') return; // user left the masked placeholder, no change

  if (value.trim() === '') {
    await secrets.delete(picked.option.secretKey);
    vscode.window.showInformationMessage(`${picked.option.label} API key removed.`);
    return;
  }

  await secrets.store(picked.option.secretKey, value.trim());

  const enableNow = await vscode.window.showInformationMessage(
    `${picked.option.label} API key saved securely. Enable this source in settings now?`,
    'Enable',
    'Later',
  );
  if (enableNow === 'Enable') {
    const [configSection, ...rest] = picked.option.settingKey.split('.');
    const cfg = vscode.workspace.getConfiguration(configSection);
    await cfg.update(rest.join('.'), true, vscode.ConfigurationTarget.Global);
  }
}
