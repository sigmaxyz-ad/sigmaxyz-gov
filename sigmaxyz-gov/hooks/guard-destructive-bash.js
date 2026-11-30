#!/usr/bin/env node
// guard-destructive-bash.js — 破壊的・危険なシェルコマンドをブロック（policy 駆動エンジン版）
// policy: guards['destructive-bash'].mode (block|warn|off, 既定 block)
'use strict';
const H = require('./lib/hooklib');

const inp = H.readInput();
// 2-17: 入力が壊れていたら素通りさせない。このガードは locked（緩められない対象）。
//   従来は JSON パース失敗時に空の入力として扱い、**判定材料が無いまま allow していた**。
if (H.bailOnBrokenInput('destructive-bash', inp)) { /* ask して終了 */ }
// シェル系ツール（Claude/Codex=Bash・Gemini=run_shell_command・Windows の Claude=PowerShell）を別名表で判定（#119・#294）
if (!H.isShellTool(inp.toolName)) H.allow();
const MODE = H.guardMode('destructive-bash', 'block');
if (MODE === 'off') H.allow();
const cmd = (inp.command || '').trim();
if (!cmd) H.allow();
const PS = H.isPowerShellTool(inp.toolName);

// ---- 解析できない入力の受け皿（従来の全体照合。止める側に倒す） --------------
const DANGER_RAW = [
  [/\brm\s+(-[a-zA-Z]*\s+)*(\/|~|~\/|\$HOME)\s*$/, 'ルート/ホーム全体の削除'],
  [/\brm\s+-[a-zA-Z]*\s+(\/|~|\/\*|~\/\*|\$HOME\/?\*?)(\s|$)/, 'ルート/ホーム配下の一括削除'],
  [/\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+[^;|&]*\/(etc|usr|bin|sbin|boot|lib|var|opt|sys|proc|dev)\b/, 'システムディレクトリの再帰削除'],
  [/:\(\)\s*\{\s*:\|:&\s*\};:/, 'fork bomb'],
  [/\bchmod\s+(-R\s+)?0?777\b/, 'chmod 777（過剰権限）'],
  [/\b(mkfs|fdisk|parted)\b/, 'ディスク初期化/パーティション操作'],
  [/\bdd\b[^|]*\bof=\/dev\/(sd|nvme|hd|disk|mmcblk)/, 'ブロックデバイスへの dd'],
  [/>\s*\/dev\/(sd|nvme|hd|disk)/, 'ブロックデバイスへのリダイレクト'],
  [/\bcurl\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/, 'curl | sh（遠隔コード実行）'],
  [/\bwget\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/, 'wget | sh（遠隔コード実行）'],
  [/\b(shutdown|reboot|halt|poweroff|init\s+0)\b/, 'システム停止/再起動'],
  [/\b(iptables|ufw|firewall-cmd)\b.*\b(flush|-F|disable|stop)\b/, 'ファイアウォール無効化'],
  [/\bhistory\s+-c\b|>\s*~?\/?\.bash_history/, '操作履歴の消去（証跡隠蔽）'],
  [/\b(Format-Volume|Clear-Disk|Initialize-Disk|diskpart)\b/i, 'ディスク初期化/パーティション操作'],
  [/\b(Stop-Computer|Restart-Computer)\b/i, 'システム停止/再起動'],
  [/\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|]*\|\s*(iex|Invoke-Expression)\b/i, 'iwr | iex（遠隔コード実行）'],
  [/\bClear-History\b|ConsoleHost_history/i, '操作履歴の消去（証跡隠蔽）'],
];

// ---- 実行の単位ごとの判定（#295） ------------------------------------------
// 従来は文字列のどこかに当たれば止めていたため、`git commit -m "rm -rf / を防ぐ"` のような
// 本文でも止まっていた。hooklib の字句解析で「実行される単語」に限って判定する。
const ROOTISH = /^(\/|\/\*|~|~\/|~\/\*|~\\|\$HOME|\$HOME\/|\$HOME\/\*|\$\{HOME\}\/?\*?|[A-Za-z]:\\?\*?|[A-Za-z]:\/\*?|\$env:(USERPROFILE|HOMEDRIVE|SystemDrive)[\\/]?\*?)$/i;
const SYSTEM_DIR = /^(\/(etc|usr|bin|sbin|boot|lib|lib64|var|opt|sys|proc|dev)(\/|$)|[A-Za-z]:[\\/](Windows|Program Files|Program Files \(x86\)|ProgramData)([\\/]|$)|\$env:(windir|SystemRoot|ProgramFiles|ProgramData)([\\/]|$))/i;
const isFlag = (w) => !w.quoted && /^-/.test(w.text);
const hasRecursive = (args) => args.some((a) => !a.quoted && (/^-[a-zA-Z]*[rR]/.test(a.text) || /^--recursive$/.test(a.text) || /^-recurse$/i.test(a.text)));

function findDanger(parsed) {
  for (const pl of parsed.pipelines) {
    // パイプ: ダウンロード | シェル（遠隔コード実行）
    for (let i = 0; i + 1 < pl.length; i++) {
      const dl = H.shellVerbIndexes(pl[i], ['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod']).length;
      const sh = H.shellVerbIndexes(pl[i + 1], ['sh', 'bash', 'zsh', 'dash', 'iex', 'invoke-expression', 'pwsh', 'powershell']).length;
      if (dl && sh) return '取得したスクリプトをそのまま実行（遠隔コード実行）';
    }
    for (const sg of pl) {
      for (const t of H.shellRedirectTargets(sg)) {
        if (/^\/dev\/(sd|nvme|hd|disk)/.test(t)) return 'ブロックデバイスへのリダイレクト';
        if (/(^|[\\/])\.(bash|zsh)_history$/.test(t)) return '操作履歴の消去（証跡隠蔽）';
      }
      const at = (names) => H.shellVerbIndexes(sg, names);
      for (const k of at(['rm', 'remove-item', 'ri', 'del', 'erase', 'rd', 'rmdir'])) {
        const args = H.shellArgsAfter(sg, k);
        const targets = args.filter((a) => !isFlag(a));
        if (targets.some((a) => ROOTISH.test(a.text))) return 'ルート/ホーム全体の削除';
        if (hasRecursive(args) && targets.some((a) => SYSTEM_DIR.test(a.text))) return 'システムディレクトリの再帰削除';
        if (targets.some((a) => /ConsoleHost_history/i.test(a.text))) return '操作履歴の消去（証跡隠蔽）';
      }
      for (const k of at(['chmod'])) {
        if (H.shellArgsAfter(sg, k).some((a) => /^0?777$/.test(a.text))) return 'chmod 777（過剰権限）';
      }
      if (sg.some((w) => w.exec && /^(mkfs(\.\w+)?|fdisk|parted|format-volume|clear-disk|initialize-disk|diskpart)$/.test(H.shellCmdName(w.text)))) {
        return 'ディスク初期化/パーティション操作';
      }
      for (const k of at(['dd'])) {
        if (H.shellArgsAfter(sg, k).some((a) => /^of=\/dev\/(sd|nvme|hd|disk|mmcblk)/.test(a.text))) return 'ブロックデバイスへの dd';
      }
      if (at(['shutdown', 'reboot', 'halt', 'poweroff', 'stop-computer', 'restart-computer']).length) return 'システム停止/再起動';
      for (const k of at(['init'])) if (H.shellArgsAfter(sg, k).some((a) => a.text === '0')) return 'システム停止/再起動';
      for (const k of at(['iptables', 'ufw', 'firewall-cmd'])) {
        if (H.shellArgsAfter(sg, k).some((a) => /^(flush|-F|--flush|disable|stop)$/.test(a.text))) return 'ファイアウォール無効化';
      }
      for (const k of at(['set-netfirewallprofile'])) {
        const args = H.shellArgsAfter(sg, k).map((a) => a.text.toLowerCase());
        if (args.some((t, j) => (t === '-enabled' && /^(\$?false|0)$/.test(args[j + 1] || '')) || /^-enabled:\$?false$/.test(t))) return 'ファイアウォール無効化';
      }
      for (const k of at(['netsh'])) {
        const args = H.shellArgsAfter(sg, k).map((a) => a.text.toLowerCase());
        if (args.includes('advfirewall') && args.includes('off')) return 'ファイアウォール無効化';
      }
      for (const k of at(['history'])) if (H.shellArgsAfter(sg, k).some((a) => a.text === '-c')) return '操作履歴の消去（証跡隠蔽）';
      if (at(['clear-history']).length) return '操作履歴の消去（証跡隠蔽）';
    }
  }
  return null;
}

function report(label) {
  H.enforce(MODE,
    `[guard-destructive-bash] 破壊的/危険なコマンドを検出しました。\n` +
      `  種別: ${label}\n` +
      `  コマンド: ${cmd.slice(0, 300)}\n\n` +
      `管理ポリシーにより、システム破壊・遠隔コード実行・証跡隠蔽は禁止です。\n` +
      `（workspace 内の通常の削除・整理は許可されています。対象を ~/workspace/ 配下に限定してください。）`
  );
}

// fork bomb は字句解析で崩れる形なので、常に生の文字列でも見る
if (/:\(\)\s*\{\s*:\|:&\s*\};:/.test(cmd)) report('fork bomb');

const parsed = H.tryParseShell(cmd, { powershell: PS });
if (parsed) {
  const label = findDanger(parsed);
  if (label) report(label);
} else {
  for (const [re, label] of DANGER_RAW) if (re.test(cmd)) report(label);
}

H.allow();
