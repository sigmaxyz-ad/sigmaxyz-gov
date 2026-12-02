#!/usr/bin/env node
// guard-personal-path.js — 書込内容への個人パス/個人名の焼き込みを検知（policy 駆動エンジン版）
// policy: guards['personal-path'].mode (block|warn|off, 既定 warn) / .scan (検査対象ツール, 既定 Write/Edit/NotebookEdit)
'use strict';
const H = require('./lib/hooklib');
const os = require('os');
const path = require('path');

const inp = H.readInput();
const MODE = H.guardMode('personal-path', 'warn');
if (MODE === 'off') H.allow();

// 既定は WRITE 系（Claude=Write/Edit/NotebookEdit・Codex=apply_patch・Gemini=write_file/replace）と
// シェル系。シェルは「実体のある書込み」を含むコマンドのみ検査し、`ls C:\Users\<名>\...` 等の
// 読み取り参照では発火しない（過剰反応の是正）。policy で scan を上書き可。
const SCAN = H.guardParam('personal-path', 'scan', H.WRITE_TOOLS.concat(H.SHELL_TOOLS));
if (!SCAN.includes(inp.toolName)) H.allow();
// 記録・履歴のように個人パスを正当に含む領域は policy(exclude)で対象外にできる。
// 対象ファイルが一意に定まる書込にのみ適用する（シェルは対象が定まらず抜け道になるため除外しない）。
if (!H.isShellTool(inp.toolName) && H.isExcludedPath('personal-path', (inp.filePaths && inp.filePaths.length) ? inp.filePaths : inp.filePath)) H.allow();
// シェルは書込コマンドに限定して検査（heredoc 本体・echo/printf の > リダイレクト・sed -i 等を捕捉しつつ、
// 純粋な読み取りコマンドは検査対象外にして誤検知を防ぐ）。
// apply_patch は hooklib が「追加された行」を content に正規化済み（#119）。
// シェル経由の apply_patch では、切り出した追加行も検査対象に含める（コマンド側からは見えないため）。
const text = H.isShellTool(inp.toolName)
  ? [
      H.bashHasRealWrite(inp.command || '', { powershell: H.isPowerShellTool(inp.toolName) }) ? (inp.command || '') : '',
      inp.patch ? (inp.content || '') : '',
    ].filter(Boolean).join('\n')
  : (inp.content || '');
if (!text.trim()) H.allow();

// #302 項目3: 一時ディレクトリは配布物ではない。書込先がすべて一時ディレクトリなら対象外（Write/Edit 系）。
// 判定は「\ → /」「/c/ → c:/」「.. を畳む」の正規化後に、接頭辞一致で行う（#309 レビュー minor 1・2）。
//   - `<一時>/../workspace/x` のように一時ディレクトリの外へ出るパスは一時扱いにしない
//   - `…/workspace/proj/AppData/Local/Temp/x` のような途中一致は一時扱いにしない
function normTempCandidate(p) {
  let s = String(p || '').replace(/^["']|["']$/g, '').replace(/\\/g, '/');
  s = s.replace(/^\/([a-z])\//i, '$1:/');
  const m = s.match(/^([a-z]:)(\/.*)?$/i);
  const n = m ? m[1] + path.posix.normalize(m[2] || '/') : path.posix.normalize(s);
  return n.replace(/\/+$/, '').toLowerCase();
}
// Windows の既定の一時ディレクトリ（<ドライブ>:/Users/<名>/AppData/Local/Temp）。8.3 短縮形の %TEMP% でも当たるよう、名前の部分は問わない
const TEMP_RE = /^[a-z]:\/users\/[^/]+\/appdata\/local\/temp(?:\/|$)/;
const tempRoots = [os.tmpdir(), process.env.TEMP, process.env.TMP, process.env.TMPDIR]
  .filter(Boolean).map(normTempCandidate).filter(Boolean);
function isTempPath(p) {
  const n = normTempCandidate(p);
  if (!n) return false;
  if (TEMP_RE.test(n)) return true;
  return tempRoots.some((r) => n === r || n.startsWith(r + '/'));
}
if (!H.isShellTool(inp.toolName)) {
  const targets = ((inp.filePaths && inp.filePaths.length) ? inp.filePaths : [inp.filePath]).filter(Boolean);
  if (targets.length && targets.every(isTempPath)) H.allow();
}

// #302 項目3: シェルでは「参照しているだけのパス」を検査から外す。
//   - 一時ディレクトリ（scratchpad など）を指すパス（全社規範で一時的な参照は可）
//   - cd / pushd / Set-Location / git -C の行き先（移動先であって、書き込む中身ではない）
// heredoc 本体や echo の中身に書いた workspace 側の個人パスは、これまでどおり検査する。
const PATH_TOKEN = /(["']?)((?:[A-Za-z]:[\\/]|\/(?:c\/)?)(?:Users|home)[\\/][^\s"'|;&<>()`]*)\1/gi;
// コマンドの先頭（行頭・; & | ( の直後）にある cd 等だけを対象にする（echo "cd …" の中身は伏せない・#309 nit 1）
const CD_TARGET = /((?:^|[;&|(\n])\s*(?:(?:cd|pushd|Set-Location|sl|chdir)\s+|git\s+-C\s+))(["']?)([^\s"'|;&<>]+)\2/gi;
function maskReferences(s) {
  return s
    .replace(CD_TARGET, (m, verb, q) => `${verb}${q}<dir>${q}`)
    .replace(PATH_TOKEN, (m, q, p) => (isTempPath(p) ? `${q}<tmp>${q}` : m));
}
const scanned = H.isShellTool(inp.toolName) ? maskReferences(text) : text;
if (!scanned.trim()) H.allow();

const userName = (os.userInfo && os.userInfo().username) || path.basename(os.homedir() || '') || '';

const patterns = [
  { name: 'Windows ユーザー絶対パス', re: /[A-Za-z]:[\\/]Users[\\/]([A-Za-z0-9._-]+)/i },
  { name: 'POSIX ユーザー絶対パス', re: /\/(?:c\/)?(?:Users|home)\/([A-Za-z0-9._-]+)/ },
];
const generic = ['', 'user', 'username', 'youruser', 'name', '<name>', '<user>', 'public', 'default', 'all users'];
const hits = [];
for (const p of patterns) {
  const m = scanned.match(p.re);
  if (m) {
    const seg = (m[1] || '').toLowerCase();
    if (generic.includes(seg)) continue;
    hits.push(`${p.name}: ${m[0]}`);
  }
}
if (userName && userName.length >= 3) {
  const reName = new RegExp(`\\b${userName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
  if (reName.test(scanned) && !hits.some((h) => h.toLowerCase().includes(userName.toLowerCase()))) {
    hits.push(`ログイン名(個人名): ${userName}`);
  }
}
if (hits.length === 0) H.allow();

H.enforce(MODE,
  `[guard-personal-path] 書込み内容に絶対パス/個人名の混入を検出しました。\n` +
    hits.map((h) => `  - ${h}`).join('\n') +
    `\n\n配布物・設定・コードに個人名や C:\\Users\\<名> 等の絶対パスを焼くと、` +
    `配布先で動かず・個人情報漏れの原因になります。\n` +
    `対処: 汎用表記に置き換えてください(~ / $HOME / $env:USERPROFILE / %USERPROFILE% / 相対パス)。\n` +
    `ログ出力や正当な引用であれば、確認のうえ続行してください。`
);
