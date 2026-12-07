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
// シェルは「ファイルへ書き出す中身」だけを検査する（ae-config#323 excess:manual-personal-path-bash-arg）。
// 以前は書込みが1つでもあるとコマンド全体を検査していたため、`cd <一時> && python - <<'EOF' … EOF` と
// 同じコマンドにある `python x.py "<ホーム>/workspace/…"` の引数（読むだけのパス）でも確認に回っていた。
// 検査する中身は shellWrittenParts() を参照。解析できないコマンドは従来の全体照合に戻す（止める側に倒す）。
// apply_patch は hooklib が「追加された行」を content に正規化済み（#119）。
// シェル経由の apply_patch では、切り出した追加行も検査対象に含める（コマンド側からは見えないため）。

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

// #302 項目3: 一時ディレクトリ（scratchpad など）を指すパスは、書き込む中身にあっても伏せる（全社規範で一時的な参照は可）。
const PATH_TOKEN = /(["']?)((?:[A-Za-z]:[\\/]|\/(?:c\/)?)(?:Users|home)[\\/][^\s"'|;&<>()`]*)\1/gi;
function maskTemp(s) {
  return s.replace(PATH_TOKEN, (m, q, p) => (isTempPath(p) ? `${q}<tmp>${q}` : m));
}
// 解析できないコマンドの受け皿（従来の全体照合）でだけ使う。cd / pushd / Set-Location / git -C の行き先も伏せる。
// コマンドの先頭（行頭・; & | ( の直後）にある cd 等だけを対象にする（echo "cd …" の中身は伏せない・#309 nit 1）
const CD_TARGET = /((?:^|[;&|(\n])\s*(?:(?:cd|pushd|Set-Location|sl|chdir)\s+|git\s+-C\s+))(["']?)([^\s"'|;&<>]+)\2/gi;
function maskReferences(s) {
  return maskTemp(s.replace(CD_TARGET, (m, verb, q) => `${verb}${q}<dir>${q}`));
}

// ---- シェルで「ファイルへ書き出す中身」を取り出す（ae-config#323） --------------------
// 検査するもの（＝ファイルや履歴に残る文字列）:
//   - ヒアドキュメントの本文（cat > f <<EOF・git commit -F - <<EOF など）。ただし
//       ・書込先がすべて一時ディレクトリ（絶対パスで書いたもの）なら対象外（Write で一時へ書くのと同じ扱い）
//       ・python / node 等のプログラムの標準入力に流すだけなら対象外（`python -c "…"` と同じく、プログラムの本文）
//       ・bash 等のシェルに流すものは、本文をコマンドとして解析した結果で判定する
//   - 一時でない宛先へリダイレクト / tee / Out-File する pipeline の echo・printf・Write-Output の引数、
//     PowerShell の文字列そのもの（"…" > f・@'…'@ | Set-Content）、Set-Content / Add-Content / Out-File の値、ヒアストリング（<<<）
//   - sed -i の式
//   - git commit / git tag のメッセージ（-m / --message）
// 検査しないもの: コマンドの引数（読むだけのパス・cp/mkdir の宛先パス）、cd 等の行き先、リダイレクトの宛先パス。
const PROGRAM_INTERPRETERS = new Set(['python', 'python3', 'py', 'node', 'deno', 'bun', 'ruby', 'perl', 'php', 'rscript']);
const ECHO_VERBS = ['echo', 'printf', 'write-output'];
const PS_CONTENT_VERBS = ['set-content', 'add-content', 'ac', 'out-file'];
const PS_PATH_FLAGS = /^-(path|literalpath|filepath|encoding)$/i;
const HEREDOC_MARK = /(?<!<)<<-?(?!<)\s*(['"]?)([A-Za-z_][\w-]*)\1/g;

// hooklib の extractShellHeredocs と同じ切り出し方で、記号の位置に目印の単語を置く（どのコマンドの本文かを知るため）
function stripHeredocs(cmd) {
  const lines = String(cmd || '').split('\n');
  const out = [];
  const docs = [];
  for (let i = 0; i < lines.length; i++) {
    const pending = [];
    out.push(lines[i].replace(HEREDOC_MARK, (m, q, delim) => {
      pending.push({ delim });
      return ` __GPP_HEREDOC_${docs.length + pending.length - 1}__ `;
    }));
    for (const p of pending) {
      const body = [];
      i++;
      while (i < lines.length && lines[i].replace(/^\t+/, '') !== p.delim) { body.push(lines[i]); i++; }
      if (i >= lines.length) return null;
      docs.push({ body: body.join('\n') });
    }
  }
  return { rest: out.join('\n'), docs };
}
function targetsByPipeline(parsed, ps) {
  return parsed.pipelines.map((pl) => H.shellWriteTargetsParsed({ pipelines: [pl] }, ps).filter((t) => t && !H.isNullish(t)));
}
// 書込先が一時ディレクトリだと言い切れるか。相対パス・変数入りは言い切れない（検査する側に倒す）
function isTempTarget(t) { return !/[$%`]/.test(t) && isTempPath(t); }
function firstVerb(sg) {
  const wd = sg.find((w) => !w.op && !w.redirTarget && w.exec);
  return wd ? H.shellCmdName(wd.text) : '';
}
function gitMessages(sg) {
  const out = [];
  for (const k of H.shellVerbIndexes(sg, ['git'])) {
    const args = H.shellArgsAfter(sg, k);
    let j = 0;
    while (j < args.length && !args[j].quoted && /^-/.test(args[j].text)) j += /^-[Cc]$/.test(args[j].text) ? 2 : 1;
    if (!args[j] || !['commit', 'tag'].includes(args[j].text)) continue;
    for (j++; j < args.length; j++) {
      const t = args[j].text;
      if (args[j].quoted) continue;
      let m;
      if (t === '--message' || /^-[A-Za-z]*m$/.test(t)) { if (args[j + 1]) out.push(args[j + 1].text); j++; }
      else if ((m = t.match(/^--message=([\s\S]*)$/)) || (m = t.match(/^-m([\s\S]+)$/))) out.push(m[1]);
    }
  }
  return out;
}
function sedScripts(sg) {
  const out = [];
  for (const k of H.shellVerbIndexes(sg, ['sed'])) {
    const args = H.shellArgsAfter(sg, k);
    if (!args.some((a) => !a.quoted && /^-[a-zA-Z]*i/.test(a.text))) continue;
    let hasE = false;
    args.forEach((a, j) => {
      if (!a.quoted && /^(-e|--expression)$/.test(a.text) && args[j + 1]) { out.push(args[j + 1].text); hasE = true; }
    });
    if (!hasE) { const first = args.find((a) => a.quoted || !/^-/.test(a.text)); if (first) out.push(first.text); }
  }
  return out;
}
function psContentValues(sg) {
  const out = [];
  for (const k of H.shellVerbIndexes(sg, PS_CONTENT_VERBS)) {
    const args = H.shellArgsAfter(sg, k);
    let pathTaken = false;
    for (let j = 0; j < args.length; j++) {
      const a = args[j];
      if (!a.quoted && /^-[A-Za-z]/.test(a.text)) {
        if (PS_PATH_FLAGS.test(a.text)) { pathTaken = pathTaken || !/^-encoding$/i.test(a.text); j++; }
        else if (/^-(path|literalpath|filepath):/i.test(a.text)) pathTaken = true;
        continue;
      }
      if (!pathTaken) { pathTaken = true; continue; }   // 最初の位置引数は書込先のパス
      out.push(a.text);
    }
  }
  return out;
}
// コマンドの各セグメントから、書き込む中身（echo の引数・Set-Content の値・sed -i の式・git のメッセージ）を集める。
function collectSegmentParts(parsed, ps) {
  const parts = [];
  const targets = targetsByPipeline(parsed, ps);
  let anyOut = false;
  parsed.pipelines.forEach((pl, i) => {
    const writesOut = targets[i].some((t) => !isTempTarget(t));
    anyOut = anyOut || writesOut;
    for (const sg of pl) {
      if (writesOut) {
        for (const k of H.shellVerbIndexes(sg, ECHO_VERBS)) parts.push(...H.shellArgsAfter(sg, k).map((a) => a.text));
        if (ps && sg[0] && !sg[0].op && sg[0].quoted) parts.push(sg[0].text);
        if (ps) parts.push(...psContentValues(sg));
      }
      parts.push(...sedScripts(sg), ...gitMessages(sg));
    }
  });
  return { parts, anyOut };
}
// 中身の文字列の配列を返す。解析できなければ null。
function shellWrittenParts(cmd, ps) {
  const parsed = H.tryParseShell(cmd, { powershell: ps });
  const stripped = parsed && stripHeredocs(cmd);
  const headParsed = stripped && H.tryParseShell(stripped.rest, { powershell: ps });
  if (!parsed || !headParsed) return null;
  const parts = [];

  const headTargets = targetsByPipeline(headParsed, ps);
  stripped.docs.forEach((doc, id) => {
    const tag = `__GPP_HEREDOC_${id}__`;
    let pi = -1, sg = null;
    headParsed.pipelines.forEach((pl, i) => pl.forEach((s) => { if (pi < 0 && s.some((w) => w.text === tag)) { pi = i; sg = s; } }));
    if (pi < 0) { parts.push(doc.body); return; }
    const verb = firstVerb(sg);
    if (H.SHELL_INTERPRETERS.has(verb)) return;               // 本文はコマンドとして parsed に入っている
    const writes = headTargets[pi];
    if (!writes.length && PROGRAM_INTERPRETERS.has(verb)) return;
    if (writes.length && writes.every(isTempTarget)) return;
    parts.push(doc.body);
  });

  const seg = collectSegmentParts(parsed, ps);
  parts.push(...seg.parts);
  // bash の字句解析は `\` を外す（"C:\Users\<名>" → "C:Users<名>"）ため、そのままでは中身の個人パスを見落とす。
  // `\` をそのまま残す PowerShell の字句解析でも同じ中身を取り出して足す。こちらが解析できなければ、
  // 中身があるときに限り従来の全体照合を足す（止める側に倒す）。
  if (!ps && /\\/.test(cmd)) {
    const raw = H.tryParseShell(stripped.rest, { powershell: true });
    if (raw) parts.push(...collectSegmentParts(raw, false).parts);
    else if (seg.parts.length) parts.push(maskReferences(stripped.rest));
  }
  if (seg.anyOut) {
    const re = /<<<\s*(?:"([^"]*)"|'([^']*)'|(\S+))/g;
    let m;
    while ((m = re.exec(cmd)) !== null) parts.push(m[1] || m[2] || m[3] || '');
  }
  return parts;
}

let scanned;
if (H.isShellTool(inp.toolName)) {
  const cmd = inp.command || '';
  const ps = H.isPowerShellTool(inp.toolName);
  const parts = shellWrittenParts(cmd, ps);
  const fromCmd = parts === null
    ? (H.bashHasRealWrite(cmd, { powershell: ps }) ? maskReferences(cmd) : '')
    : maskTemp(parts.join('\n'));
  scanned = [fromCmd, inp.patch ? (inp.content || '') : ''].filter(Boolean).join('\n');
} else {
  scanned = inp.content || '';
}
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
