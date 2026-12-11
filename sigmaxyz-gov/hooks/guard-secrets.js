#!/usr/bin/env node
// guard-secrets.js — 秘密ファイルの git 追跡/コミットを防ぐ（policy 駆動エンジン版）
// policy: guards['secrets'].mode (block|warn|off, 既定 block)
'use strict';
const path = require('path');
const H = require('./lib/hooklib');

const inp = H.readInput();
// 2-17: 入力が壊れていたら素通りさせない。このガードは locked（緩められない対象）。
//   従来は JSON パース失敗時に空の入力として扱い、**判定材料が無いまま allow していた**。
if (H.bailOnBrokenInput('secrets', inp)) { /* ask して終了 */ }
// シェル系ツール（Claude/Codex=Bash・Gemini=run_shell_command・Windows の Claude=PowerShell）を別名表で判定（#119・#294）
if (!H.isShellTool(inp.toolName)) H.allow();
const MODE = H.guardMode('secrets', 'block');
if (MODE === 'off') H.allow();
const cmd = (inp.command || '').trim();
if (!cmd) H.allow();

// #294: 先頭がドットの .credentials.json（Claude のトークン置き場）と Windows パスにも当てる
const SECRET_FILE = /(^|[\/\\\s"'=])(\.env(\.[\w-]+)?|[\w.\-\/\\]*\.(pem|key|p12|pfx)|id_rsa|id_ed25519|\.?credentials\.json|service[_-]?account[\w-]*\.json)(["'\s]|$)/i;
const SAFE_ENV_TEMPLATE = /\.env(\.[\w-]+)?\.(example|sample|template|dist)$/i;

function blockSecret() {
  H.enforce(MODE,
    `[guard-secrets] 秘密ファイル(.env / *.pem / *.key / credentials.json 等)の git 追跡を検出しました。\n` +
      `  コマンド: ${cmd.slice(0, 300)}\n\n` +
      `対処: .gitignore に追加し、秘密値は Secret Manager / 環境変数で管理してください。`
  );
}
function askAddAll(found) {
  H.ask(
    `git add -A / add . を検出しました。秘密ファイル(.env/*.key 等)を巻き込んでいないか確認してください。\n` +
      (found && found.length ? `  追加される中に秘密ファイルらしきものがあります: ${found.slice(0, 5).join(', ')}\n` : '') +
      `問題なければ承認、心配なら対象を明示して add し直してください。\n  コマンド: ${cmd.slice(0, 200)}`
  );
}

// ---- git add -A / add . の「実際に追加されるもの」を調べる（2026-12-09・誤検知の削減） ------------------
// 従来は add -A / add . を見ただけで毎回確認していた（0.8.8 で最も多い確認の1つ）。確認したい理由は
// 「秘密ファイルを巻き込む」ことなので、**実際に add されるファイルを git add -n（実行しない確認）で調べ、
// 秘密ファイルが1つも入らないときだけ確認を省く**。次のどれかなら従来どおり確認する（止める側に倒す）:
//   - add より前に、cd・git・読み取りだけのコマンド以外がある（`echo x > .env && git add -A` のように、
//     フックが調べた時点では無いファイルを、同じコマンドが作る形を塞ぐ）／リダイレクトのある行がある
//   - cd・git -C の行き先、add の引数が、変数・コマンド置換・グロブなどで確定しない
//   - -f/--force（.gitignore を無視して追加）・対話形式（-i/-p/-e）・知らないオプションがある
//   - git が動かない・リポジトリでない・時間切れ・出力を解釈できない
//   add より前に置いてよいのは、ファイルを作れない（読むだけの）コマンドと、**作るファイルの名前が確定していて秘密ファイル名でない**
//   書込み（リダイレクト・tee・cp・mv・touch・mkdir）だけ。python・node・bash・npm のように何でも作れるものは確認する。
// 包含方式: 「引数をどう付けても、書込み・任意コマンド実行ができない」コマンドだけを置く（レビュー 4 回目）。
// sed（w/e コマンド）・rg（--pre）・sort（-o / --compress-program）・uniq（2 つ目の引数が出力先）・diff・jq・find は、
// オプションや引数次第で書込み・実行ができるので外した。除外方式だと漏れが出るたびに同じ穴が開く。
const READ_ONLY_BEFORE_ADD = new Set(['cd', 'pushd', 'chdir', 'pwd', 'true', ':', 'ls', 'test', '[', 'grep', 'egrep', 'fgrep',
  'head', 'tail', 'wc', 'date', 'which', 'echo', 'printf', 'cat', 'tr', 'cut', 'basename', 'dirname', 'stat', 'sleep']);
const GIT_READ_ONLY = new Set(['status', 'diff', 'log', 'show', 'rev-parse', 'ls-files', 'describe', 'blame', 'shortlog']);
const NAMED_WRITERS = new Set(['tee', 'cp', 'mv', 'touch', 'mkdir', 'rm']);
function segmentIsHarmless(sg, verb, ps) {
  const targets = H.shellWriteTargetsParsed({ pipelines: [[sg]] }, ps).filter((t) => t && !H.isNullish(t));
  // 書込先の名前が確定している（変数・グロブ無し）・秘密ファイル名でない・.env で始まる名前でもない
  const literalNonSecret = (t) => !/[$`*?%{}\[\]]/.test(t) && !(SECRET_FILE.test(t) && !SAFE_ENV_TEMPLATE.test(t)) && !/(^|[\/\\])\.env/i.test(t);
  if (targets.some((t) => !literalNonSecret(t))) return false;
  // 出力先を引数で指す形（sort -o / --output= など）は、書込先の検出に映らないので確認に倒す
  const k0 = sg.findIndex((w) => w.exec);
  const argTexts = H.shellArgsAfter(sg, k0).filter((w) => !w.op).map((w) => w.text);
  if (argTexts.some((t) => /^(-o\S*|--output\S*|--out(?:put)?-file\S*)$/i.test(t))) return false;
  if (READ_ONLY_BEFORE_ADD.has(verb)) return true;
  // cp / mv / tee / touch / mkdir / rm: 書込先だけでなく、コピー元を含む全引数が確定した秘密でない名前であること
  // （cp /tmp/x/.env . のように、コピー元が秘密名でも書込先は . になるため）
  if (NAMED_WRITERS.has(verb)) return (targets.length > 0 || verb === 'rm') && argTexts.filter((t) => !/^-/.test(t)).every(literalNonSecret);
  return false;
}
const CD_NAMES = new Set(['cd', 'pushd', 'chdir']);
const DYNAMIC = /[$`*?%{}\[\]!\\]/;
function dirArg(d, cur, ps) {
  if (!d || DYNAMIC.test(d) || /^~[^/]/.test(d)) return null;
  return path.resolve(cur, H.expandHome(ps ? d : H.fromGitBashPath(d)));
}
function addAllDryRun(parsed, ps) {
  let dir = inp.cwd || H.HOME;
  let tainted = false;        // add より前に、中身が確定しないものがあった
  let seen = false;
  const found = [];
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      const k0 = sg.findIndex((w) => w.exec);
      if (k0 < 0) continue;
      const verb = H.shellCmdName(sg[k0].text);
      const args = H.shellArgsAfter(sg, k0);
      const hasRedirect = sg.some((w) => w.op);
      if (CD_NAMES.has(verb)) {
        const d = dirArg((args.find((a) => !/^-[A-Za-z]$/.test(a.text)) || {}).text, dir, ps);
        if (!d) tainted = true; else dir = d;
        continue;
      }
      if (verb !== 'git') { if (!segmentIsHarmless(sg, verb, ps)) tainted = true; continue; }
      let j = 0;
      let gitDir = dir;
      let ok = true;
      while (j < args.length && /^-/.test(args[j].text)) {
        if (args[j].text === '-C') { gitDir = dirArg(args[j + 1] && args[j + 1].text, gitDir, ps); if (!gitDir) { ok = false; break; } j += 2; }
        else if (args[j].text === '-c' && args[j + 1] && /^core\.(quotepath|autocrlf|safecrlf)=[A-Za-z0-9]+$/.test(args[j + 1].text)) j += 2;   // 既知の無害なキーだけ。core.fsmonitor 等は任意コマンドを走らせるので確認に倒す
        else { ok = false; break; }                // 知らないグローバルオプション
      }
      const rest = ok && args[j] ? args.slice(j + 1).map((a) => a.text) : [];
      const isAdd = ok && args[j] && args[j].text === 'add';
      if (!isAdd || !rest.some((t) => /^(-A|--all|\.)$/.test(t))) {
        // add 以外の git は、読み取りだけのサブコマンドに限る（git diff --output=.env のように書き込めるものがある）
        const sub = ok && args[j] ? args[j].text : '';
        const subArgs = args.slice(j + 1).map((a) => a.text);
        const readOnlyGit = GIT_READ_ONLY.has(sub) && !subArgs.some((t) => /^--output|^-o$|^--ext-diff$|^--textconv$/.test(t));
        if (!ok || !readOnlyGit || (hasRedirect && !segmentIsHarmless(sg, 'git', ps))) tainted = true;
        continue;
      }
      // ここから add -A / add . の1か所ごとに確かめる。1か所でも確かめられなければ全体を確認に倒す
      if (tainted || hasRedirect) return null;   // add の行そのものにリダイレクトがある形は材料にしない
      for (const t of rest) {
        if (/^(-A|--all|\.)$/.test(t)) continue;
        if (/^-/.test(t) || DYNAMIC.test(t)) return null;   // -f/-i/-p/-e/-u 等・変数入りの引数
      }
      let r;
      try {
        r = require('child_process').spawnSync('git', ['-C', gitDir, 'add', '-n', ...rest], {
          encoding: 'utf8', timeout: 5000, windowsHide: true,
          env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
        });
      } catch (_) { return null; }
      if (!r || r.error || r.status !== 0) return null;
      for (const line of String(r.stdout || '').split(/\r?\n/)) {
        if (!line.trim()) continue;
        const m = line.match(/^(?:add|remove) '(.*)'$/);
        if (!m) return null;
        if (SECRET_FILE.test(m[1]) && !SAFE_ENV_TEMPLATE.test(m[1])) found.push(m[1]);
      }
      seen = true;
    }
  }
  return seen ? { clean: found.length === 0, found } : null;
}

// ---- 実行の単位ごとの判定（#295） ------------------------------------------
// 従来は `git … add|commit -a|stash` と秘密ファイル名が文字列のどこかにあれば止めていたため、
// `git commit -a -m "remove .env"` や `gh pr create --body "git add .env を防ぐ"` でも止まっていた。
// 実行される git のセグメントだけを見て、コミットメッセージ（-m / --message / -F の値）は対象から外す。
const MESSAGE_FLAGS = /^(-m|--message|-F|--file|-C|--reuse-message|-c|--reedit-message|--author|--date)$/;
function judgeParsed(parsed) {
  let addAll = false;
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      for (const k of H.shellVerbIndexes(sg, ['git'])) {
        const args = H.shellArgsAfter(sg, k);
        // git のグローバルオプション（-C <dir> / -c k=v）を飛ばしてサブコマンドを探す
        let j = 0;
        while (j < args.length && /^-/.test(args[j].text)) j += /^-(C|c)$/.test(args[j].text) ? 2 : 1;
        const sub = args[j] && args[j].text;
        const rest = args.slice(j + 1);
        const files = [];
        for (let i = 0; i < rest.length; i++) {
          const t = rest[i].text;
          if (MESSAGE_FLAGS.test(t)) { i++; continue; }
          if (/^(--message|--file|--author|--date)=/.test(t) || /^-m./.test(t)) continue;
          files.push(t);
        }
        const isAll = rest.some((a) => /^(-[a-zA-Z]*a[a-zA-Z]*|--all)$/.test(a.text));
        const staging = sub === 'add' || sub === 'stash' || (sub === 'commit' && (isAll || files.some((f) => !/^-/.test(f))));
        if (!staging) continue;
        if (files.some((f) => SECRET_FILE.test(f) && !SAFE_ENV_TEMPLATE.test(f))) return 'secret';
        if (sub === 'add' && files.some((f) => /^(-A|--all|\.)$/.test(f))) addAll = true;
      }
    }
  }
  return addAll ? 'addAll' : null;
}

const parsed = H.tryParseShell(cmd, { powershell: H.isPowerShellTool(inp.toolName) });
if (parsed) {
  const v = judgeParsed(parsed);
  if (v === 'secret') blockSecret();
  if (v === 'addAll') {
    const dry = addAllDryRun(parsed, H.isPowerShellTool(inp.toolName));
    if (dry && dry.clean) H.allow();
    askAddAll(dry && dry.found);
  }
} else {
  // 解析できない入力は、従来どおり全体の文字列で判定する（止める側に倒す）
  const GIT_STAGING = /\bgit\s+(add|commit\s+-a[a-z]*|commit\s+--all|stash)\b/;
  if (GIT_STAGING.test(cmd)) {
    if (SECRET_FILE.test(cmd)) blockSecret();
    if (/\bgit\s+add\s+(-A|--all|\.)(\s|$)/.test(cmd)) askAddAll();
  }
}

H.allow();
