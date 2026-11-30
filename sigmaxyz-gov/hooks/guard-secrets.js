#!/usr/bin/env node
// guard-secrets.js — 秘密ファイルの git 追跡/コミットを防ぐ（policy 駆動エンジン版）
// policy: guards['secrets'].mode (block|warn|off, 既定 block)
'use strict';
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
function askAddAll() {
  H.ask(
    `git add -A / add . を検出しました。秘密ファイル(.env/*.key 等)を巻き込んでいないか確認してください。\n` +
      `問題なければ承認、心配なら対象を明示して add し直してください。\n  コマンド: ${cmd.slice(0, 200)}`
  );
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
  if (v === 'addAll') askAddAll();
} else {
  // 解析できない入力は、従来どおり全体の文字列で判定する（止める側に倒す）
  const GIT_STAGING = /\bgit\s+(add|commit\s+-a[a-z]*|commit\s+--all|stash)\b/;
  if (GIT_STAGING.test(cmd)) {
    if (SECRET_FILE.test(cmd)) blockSecret();
    if (/\bgit\s+add\s+(-A|--all|\.)(\s|$)/.test(cmd)) askAddAll();
  }
}

H.allow();
