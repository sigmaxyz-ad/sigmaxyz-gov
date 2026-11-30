#!/usr/bin/env node
// dlp-scan.js — PII・機密・秘密鍵の流出を防ぐ（policy 駆動エンジン版）
// policy: guards['dlp'].mode (block|warn|off, 既定 block)
//   block: dlp_patterns.json の action(block) をブロック / warn: 検出しても stderr 警告のみ / off: 無効
'use strict';
const fs = require('fs');
const path = require('path');
const H = require('./lib/hooklib');

const inp = H.readInput();
// 2-17: 入力が壊れていたら素通りさせない。このガードは locked（緩められない対象）。
//   従来は JSON パース失敗時に空の入力として扱い、**判定材料が無いまま allow していた**。
if (H.bailOnBrokenInput('dlp', inp)) { /* ask して終了 */ }
const MODE = H.guardMode('dlp', 'block');
if (MODE === 'off') H.allow();

let cfg = { patterns: [], keywords: null };
try {
  cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'dlp_patterns.json'), 'utf8'));
} catch (_) {
  // ★2026-08-23 是正（レビュー指摘 ④#1）: 従来はここで H.allow() していた。
  //   2-17 で「入力が壊れていたら素通りさせない」を足した**その7行下**が同じ形だった。
  //   パターン定義が読めなければ**判定材料がゼロ**なので、素通りは 2-17 と同じ穴。
  //   フックの写しは利用者が書ける場所にも配られるため、1ファイル消すだけで
  //   警告なしに検査が止まっていた。
  if (H.bailOnBrokenConfig('dlp', 'DLP のパターン定義（dlp_patterns.json）')) { /* ask して終了 */ }
  H.allow();   // 緩められる設定のときだけここへ来る（検査できないことで業務を止めない）
}

const EXTERNAL_SEND = /(gmail.*(send|draft)|create_draft|send_message|slack.*(post|send)|box.*upload|drive.*create|notebooklm.*source_add|comment|reply)/i;

let target = '';
let context = '';
// ツール名は hooklib の別名表で判定する（Codex=apply_patch / Gemini=write_file 等。#119）
if (H.isWriteTool(inp.toolName)) { target = inp.content || ''; context = `${inp.toolName} の書込内容`; }
else if (H.isShellTool(inp.toolName)) {
  // シェル経由の apply_patch では、残りのコマンド文字列に加えて「パッチの追加行」も検査する。
  // 追加行に限るのはツール呼び出し経路と同じ理由（削除行まで見ると秘密を消す修正を妨げる）。
  target = [inp.command || '', inp.patch ? (inp.content || '') : ''].filter(Boolean).join('\n');
  context = `${inp.toolName} コマンド文字列`;
}
else if (EXTERNAL_SEND.test(inp.toolName)) { target = JSON.stringify(inp.toolInput || {}); context = `外部送信ツール ${inp.toolName} の送信内容`; }
else { H.allow(); }

if (!target.trim()) H.allow();

const blockHits = [];
const warnHits = [];
for (const p of cfg.patterns || []) {
  let re;
  // flags は per-pattern 指定（例 "i"）。JS RegExp は (?i) 等のインラインフラグを解釈できず
  // throw するため、大小無視は必ず p.flags で与える。'g' は常に付与（重複排除）。
  try { re = new RegExp(p.pattern, 'g' + String(p.flags || '').replace(/g/g, '')); } catch (_) { continue; }
  const found = target.match(re);
  if (found && found.length) {
    const entry = { name: p.name, desc: p.description, count: found.length };
    let action = p.action;
    if (action === 'warn' && Array.isArray(p.escalate_keywords)) {
      const lc = target.toLowerCase();
      if (p.escalate_keywords.some((k) => lc.includes(String(k).toLowerCase()))) { action = 'block'; entry.desc += '（文脈語あり→ブロック）'; }
    }
    if (action === 'block') blockHits.push(entry); else warnHits.push(entry);
  }
}
if (cfg.keywords && Array.isArray(cfg.keywords.blocked)) {
  const found = cfg.keywords.blocked.filter((k) => target.includes(k));
  if (found.length) {
    const entry = { name: 'confidential_label', desc: `機密ラベル: ${found.join(', ')}`, count: found.length };
    if (cfg.keywords.action === 'block') blockHits.push(entry); else warnHits.push(entry);
  }
}

function fmt(hits) { return hits.map((h) => `  - ${h.name}: ${h.count}件 (${h.desc})`).join('\n'); }

// MODE=block なら block を維持。MODE=warn なら block 相当も警告に格下げ（AD が env で緩められる）。
if (blockHits.length) {
  const msg =
    `[dlp-scan] 機微情報/秘密情報を検出しました（${context}）。\n` +
    `${fmt(blockHits)}\n\n` +
    `マイナンバー・カード番号・API キー・秘密鍵等の書込/外部送信は原則禁止です。\n` +
    `Secret Manager / 環境変数を使い、本文からは除去してください。\n` +
    (warnHits.length ? `\n参考（警告レベル・要確認）:\n${fmt(warnHits)}\n` : '');
  if (MODE === 'block') H.block(msg);
  else process.stderr.write(msg); // warn
}
if (warnHits.length) {
  process.stderr.write(
    `[dlp-scan] 警告: 個人情報候補を検出しました（${context}）。意図的か確認してください。\n` +
      `${fmt(warnHits)}\n`
  );
}

H.allow();
