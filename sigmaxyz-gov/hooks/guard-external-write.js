#!/usr/bin/env node
// guard-external-write.js — 外部システムへの書込/送信は人間承認を経る（policy 駆動エンジン版）
// policy: guards['external-write'].mode (block|warn|off, 既定 warn=ask)
'use strict';
const H = require('./lib/hooklib');

const inp = H.readInput();
const MODE = H.guardMode('external-write', 'warn');
if (MODE === 'off') H.allow();

const EXTERNAL_TOOL =
  /(gmail.*(send|draft|create_draft)|send_message|slack.*(post|send)|box.*(upload|shared_link|collaboration)|drive.*(create|upload|copy)|notebooklm.*share|box_file_upload)/i;

const reasonBase =
  '外部システムへの書込/送信です（コンプラを守ったフェアユース）。' +
  '送信先・内容を確認し、意図した操作か承認してください。';

if (inp.toolName && EXTERNAL_TOOL.test(inp.toolName)) {
  H.enforce(MODE, `${reasonBase}\n  ツール: ${inp.toolName}`);
}

// ---- シェルからの送信 ------------------------------------------------------
// #292: 従来の `\b-(X|-request)` は `-` の直前が空白だと \b が成り立たず、curl -X POST を1つも検知していなかった。
// #295: 実行される単語だけで判定する（`gh … --body "curl -X POST …"` のような本文では発火しない）。
// #294: PowerShell の送信系コマンドも見る。
const WRITE_METHOD = /^(POST|PUT|DELETE|PATCH)$/i;
function curlSends(args) {
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text;
    if (/^(-X|--request)$/.test(t) && args[i + 1] && WRITE_METHOD.test(args[i + 1].text)) return true;
    if (/^-X(POST|PUT|DELETE|PATCH)$/i.test(t) || /^--request=(POST|PUT|DELETE|PATCH)$/i.test(t)) return true;
    if (/^(-d|--data(-raw|-binary|-urlencode)?|-F|--form|-T|--upload-file|--json)(=.*)?$/.test(t) || /^-[dFT]./.test(t)) return true;
  }
  return false;
}
function wgetSends(args) {
  return args.some((a) => /^--(post-data|post-file|method|body-data|body-file)(=|$)/.test(a.text));
}
function psWebSends(args) {
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text;
    if (/^-method$/i.test(t) && args[i + 1] && WRITE_METHOD.test(args[i + 1].text)) return true;
    if (/^-method:(POST|PUT|DELETE|PATCH)$/i.test(t)) return true;
    if (/^-(body|infile|form)(:|$)/i.test(t)) return true;
  }
  return false;
}
function judgeParsed(parsed) {
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      for (const k of H.shellVerbIndexes(sg, ['curl'])) if (curlSends(H.shellArgsAfter(sg, k))) return true;
      for (const k of H.shellVerbIndexes(sg, ['wget'])) if (wgetSends(H.shellArgsAfter(sg, k))) return true;
      if (H.shellVerbIndexes(sg, ['mail', 'sendmail', 'mailx', 'send-mailmessage']).length) return true;
      for (const k of H.shellVerbIndexes(sg, ['invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm'])) {
        if (psWebSends(H.shellArgsAfter(sg, k))) return true;
      }
    }
  }
  return false;
}

if (H.isShellTool(inp.toolName)) {
  const cmd = inp.command || '';
  const parsed = H.tryParseShell(cmd, { powershell: H.isPowerShellTool(inp.toolName) });
  let sends;
  if (parsed) sends = judgeParsed(parsed);
  else {
    // 解析できない入力は全体の文字列で判定する（確認に倒す）
    sends = [
      /\bcurl\b.*(?:^|\s)(?:-X\s*|--request[=\s]+)(?:POST|PUT|DELETE|PATCH)\b/i,
      /\bcurl\b.*(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|-T|--upload-file|--json)(?:[=\s]|$)/,
      /\bwget\b.*(?:^|\s)--(?:post-data|post-file|method|body-data|body-file)(?:[=\s]|$)/,
      /\b(mail|sendmail|mailx|Send-MailMessage)\b/i,
      /\b(Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b.*-(Method\s*:?\s*(POST|PUT|DELETE|PATCH)|Body|InFile|Form)\b/i,
    ].some((re) => re.test(cmd));
  }
  if (sends) H.enforce(MODE, `${reasonBase}\n  コマンド: ${cmd.slice(0, 200)}`);
}

H.allow();
