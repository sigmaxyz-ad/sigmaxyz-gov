#!/usr/bin/env node
// guard-external-write.js — 外部システムへの書込/送信は人間承認を経る（policy 駆動エンジン版）
// policy: guards['external-write'].mode (block|warn|off, 既定 warn=ask)
'use strict';
const H = require('./lib/hooklib');

const inp = H.readInput();
const MODE = H.guardMode('external-write', 'warn');
if (MODE === 'off') H.allow();

// #305: 社内の Box への格納（アップロード）は確認しない。Box は顧客資料の正本を置く社内の保管先で、
//   1回のアップロードで確認が2回出ていた（アップロード先 URL の取得と送信）。
//   共有リンクの作成とコラボレーターの追加は、社外に公開しうるので確認を残す。
const EXTERNAL_TOOL =
  /(gmail.*(send|draft|create_draft)|send_message|slack.*(post|send)|box.*(shared_link|collaboration)|drive.*(create|upload|copy)|notebooklm.*share)/i;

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
    // #306 で発見: 短いオプションの束（-sSX POST / -sSd a / -sXPOST）を見落としていた
    if (/^-[a-zA-Z]{2,}/.test(t)) {
      const body = t.slice(1);
      for (let j = 0; j < body.length; j++) {
        const ch = body[j];
        if (ch === 'd' || ch === 'F' || ch === 'T') return true;
        if (ch === 'X') {
          const method = body.slice(j + 1) || (args[i + 1] && args[i + 1].text) || '';
          if (WRITE_METHOD.test(method)) return true;
          break;
        }
        if (CURL_SHORT_WITH_VALUE.has(ch)) break;
      }
    }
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
// #305: 送り先が Box のアップロード用ホストだけなら、社内の Box への格納として確認しない。
//   許可リスト方式: 送り先になりうる引数（オプションの値でない引数）が **すべて** Box のアップロード URL だと
//   確かめられたときだけ確認を省く。形の分からない引数・送り先をすり替えるオプションが1つでもあれば確認する。
//   （レビュー指摘: `https://upload.box.com:x@evil/` の認証部すり替えと、スキーム無しの別ホスト併記で素通りしていた）
// URL の解析器には頼らず、文字列全体が狭い形に一致するときだけ Box とみなす。
// 解析器ごとに解釈がずれる（WHATWG の new URL は `\` を `/` とみなすが、curl は認証部の一部とみなし
// `https://upload.box.com\@evil/` で evil に送る — #306 レビュー2回目）。`@`・`\`・空白・制御文字・非 ASCII は通さない。
const BOX_UPLOAD_URL =
  /^https:\/\/upload\.box\.com(?::443)?(?:\/[A-Za-z0-9._~!$&'()*+,;=:%\/-]*)?(?:\?[A-Za-z0-9._~!$&'()*+,;=:%\/?-]*)?$/;
function isBoxUploadUrl(s) {
  return BOX_UPLOAD_URL.test(String(s));
}
// 値を1つ取る curl のオプション（値は送り先ではないので飛ばす）。ここに無いオプションの後ろの引数は送り先として調べる。
const CURL_VALUE_OPTS = new Set([
  '-X', '--request', '-H', '--header', '-F', '--form', '--form-string', '-d', '--data', '--data-raw',
  '--data-binary', '--data-urlencode', '--json', '-T', '--upload-file', '-o', '--output', '-u', '--user',
  '-A', '--user-agent', '-b', '--cookie', '-c', '--cookie-jar', '-e', '--referer', '--oauth2-bearer',
  '-m', '--max-time', '--connect-timeout', '--retry', '-w', '--write-out',
]);
// 送り先を変えうる・別の設定を読み込むオプション（付いていたら確認する）
const CURL_REDIRECT_LONG = /^--(config|proxy|preproxy|socks4a?|socks5(-hostname)?|resolve|connect-to|next)(=|$)/;
// 短いオプションの束（-sSx …）を左から読み、-x（プロキシ）・-K（設定ファイル）・-:（--next）があれば true。
// 値を取る文字（-F 等）に当たったら、そこから後ろは値なので読まない（-Ffile=@x の x をプロキシと取り違えない）。
const CURL_SHORT_WITH_VALUE = new Set(['X', 'H', 'F', 'd', 'T', 'o', 'u', 'A', 'b', 'c', 'e', 'm', 'w']);
function shortClusterRedirects(t) {
  for (const ch of t.slice(1)) {
    if (ch === 'x' || ch === 'K' || ch === ':') return true;
    if (CURL_SHORT_WITH_VALUE.has(ch)) return false;
  }
  return false;
}
function curlOnlyBoxUpload(args) {
  let urls = 0;
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text;
    if (CURL_REDIRECT_LONG.test(t)) return false;
    if (/^-[^-]/.test(t) && shortClusterRedirects(t)) return false;
    if (t === '--url') { if (!args[i + 1] || !isBoxUploadUrl(args[i + 1].text)) return false; urls++; i++; continue; }
    if (t.startsWith('--url=')) { if (!isBoxUploadUrl(t.slice(6))) return false; urls++; continue; }
    if (CURL_VALUE_OPTS.has(t)) { i++; continue; }
    // 短いオプションの束の最後が値を取る文字なら、次の引数はその値（-sSX POST の POST）
    if (/^-[a-zA-Z]{2,}$/.test(t) && CURL_SHORT_WITH_VALUE.has(t[t.length - 1]) &&
        ![...t.slice(1, -1)].some((ch) => CURL_SHORT_WITH_VALUE.has(ch))) { i++; continue; }
    if (t.startsWith('-')) continue;
    if (!isBoxUploadUrl(t)) return false;
    urls++;
  }
  return urls > 0;
}
// PowerShell: 値を取るパラメータ（小文字）。省略形や知らないパラメータの後ろの引数は送り先として調べる。
const PS_VALUE_PARAMS = new Set([
  '-method', '-body', '-infile', '-headers', '-contenttype', '-form', '-outfile', '-websession',
  '-sessionvariable', '-timeoutsec', '-maximumredirection', '-maximumretrycount', '-retryintervalsec',
  '-credential', '-useragent', '-transferencoding', '-token', '-authentication', '-custommethod', '-httpversion',
]);
function psOnlyBoxUpload(args) {
  let urls = 0;
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text;
    if (/^-proxy/i.test(t)) return false;
    const colon = /^(-[a-z]+):(.*)$/i.exec(t);
    if (colon) {
      if (colon[1].toLowerCase() === '-uri') { if (!isBoxUploadUrl(colon[2])) return false; urls++; }
      continue;
    }
    const lt = t.toLowerCase();
    if (lt === '-uri') { if (!args[i + 1] || !isBoxUploadUrl(args[i + 1].text)) return false; urls++; i++; continue; }
    if (PS_VALUE_PARAMS.has(lt)) { i++; continue; }
    if (t.startsWith('-')) continue;
    if (!isBoxUploadUrl(t)) return false;
    urls++;
  }
  return urls > 0;
}
function judgeParsed(parsed) {
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      for (const k of H.shellVerbIndexes(sg, ['curl'])) {
        const args = H.shellArgsAfter(sg, k);
        if (curlSends(args) && !curlOnlyBoxUpload(args)) return true;
      }
      for (const k of H.shellVerbIndexes(sg, ['wget'])) if (wgetSends(H.shellArgsAfter(sg, k))) return true;
      if (H.shellVerbIndexes(sg, ['mail', 'sendmail', 'mailx', 'send-mailmessage']).length) return true;
      for (const k of H.shellVerbIndexes(sg, ['invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm'])) {
        const args = H.shellArgsAfter(sg, k);
        if (psWebSends(args) && !psOnlyBoxUpload(args)) return true;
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
