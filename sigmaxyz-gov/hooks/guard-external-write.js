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

// 2026-12-03: Claude Desktop の内部ツール（`mcp__ccd_` で始まる）は外部送信ではない。
//   `mcp__ccd_session_mgmt__send_message` はアプリ内で別のセッションへ指示を渡すだけなのに、
//   素の `send_message` に当たって「外部システムへの書込/送信」の確認が出ていた。
//   Slack の `slack_send_message` など、ほかのサーバーの send_message は今までどおり確認する。
const DESKTOP_INTERNAL_TOOL = /^mcp__ccd_/;

const reasonBase =
  '外部システムへの書込/送信です（コンプラを守ったフェアユース）。' +
  '送信先・内容を確認し、意図した操作か承認してください。';

// ---- MCP ツール（シェル以外）の判定 ------------------------------------------
// 2026-12-03: 社内の Slack・Box への操作で毎回確認が出ていたのを、判別できる範囲で減らす。
//   フックが見られるのはツール名と入力だけ。**判別できないものは確認に倒す。**
//   - Slack の下書き（*_draft）は送られないので確認しない。予約送信（schedule）は送信と同じに扱う
//   - Slack の送信は確認を残す。送り先が社外と共有された Slack Connect のチャンネルかどうかは、
//     channel_id（社内と同じ C… の形）からは見分けられないため
//   - Box の読み取り（list_*／get_* 等）は確認しない（list_item_collaborations が
//     box.*collaboration に当たっていた）
//   - Box の共有リンクは、access が全部 company／collaborators のときだけ確認しない。open・指定なしは確認
//   - Box のコラボレーター追加は、宛先が全部 @sigmaxyz.com のメールアドレスのときだけ確認しない。
//     ユーザー ID・グループ ID での指定（宛先が見えない）は確認
const COMPANY_MAIL = /^[^@\s]+@sigmaxyz\.com$/i;
const BOX_INTERNAL_ACCESS = new Set(['company', 'collaborators']);
function collectValues(obj, keyRe, out = [], depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 6) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (v && typeof v === 'object') collectValues(v, keyRe, out, depth + 1);
    else if (keyRe.test(k) && v !== undefined && v !== null && v !== '') out.push(String(v));
  }
  return out;
}
// 2026-12-14: 「この Slack コネクタは社内のワークスペースにしかつながらない」と宣言する組織設定（既定は空＝挙動は変わらない）。
//   無人の定期実行（AD シェルパの問い合わせ下書き・日次配信など）が社内チャンネルへ投稿するたびにここで止まり、
//   誰も承認しないまま放置されていた（12/8・12/11・12/13 の回）。この種の停止は AD に限らず、gov が入った全員で起きうる。
//   判定の単位は**コネクタ（MCP サーバー）**であって Slack 全体ではない。Slack は 1 人が複数のワークスペース
//   （他社の Slack を含む）に入れるので、「Slack なら社内」とはみなせない。社内のワークスペース専用だと管理者が
//   確かめたコネクタの名前（ツール名の mcp__<名前>__ の部分。claude.ai のコネクタは UUID のこともある）を並べる。
//   与え方: policy の guards['external-write'].slackInternalServers（配列）、または env GOV_EXTERNAL_WRITE_SLACK_INTERNAL_SERVERS（カンマ区切り）
//   - 一致はサーバー名の完全一致だけ（部分一致・ワイルドカードは無い）。並べたコネクタの送信・投稿・予約送信の確認を省く
//   - 並べていない Slack コネクタ（個人で足した公式の Slack MCP・他社のワークスペース）は今までどおり確認
//   - 前提が崩れたら（そのコネクタで他のワークスペースにもつなげるようになった・Slack Connect を使い始めた）、外す
//   - 秘密情報の検知（dlp-scan）は別のフックで、Slack への投稿でも今までどおり止まる
const MCP_SERVER = /^mcp__(.+?)__/;
function slackServerDeclaredInternal(name) {
  const m = MCP_SERVER.exec(name || '');
  if (!m) return false;
  const fromPolicy = H.guardParam('external-write', 'slackInternalServers', []);
  const fromEnv = String(process.env.GOV_EXTERNAL_WRITE_SLACK_INTERNAL_SERVERS || '').split(',');
  const list = (Array.isArray(fromPolicy) ? fromPolicy : []).concat(fromEnv)
    .map((s) => String(s).trim()).filter((s) => s && !/[*?]/.test(s));
  return list.includes(m[1]);
}
function toolNeedsConfirm(name, input) {
  if (!name || DESKTOP_INTERNAL_TOOL.test(name)) return false;
  const verb = name.replace(/^mcp__.*?__/, '');
  if (/slack/i.test(name)) {
    if (/draft/i.test(verb)) return false;
    if (/(send|post|schedule)/i.test(verb)) return !slackServerDeclaredInternal(name);
  }
  if (/box/i.test(name) && /(shared_link|collaboration)/i.test(verb)) {
    if (/^(list|get|search|read)_/i.test(verb)) return false;
    if (/shared_link/i.test(verb)) {
      const access = collectValues(input, /^access$/i).map((v) => v.toLowerCase());
      return !(access.length > 0 && access.every((v) => BOX_INTERNAL_ACCESS.has(v)));
    }
    const mails = collectValues(input, /^(login|email)$/i);
    const byId = collectValues(input, /^(user_id|group_id)$/i).length > 0 ||
      collectValues(input, /^type$/i).some((v) => /^group$/i.test(v));
    return !(mails.length > 0 && !byId && mails.every((m) => COMPANY_MAIL.test(m)));
  }
  return EXTERNAL_TOOL.test(name);
}

if (inp.toolName && toolNeedsConfirm(inp.toolName, inp.toolInput)) {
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
// 2026-12-09: Box の現行のアップロード用ホストは upload.app.box.com（upload.box.com の旧ホストも残す）。
//   0.8.8 の確認の約 1 割は、このホストへの格納（curl -F）だった。
// #305: 送り先が Box のアップロード用ホストだけなら、社内の Box への格納として確認しない。
//   許可リスト方式: 送り先になりうる引数（オプションの値でない引数）が **すべて** Box のアップロード URL だと
//   確かめられたときだけ確認を省く。形の分からない引数・送り先をすり替えるオプションが1つでもあれば確認する。
//   （レビュー指摘: `https://upload.box.com:x@evil/` の認証部すり替えと、スキーム無しの別ホスト併記で素通りしていた）
// URL の解析器には頼らず、文字列全体が狭い形に一致するときだけ Box とみなす。
// 解析器ごとに解釈がずれる（WHATWG の new URL は `\` を `/` とみなすが、curl は認証部の一部とみなし
// `https://upload.box.com\@evil/` で evil に送る — #306 レビュー2回目）。`@`・`\`・空白・制御文字・非 ASCII は通さない。
const BOX_UPLOAD_URL =
  /^https:\/\/upload\.(?:app\.)?box\.com(?::443)?(?:\/[A-Za-z0-9._~!$&'()*+,;=:%\/-]*)?(?:\?[A-Za-z0-9._~!$&'()*+,;=:%\/?-]*)?$/;
function isBoxUploadUrl(s) {
  return BOX_UPLOAD_URL.test(String(s));
}
// 2026-12-09: 送り先がこの PC（または ssh 先の機械）自身のループバックだけなら、外部への送信ではない
//   （自分で立てた localhost のサーバー・音声や画面の常駐ツールへの POST。0.8.8 で毎日のように確認が出ていた）。
//   Box と同じ許可リスト方式: 送り先になりうる引数が **すべて** ループバックの URL と確かめられたときだけ確認を省く。
//   ホスト部は localhost / 127.x.y.z / [::1] だけ（直後は :ポート・/・?・終端のいずれか）。`@`（認証部のすり替え）・`\`・
//   空白・制御文字・非 ASCII は通さない。-x（プロキシ）・--resolve・--connect-to・設定ファイルが付けば確認する（下の
//   CURL_REDIRECT_LONG と shortClusterRedirects）。127.1・0x7f.1 のような別の書き方は確認に倒す。
const LOOPBACK_URL =
  /^(?:https?:\/\/)?(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d{1,5})?(?:[\/?][A-Za-z0-9._~!$&'()*+,;=:%\/?-]*)?$/i;
function isLoopbackUrl(s) {
  return LOOPBACK_URL.test(String(s));
}
// 2026-12-14: 「この送り先は社内送信だ」と宣言する組織設定（既定の一覧 DEFAULT_INTERNAL_HOSTS に足す）。
//   無人の定期実行が自前のサーバーへ受け取りの合図（ack の POST）を送るたびにここで止まり、誰も承認しないまま
//   放置されていた（media.adsherpa.dev への週次の ack）。自社のドメインへの送信は社外への書き込みではなく社内送信。
//   Slack コネクタの宣言（上）と同じ考え方で、社内のドメイン・ホスト名を並べる。
//   与え方: policy の guards['external-write'].internalHosts（配列）、または env GOV_EXTERNAL_WRITE_INTERNAL_HOSTS（カンマ区切り）
//   - `media.adsherpa.dev` … そのホストだけ（完全一致）
//   - `.adsherpa.dev` … そのドメインと配下のすべてのホスト（自社で管理しているドメインにだけ使う）
//   - `*` を含む項目・形の崩れた項目は無視。大文字小文字は区別しない
//   - https だけ（:443 は可・ほかのポートは確認）。Box・ループバックと同じ狭い形で、`@`・`\`・空白・非 ASCII は通さない
//   - 送り先になりうる引数が **すべて** 社内の送り先のときだけ確認を省く（-L・-x・--resolve 等が付けば確認）
//   - 前提が崩れたら（そのドメインを社外の人が管理するようになった・中身を外へ転送するようになった）、外す
//   - 秘密情報の検知（dlp-scan）は別のフックで、今までどおり止まる
const INTERNAL_HOST_URL =
  /^https:\/\/([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::443)?(?:\/[A-Za-z0-9._~!$&'()*+,;=:%\/-]*)?(?:\?[A-Za-z0-9._~!$&'()*+,;=:%\/?-]*)?$/i;
// 2026-12-14: 自社の送り先の既定（組織設定が無くても全員に効く）は、**自社のドメインだけ**にする。
//   - .sigmaxyz.com（X-point の t4・t6・検証の tt4・tt6 を含む）・.sigmaxyz.info・.adsherpa.dev
//   - SaaS の自社テナント用のホスト（sigmaxyz.slack.com・sigmaxyz.app.box.com 等）は**入れない**。
//     Slack の Web API はワークスペースのサブドメイン経由でも他のワークスペースのトークンで呼べるなど、
//     ホスト名だけでは宛先のテナントが決まらないことがあり、他社のアカウントへの送信を止められなくなる（#341 レビュー）。
//     宛先が固定されると確かめたホストだけ、組織設定（下の internalHosts）で足す。
//   - 全社共通のホスト（chatgpt.com・claude.ai・mail.google.com・slack.com 等）も入れない。
const DEFAULT_INTERNAL_HOSTS = ['.sigmaxyz.com', '.sigmaxyz.info', '.adsherpa.dev'];
const HOST_NAME = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
function declaredInternalHosts() {
  const fromPolicy = H.guardParam('external-write', 'internalHosts', []);
  const fromEnv = String(process.env.GOV_EXTERNAL_WRITE_INTERNAL_HOSTS || '').split(',');
  return DEFAULT_INTERNAL_HOSTS.concat(Array.isArray(fromPolicy) ? fromPolicy : [], fromEnv)
    .map((s) => String(s).trim().toLowerCase())
    .filter((s) => HOST_NAME.test(s.startsWith('.') ? s.slice(1) : s));
}
function isInternalHostUrl(s) {
  const m = INTERNAL_HOST_URL.exec(String(s));
  if (!m) return false;
  const host = m[1].toLowerCase();
  return declaredInternalHosts().some((d) => (d.startsWith('.') ? host === d.slice(1) || host.endsWith(d) : host === d));
}
// 値を1つ取る curl のオプション（値は送り先ではないので飛ばす）。ここに無いオプションの後ろの引数は送り先として調べる。
const CURL_VALUE_OPTS = new Set([
  '-X', '--request', '-H', '--header', '-F', '--form', '--form-string', '-d', '--data', '--data-raw',
  '--data-binary', '--data-urlencode', '--json', '-T', '--upload-file', '-o', '--output', '-u', '--user',
  '-A', '--user-agent', '-b', '--cookie', '-c', '--cookie-jar', '-e', '--referer', '--oauth2-bearer',
  '-m', '--max-time', '--connect-timeout', '--retry', '-w', '--write-out',
]);
// 送り先を変えうる（--location 系＝リダイレクト追従を含む）・別の設定を読み込むオプション（付いていたら確認する）
const CURL_REDIRECT_LONG = /^--(loc[a-z-]*|config|proxy|preproxy|socks4a?|socks5(-hostname)?|resolve|connect-to|next)(=|$)/;
// 短いオプションの束（-sSx …）を左から読み、-x（プロキシ）・-K（設定ファイル）・-:（--next）があれば true。
// 値を取る文字（-F 等）に当たったら、そこから後ろは値なので読まない（-Ffile=@x の x をプロキシと取り違えない）。
const CURL_SHORT_WITH_VALUE = new Set(['X', 'H', 'F', 'd', 'T', 'o', 'u', 'A', 'b', 'c', 'e', 'm', 'w']);
function shortClusterRedirects(t) {
  for (const ch of t.slice(1)) {
    if (ch === 'x' || ch === 'K' || ch === ':' || ch === 'L') return true;   // -L: リダイレクトに従うと POST 本文が外へ転送される
    if (CURL_SHORT_WITH_VALUE.has(ch)) return false;
  }
  return false;
}
function curlOnlyTo(args, isOkUrl) {
  let urls = 0;
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text;
    if (CURL_REDIRECT_LONG.test(t)) return false;
    if (/^-[^-]/.test(t) && shortClusterRedirects(t)) return false;
    if (t === '--url') { if (!args[i + 1] || !isOkUrl(args[i + 1].text)) return false; urls++; i++; continue; }
    if (t.startsWith('--url=')) { if (!isOkUrl(t.slice(6))) return false; urls++; continue; }
    if (CURL_VALUE_OPTS.has(t)) { i++; continue; }
    // 短いオプションの束の最後が値を取る文字なら、次の引数はその値（-sSX POST の POST）
    if (/^-[a-zA-Z]{2,}$/.test(t) && CURL_SHORT_WITH_VALUE.has(t[t.length - 1]) &&
        ![...t.slice(1, -1)].some((ch) => CURL_SHORT_WITH_VALUE.has(ch))) { i++; continue; }
    if (t.startsWith('-')) continue;
    if (!isOkUrl(t)) return false;
    urls++;
  }
  return urls > 0;
}
function curlOnlyBoxUpload(args) { return curlOnlyTo(args, isBoxUploadUrl); }
// PowerShell: 値を取るパラメータ（小文字）。省略形や知らないパラメータの後ろの引数は送り先として調べる。
const PS_VALUE_PARAMS = new Set([
  '-method', '-body', '-infile', '-headers', '-contenttype', '-form', '-outfile', '-websession',
  '-sessionvariable', '-timeoutsec', '-maximumredirection', '-maximumretrycount', '-retryintervalsec',
  '-credential', '-useragent', '-transferencoding', '-token', '-authentication', '-custommethod', '-httpversion',
]);
function psOnlyTo(args, isOkUrl) {
  let urls = 0;
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text;
    if (/^-proxy/i.test(t)) return false;
    const colon = /^(-[a-z]+):(.*)$/i.exec(t);
    if (colon) {
      if (colon[1].toLowerCase() === '-uri') { if (!isOkUrl(colon[2])) return false; urls++; }
      continue;
    }
    const lt = t.toLowerCase();
    if (lt === '-uri') { if (!args[i + 1] || !isOkUrl(args[i + 1].text)) return false; urls++; i++; continue; }
    if (PS_VALUE_PARAMS.has(lt)) { i++; continue; }
    if (t.startsWith('-')) continue;
    if (!isOkUrl(t)) return false;
    urls++;
  }
  return urls > 0;
}
function psOnlyBoxUpload(args) { return psOnlyTo(args, isBoxUploadUrl); }
function judgeParsed(parsed) {
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      for (const k of H.shellVerbIndexes(sg, ['curl'])) {
        const args = H.shellArgsAfter(sg, k);
        if (curlSends(args) && !curlOnlyBoxUpload(args) && !curlOnlyTo(args, isLoopbackUrl) &&
            !curlOnlyTo(args, isInternalHostUrl)) return true;
      }
      for (const k of H.shellVerbIndexes(sg, ['wget'])) if (wgetSends(H.shellArgsAfter(sg, k))) return true;
      if (H.shellVerbIndexes(sg, ['mail', 'sendmail', 'mailx', 'send-mailmessage']).length) return true;
      for (const k of H.shellVerbIndexes(sg, ['invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm'])) {
        const args = H.shellArgsAfter(sg, k);
        if (psWebSends(args) && !psOnlyBoxUpload(args) && !psOnlyTo(args, isLoopbackUrl) &&
            !psOnlyTo(args, isInternalHostUrl)) return true;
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
