#!/usr/bin/env node
// guard-secret-read.js — 秘密ファイルのシェル経由“読み取り”をブロック（policy 駆動エンジン版）
// policy: guards['secret-read'].mode (block|warn|off, 既定 block)
'use strict';
const H = require('./lib/hooklib');

const inp = H.readInput();
// 2-17: 入力が壊れていたら素通りさせない。このガードは locked（緩められない対象）。
//   従来は JSON パース失敗時に空の入力として扱い、**判定材料が無いまま allow していた**。
if (H.bailOnBrokenInput('secret-read', inp)) { /* ask して終了 */ }
// シェル系ツール（Claude/Codex=Bash・Gemini=run_shell_command）を別名表で判定（#119）。
// #294: Windows の Claude Code は PowerShell ツールでもシェルを実行する。従来は対象外で、
//   `Select-String -Path ~/workspace/.claude/*.json` が .credentials.json のトークンを会話に出した
//   （監査室報告 2026-11-24）。hooklib の SHELL_TOOLS に PowerShell を加えた（全シェル系ガード共通）。
const TOOL = String(inp.toolName || '');
if (!H.isShellTool(TOOL)) H.allow();
const MODE = H.guardMode('secret-read', 'block');
if (MODE === 'off') H.allow();
const cmd = (inp.command || '').trim();
if (!cmd) H.allow();

// ---- 何を「読み取り」「秘密」とみなすか ------------------------------------
// 中身を出力・複製するコマンド（単語として照合。PowerShell は大文字小文字を区別しない）
const READER_WORDS = new Set([
  // POSIX
  'cat', 'bat', 'tac', 'less', 'more', 'head', 'tail', 'nl', 'strings', 'xxd', 'hexdump', 'od', 'cut',
  'awk', 'sed', 'base64', 'tee', 'cp', 'scp', 'rsync', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'dd', 'jq',
  // PowerShell（コマンドレットと既定エイリアス）
  'get-content', 'gc', 'type', 'select-string', 'sls', 'copy-item', 'cpi', 'copy', 'format-hex', 'fhx', 'import-csv',
]);
const READER_METHOD = /::(ReadAllText|ReadAllLines|ReadAllBytes|OpenText|OpenRead)\b/i;
// ファイル名の前後に来うる区切り：空白・引用符・= ・/ ・\（Windows パス）・パイプや ; など。
// #294: 従来は直前に `.` を許さず、Claude のトークン置き場 `.credentials.json` に当たらなかった。
const SECRET_TARGET =
  /(^|[\/\\\s"'=:])(\.env(\.[\w-]+)?|[\w.\-\/\\]*\.(pem|key|p12|pfx)|id_rsa|id_ed25519|\.?credentials\.json|service[_-]?account[\w-]*\.json)(["'\s|;&)`,]|$)/i;
const SECRET_PATH =
  /((^|[\s"'=(])~?[\/\\]?\.ssh[\/\\]|(^|[\s"'=(])~?[\/\\]?\.aws[\/\\]credentials\b|(^|[\s"'=(])~?[\/\\]?\.config[\/\\]gcloud[\/\\]|\/etc\/shadow\b)/i;
const SAFE_ENV_TEMPLATE = /\.env(\.[\w-]+)?\.(example|sample|template|dist)\b|\.env\.(example|sample|template|dist)\b/i;
// #294: Claude の設定フォルダ（~/.claude・~/workspace/.claude など）の**直下**を、ファイル名を
//   指定せずに読む操作。ワイルドカード（.claude/*.json）とフォルダ丸ごとの検索（grep -r x .claude/）は、
//   コマンド文字列に .credentials.json が出ないので名前の照合では止められない。
//   下位フォルダ（.claude/skills/* など）はトークンを置かないので対象外。
const CLAUDE_DIR_GLOB = /\.claude[\/\\]+[^\/\\\s"'|;&)]*[*?]/i;
const CLAUDE_DIR_ITSELF = /\.claude[\/\\]*(?=$|[\s"'|;&),])/i;

function looksSecret(s) {
  return (SECRET_TARGET.test(s) && !SAFE_ENV_TEMPLATE.test(s)) || SECRET_PATH.test(s);
}
function sweepsClaudeDir(s) { return CLAUDE_DIR_GLOB.test(s) || CLAUDE_DIR_ITSELF.test(s); }

// ---- 判定（#295） ---------------------------------------------------------
// 従来はコマンド全体の文字列のどこかに「読み取り系の単語」と「秘密の場所」があれば止めていたため、
// `gh … --body "head ~/.ssh/…"` のように引数として渡すだけの本文でも止まっていた（2026-11-27）。
// hooklib の字句解析で、同じ pipeline の中に「実行される読み取り系の単語」と「秘密の場所」があるときだけ止める。
// 引用符の中でも実行されるもの（bash -c・$( )・echo '…' | bash・watch '…' など）は hooklib が中まで解析する。
function judgeParsed(parsed) {
  const r = { secret: false, sweep: false };
  for (const pl of parsed.pipelines) {
    const words = pl.flat();
    const hasReader = words.some((wd) => wd.exec && (READER_WORDS.has(H.shellCmdName(wd.text)) || READER_METHOD.test(wd.text)));
    if (!hasReader) continue;
    for (const wd of words) {
      if (looksSecret(wd.text)) r.secret = true;
      if (sweepsClaudeDir(wd.text)) r.sweep = true;
    }
  }
  return r;
}

const parsed = H.tryParseShell(cmd, { powershell: H.isPowerShellTool(TOOL) });
let verdict;
if (parsed) {
  verdict = judgeParsed(parsed);
} else {
  // 解析できない入力は、従来どおり全体の文字列で判定する（止める側に倒す）
  const reader = new RegExp('\\b(' + Array.from(READER_WORDS).join('|') + ')\\b', 'i').test(cmd) || READER_METHOD.test(cmd);
  verdict = { secret: reader && looksSecret(cmd), sweep: reader && sweepsClaudeDir(cmd) };
}

if (verdict.secret || verdict.sweep) {
  H.enforce(MODE,
    `[guard-secret-read] 秘密ファイル(.ssh / .env / *.pem / *.key / credentials / Claude のトークン等)をシェルで読み取ろうとしています。\n` +
      `  コマンド: ${cmd.slice(0, 300)}\n\n` +
      `管理ポリシー(要件②)により、秘密情報の“値”を取得しモデル文脈へ流入させる操作は禁止です。\n` +
      `値が必要な場合はファイルを開かず、Secret Manager / 環境変数を参照してください。\n` +
      (verdict.sweep
        ? `Claude の設定フォルダ(.claude)直下をワイルドカードやフォルダ丸ごとで読むと、トークン(.credentials.json)が混ざります。\n` +
          `settings.json / .mcp.json など、読むファイルを名前で指定してください。\n`
        : '')
  );
}

H.allow();
