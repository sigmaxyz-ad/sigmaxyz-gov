#!/usr/bin/env node
// session-banner.js — SessionStart: コンプラ宣言とフェアユース注意を提示（透明性・要件③）
//
// ユーザー(と AI)に、この環境が TM（テクノロジーマネジメントグループ）管理下であること、自由領域がどこか、
// 何が固定で何を自分で追加できるかを毎セッション冒頭で明示する。
// 非ブロック（systemMessage を出して continue）。
'use strict';
const os = require('os');
const path = require('path');
const fs = require('fs');
const home = os.homedir();
const ws = path.join(home, 'workspace');

// ── ガードの実状を測る（計画書 G1・2026-08-22 追加）───────────────────────────
// それまでこのバナーは保護の内容を**無条件に宣言していた。** ところが 2026-08-20 の配布では、
// 配線のコマンドが PowerShell でパースできず **ガードが1本も起動していない端末があった**
// （フックの失敗は非ブロッキングなので無警告）。守られていないのに毎セッション
// 「守られている」と宣言するのは、無防備より悪い。利用者はブロックされる前提で行動する。
//
// 測るのは「置かれているか・読めるか」まで。**起動するかどうかはここでは測れない**
// （このバナー自身がフックなので、全滅していればこのコードも動かない）。
// 起動試験は tools/sx-claude-survey.ps1 が両シェルで行う（G3）。
//
// バナーは毎セッション動く。**例外を投げるとバナーが出なくなる**ため全部 try で包み、
// N-5（2026-08-25）— **②の方針が読めなかったことを黙らせない。**
//   GOV_POLICY_JSON が壊れていると、②で指定した内容は黙って落ちる。
//   床(baseline)は破れないので**弱くはならない**が、指定したのに効いていない状態になる。
//   管理者は「指定した」＝「効いている」と思い込む。だから見えるところに出す。
//   hooklib は読まない（あちらが落ちても表示は残す）。同じ env を独立に検査する。
function envPolicyBroken() {
  const v = process.env.GOV_POLICY_JSON;
  if (!v) return false;                       // 指定が無いのは正常
  try { const p = JSON.parse(v); return !(p && typeof p === 'object'); }
  catch (_) { return true; }
}

// 第①層(ファイル層)の場所。OS ごとに違う。
//   Windows が既定で ProgramFiles を子プロセスへ伝播しない件は下の注記を参照。
function defaultWiringPath() {
  if (process.platform === 'win32') {
    const pf = process.env.ProgramFiles || path.join('C:', 'Program Files');
    return path.join(pf, 'ClaudeCode', 'managed-settings.json');
  }
  if (process.platform === 'darwin') {
    return '/Library/Application Support/ClaudeCode/managed-settings.json';
  }
  return '/etc/claude-code/managed-settings.json';
}

// 「測れなかった」を返せるようにする。測定不能とガード不在は別物として扱う。
function inspectGuards() {
  const r = { wired: 0, missing: [], state: 'unknown', policy: null, note: '' };
  try {
    // 配線の場所。第1引数で差し替えられる。**検証専用の入口**で、本番の起動定義は
    // 引数を渡さない（＝既定の場所を見る）。
    // 環境変数にしないのは、Windows が ProgramFiles のような保護変数を子プロセスへ
    // 伝播させないため検証に使えないこと（実測）と、引数なら「誰が渡したか」が
    // 起動定義そのものに書かれていて追えるため。
    // 安全性: 引数を渡せるのは起動する側だけで、本番の起動定義は ACL で読み取り専用。
    // 自分で偽の配線を指して実行しても、騙せるのは自分だけで他人の判定は変わらない。
    // N-6（2026-08-25）— **場所が Windows 固定だった。**
    //   Linux/macOS では存在しないパスを見るため常に no-wiring になり、
    //   「この環境にはファイル層が無い」と「Windows で壊れている」を区別できない。
    //   前者に対して「AD へ連絡してください」と出すのは誤報。
    //   ファイル層(第①層)は Windows の管理者インストールでのみ配っている
    //   （install.sh は managed-settings.json を作らない。2026-08-25 確認）。
    const wiring = process.argv[2] || defaultWiringPath();
    if (!fs.existsSync(wiring)) {
      if (process.platform === 'win32') { r.state = 'no-wiring'; r.note = '起動定義が見つかりません'; return r; }
      // Windows 以外は「配っていない」が正しい状態。壊れていると混同させない。
      r.state = 'no-file-layer';
      r.note = 'この環境にはファイル層の下限がありません（配布は Windows の管理者インストールのみ）';
      return r;
    }
    const mg = JSON.parse(fs.readFileSync(wiring, 'utf8'));
    const cmds = [];
    const hooks = (mg && mg.hooks) || {};
    for (const ev of Object.keys(hooks)) {
      for (const grp of [].concat(hooks[ev] || [])) {
        for (const hk of [].concat((grp && grp.hooks) || [])) {
          if (hk && hk.command) cmds.push(String(hk.command));
        }
      }
    }
    if (cmds.length === 0) { r.state = 'no-guards'; r.note = '起動定義にガードが宣言されていません'; return r; }
    // 宣言された本体が実在するか。無ければ「宣言だけあって動かない」。
    for (const c of cmds) {
      const m = c.match(/"([^"]+\.js)"/) || c.match(/([^\s"']+\.js)/);
      if (!m) continue;
      if (fs.existsSync(m[1])) r.wired++; else r.missing.push(path.basename(m[1]));
    }
    // 方針ファイル。これが無いと下限（緩められない項目）が効かない。
    const pol = mg.env && mg.env.GOV_BASELINE_POLICY;
    if (pol) r.policy = fs.existsSync(pol) ? 'ok' : 'missing';
    r.state = r.missing.length === 0 ? 'ok' : 'partial';
    return r;
  } catch (e) {
    r.state = 'unknown';
    // 状態行の側で「測定できませんでした」と書くので、ここは理由だけを入れる。
    r.note = (e && e.message ? e.message : 'unknown');
    return r;
  }
}

// ── 利用者フェーズの再実行が要るか（2026-10-30 追加）──────────────────────────
// 配布の更新には、Setup.bat を利用者が再実行しないと端末に届かないものがある（ツールの導入など）。
// 届いたかを誰も測っておらず、Python の導入漏れは「配った」のに端末に無いまま気付かれなかった。
// 「いま再実行すれば適用される版」（Installer に置かれた配布物）と、install.ps1 が成功時に
// 記録した「適用済みの版」を比べ、遅れていれば再実行を案内する。
//
// Installer が無い環境（AD の開発環境・Linux）は全社配布の利用者フェーズを使っていないので、
// 何も出さない（n/a）。適用済みの記録が無い端末は版 0 として扱う（この仕組みより前の導入）。
// 第2引数で配布物側のファイルを差し替えられる（検証専用。第1引数と同じ考え方）。
function inspectUserPhase() {
  const r = { state: 'n/a', available: 0, applied: 0, changes: [], note: '' };
  try {
    const avail = process.argv[3] || path.join(ws, 'Installer', 'out', 'runtime', 'user-phase-revision.json');
    if (!fs.existsSync(avail)) return r;
    const readJson = (f) => JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, ''));
    const a = readJson(avail);
    r.available = Number(a.revision) || 0;
    const st = path.join(ws, '.sigmaxyz', 'state', 'user-phase.json');
    if (fs.existsSync(st)) r.applied = Number(readJson(st).revision) || 0;
    r.changes = [].concat(a.changes || []).filter((c) => c && Number(c.revision) > r.applied);
    r.state = r.available > r.applied ? 'behind' : 'ok';
    return r;
  } catch (e) {
    r.state = 'unknown';
    r.note = (e && e.message ? e.message : 'unknown');
    return r;
  }
}

// ── AD 管轄のツールが古ければ知らせる（2026-11-27 追加・ae-config#298）──────────
// 新 PC の一式は C:\Program Files に置かれ、AD からは書き換えられない。一方、利用者の領域の
// ツール（Claude Code・VS Code・uv・D2・marp・mmdc・uv で入れた Python）は利用者が自分で更新する。
// 下限の初期値の正本は dev/org-settings/SX_TOOL_MIN_VERSIONS.json（管理画面へはこれを貼る）。
// 脆弱性が出たときに AD が全員へ知らせられるよう、**下限の版の一覧を組織設定の env に置き**、
// ここで入っている版と比べる。一覧は管理画面で書き換えるだけで全員の次回起動から効く。
//
// 形式（SX_TOOL_MIN_VERSIONS・JSON）:
//   { "uv": "0.11.0",
//     "claude": { "min": "2.1.300", "how": "claude update", "why": "CVE-2026-XXXX" } }
//   文字列は下限だけ。オブジェクトなら how（更新方法）・why（理由）で既定の文言を上書きする。
//
// **知らせるだけで、更新はしない。** 組織設定から全 PC でコマンドを走らせる形にすると、
// 設定を書き換えられる人が全 PC で何でも実行できることになる。ここで実行するのは
// 下の決め打ちの版確認コマンドだけで、一覧の中身はコマンドにならない。
// Setup.bat の再実行では更新されない（入っているツールは飛ばす）ため、案内はツールごとに書く。
// TM 管理のソフト（Node.js・Git・PowerShell 7・7-Zip）は対象外。TM が更新する。
//
// 入っていないツール・版が読めないツールは知らせない（入れていない人に更新を促さない）。
// 一覧に知らないツール名・読めない下限が書かれていたら、黙って飛ばさず1行で知らせる
// （書き損じに気付けないと、脆弱性の知らせが出ていないことに誰も気付けない）。
//
// how は利用者の権限だけでできる手順にする（配布の入れ方に合わせる。install-tools.*）。
// 関数なら下限の版（[major, minor, patch]）を受け取り、その版を入れる手順を返す。
const isWin = process.platform === 'win32';
const TOOL_PROBES = {
  // Windows で npm から入れた claude は claude.cmd しか無く、.exe を探す確認では見つからない。
  // そのときは npm の置き場の package.json から版を読む（cmd を通さない方針はそのまま）。
  claude: { label: 'Claude Code', cmd: 'claude',
            pkgFallback: ['tools/npm-global/node_modules/@anthropic-ai/claude-code/package.json',
                          'tools/npm-global/lib/node_modules/@anthropic-ai/claude-code/package.json',
                          '%APPDATA%/npm/node_modules/@anthropic-ai/claude-code/package.json'],
            how: 'claude update（Scoop で入れた場合は scoop update claude-code）' },
  // VS Code の zip 版は、版ごとのフォルダ（tools/vscode/<コミットの短縮名>/resources/...）の下に入る
  // （SX PC で実測・2026-11-28）。古い形（直下の resources）も見る。複数あれば最も新しい版を採る。
  // 配布は公式の zip（ポータブル版）を tools/vscode に展開している。zip 版は自分では更新しないので、
  // 最新の zip を同じ場所に上書きで展開する（設定・拡張は data フォルダにあり、そのまま残る）。
  code: { label: 'VS Code', pkg: ['tools/vscode/resources/app/package.json'],
          pkgSub: { dir: 'tools/vscode', rel: 'resources/app/package.json' },
          how: 'VS Code をすべて閉じてから PowerShell で ' +
               'iwr https://update.code.visualstudio.com/latest/win32-x64-archive/stable -OutFile $env:TEMP\\vscode.zip; ' +
               'Expand-Archive $env:TEMP\\vscode.zip $env:USERPROFILE\\workspace\\tools\\vscode -Force' +
               '（設定と拡張は data フォルダに残ります）' },
  uv: { label: 'uv', cmd: 'uv', how: 'uv self update' },
  // 配布は Windows では公式の tar.gz から d2.exe を workspace\tools\bin に置き、Linux では公式の
  // install.sh で入れる。どちらも管理者権限は要らない。
  d2: { label: 'D2', cmd: 'd2',
        how: (min) => {
          const v = 'v' + min.join('.');
          return isWin
            ? 'PowerShell で $t="$env:TEMP\\d2-update"; New-Item -Force -ItemType Directory $t | Out-Null; ' +
              'iwr https://github.com/terrastruct/d2/releases/download/' + v + '/d2-' + v + '-windows-amd64.tar.gz -OutFile $t\\d2.tar.gz; ' +
              'tar -xzf $t\\d2.tar.gz -C $t; ' +
              'Copy-Item (Get-ChildItem $t -Recurse -Filter d2.exe)[0].FullName $env:USERPROFILE\\workspace\\tools\\bin\\d2.exe -Force'
            : 'curl -fsSL https://d2lang.com/install.sh | sh -s --';
        } },
  // Python は配布が uv で利用者の領域に入れている（uv python install --default）。
  // 確かめるのも uv が管理する Python だけにする（利用者が自分で入れた Python・OS の Python は見ない）。
  // 複数の版が入っていれば最も新しい版を採る（VS Code と同じ考え方）。
  python: { label: 'Python（uv で入れたもの）', cmd: 'uv',
            args: ['python', 'list', '--only-installed', '--managed-python', '--output-format', 'json'],
            parse: (out) => {
              let list;
              try { list = JSON.parse(out); } catch (_) { return null; }
              if (!Array.isArray(list)) return null;
              const vs = list.filter((x) => x && x.implementation === 'cpython' && typeof x.version === 'string')
                .map((x) => parseVer(x.version)).filter(Boolean);
              return vs.length ? vs.reduce((a, b) => (verLess(a, b) ? b : a)).join('.') : null;
            },
            how: (min) => 'uv self update のあと uv python install --upgrade --default ' + min[0] + '.' + min[1] },
  marp: { label: 'marp', pkg: ['tools/npm-global/node_modules/@marp-team/marp-cli/package.json',
                               'tools/npm-global/lib/node_modules/@marp-team/marp-cli/package.json'],
          how: 'npm install -g @marp-team/marp-cli' },
  mmdc: { label: 'mmdc（Mermaid）', pkg: ['tools/npm-global/node_modules/@mermaid-js/mermaid-cli/package.json',
                                       'tools/npm-global/lib/node_modules/@mermaid-js/mermaid-cli/package.json'],
          how: 'npm install -g @mermaid-js/mermaid-cli' },
};

function parseVer(s) {
  const m = String(s || '').match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3] || 0)] : null;
}
function verLess(a, b) {
  for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] < b[i]; }
  return false;
}

function readPkgVersion(f) {
  try { return fs.existsSync(f) ? (JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '')).version || null) : null; }
  catch (_) { return null; }
}

// 版確認にかける時間の上限。バナーのフックは 10 秒で打ち切られ、超えるとバナーごと
// （ガードの警告・配布の適用状況を含む）消える。ウイルス対策の検査で初回起動が遅いときも
// 収まるよう、全体で 4 秒・1 本あたり 1.5 秒に抑え、締め切りを過ぎたら残りは確かめない。
// 確かめなかったツールは「読めない」と同じ扱い（知らせない）にし、その旨を 1 行だけ出す。
const PROBE_BUDGET_MS = 4000;
const PROBE_EACH_MS = 1500;
const probeDeadline = Date.now() + PROBE_BUDGET_MS;
let probeSkipped = false;

function probeVersion(p) {
  if (p.pkgSub) {
    const found = [];
    const direct = readPkgVersion(path.join(ws, p.pkg[0]));
    if (direct) found.push(direct);
    try {
      const base = path.join(ws, p.pkgSub.dir);
      for (const d of fs.readdirSync(base, { withFileTypes: true })) {
        if (!d.isDirectory()) continue;
        const v = readPkgVersion(path.join(base, d.name, p.pkgSub.rel));
        if (v) found.push(v);
      }
    } catch (_) { /* 置き場が無い */ }
    const parsed = found.map(parseVer).filter(Boolean);
    if (!parsed.length) return null;
    return parsed.reduce((a, b) => (verLess(a, b) ? b : a)).join('.');
  }
  if (p.pkg) {
    for (const rel of p.pkg) {
      const f = path.join(ws, rel);
      try { if (fs.existsSync(f)) return JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '')).version || null; }
      catch (_) { return null; }
    }
    return null;
  }
  const left = probeDeadline - Date.now();
  if (left <= 100) { probeSkipped = true; return null; }
  try {
    const cp = require('child_process');
    // Windows でも cmd を通さず、PATH から .exe を直接探して起動する。cmd 経由だと、時間切れで
    // cmd を止めても子のプロセスが出力をつかんだまま残り、spawnSync が待ち続けて締め切りが
    // 効かない。.exe が見つからない（.cmd だけの入口）ツールは、pkgFallback があればそこから読み、
    // 無ければ確かめない。
    // 起動するのは決め打ちの名前と決め打ちの引数だけで、一覧（組織設定）の内容は入らない。
    let exe = p.cmd;
    if (isWin) {
      exe = null;
      for (const d of String(process.env.PATH || process.env.Path || '').split(';')) {
        if (!d) continue;
        const f = path.join(d.replace(/^"|"$/g, ''), p.cmd + '.exe');
        try { if (fs.existsSync(f)) { exe = f; break; } } catch (_) { /* 読めない PATH は飛ばす */ }
      }
      if (!exe) return readFallback(p);
    }
    const r = cp.spawnSync(exe, p.args || ['--version'],
      { timeout: Math.min(PROBE_EACH_MS, left), windowsHide: true, encoding: 'utf8' });
    if (r.error && r.error.code === 'ENOENT') return readFallback(p);
    if (r.error || r.status !== 0) return null;
    if (p.parse) return p.parse(r.stdout || '');
    return (r.stdout || '').trim().split(/\r?\n/)[0] || null;
  } catch (_) { return null; }
}

// 入口のコマンドが見つからないときだけ使う。起動はしない（ファイルを読むだけ）。
function readFallback(p) {
  for (const rel of p.pkgFallback || []) {
    const f = rel.startsWith('%APPDATA%/')
      ? (process.env.APPDATA ? path.join(process.env.APPDATA, rel.slice('%APPDATA%/'.length)) : null)
      : path.join(ws, rel);
    if (!f) continue;
    const v = readPkgVersion(f);
    if (v) return v;
  }
  return null;
}

function inspectToolVersions() {
  const r = { state: 'n/a', stale: [], ignored: [], note: '' };
  const raw = process.env.SX_TOOL_MIN_VERSIONS;
  if (!raw) return r;
  let list;
  try { list = JSON.parse(raw); } catch (_) { list = null; }
  if (!list || typeof list !== 'object' || Array.isArray(list)) {
    r.state = 'broken'; r.note = 'SX_TOOL_MIN_VERSIONS を解釈できません'; return r;
  }
  for (const key of Object.keys(list)) {
    const p = TOOL_PROBES[key];
    const spec = typeof list[key] === 'string' ? { min: list[key] } : (list[key] || {});
    const min = parseVer(spec.min);
    // 知らないツール・下限の書き損じは確かめないが、黙らせない（キーは表示用に切り詰める）。
    if (!p || !min) {
      r.ignored.push(String(key).replace(/[^\x20-\x7e]/g, '?').slice(0, 40) + (p ? '（下限が読めない）' : '（知らないツール名）'));
      continue;
    }
    const have = parseVer(probeVersion(p));
    if (!have) continue;
    if (verLess(have, min)) {
      r.stale.push({ label: p.label, have: have.join('.'), min: min.join('.'),
                     how: typeof spec.how === 'string' && spec.how ? spec.how
                       : (typeof p.how === 'function' ? p.how(min) : p.how),
                     why: typeof spec.why === 'string' ? spec.why : '' });
    }
  }
  r.state = r.stale.length ? 'stale' : 'ok';
  r.skipped = probeSkipped;
  return r;
}

// ── 同じセッション開始で2回以上出さない（2026-08-22・重複表示の是正）─────────
// この本体は **3系統から配線されている**:
//   1) 第①層のファイル（managed-settings.json）  … ネット無しでも効く床
//   2) 組織設定（claude.ai Managed settings）      … 片方の配線が壊れたときの冗長
//   3) gov プラグイン
// いずれも同じファイルを指すため、そのままだとバナーが最大3回出る（実測: 3回）。
//
// **配線を1系統に減らす選択は取らない。**
//   組織設定のコマンドは `C:\Program Files\sigmaxyz-dist\hooks\...` という絶対パスで、
//   本体を置くのは第①層（管理者フェーズ）である。つまり組織設定だけでは動かない。
//   逆に第①層だけにすると、その配線が壊れた端末で方針表示が消える
//   （2026-08-20 に実際に起きた。第①層が構文エラーで落ち、組織設定側が表示を出していた）。
//   どちらも要るので、**表示側で1回に抑える。**
//
// ここは表示の抑制であり、**ガードの強度には影響しない**（失敗しても2回出るだけ）。
// だから素直に fail-open にする。**ガード側で同じことは絶対にやらない** —
// あちらで重複排除を誤ると「ガードが黙って飛ぶ」に直結する。
//
// 標準入力の session_id は使わない。フックは標準入力で JSON を受け取るが、
// **入力が来ない呼び出し方をされると同期読みでハングし、10秒で打ち切られてフック失敗になる**
// （＝いま直している事象そのものを自分で作る）。代わりに短い時間窓で判定する。
// 副作用: 15秒以内に2つ目のセッションを開始すると、そちらの表示が出ない。
// 表示だけの影響なので許容する。
function shownJustNow() {
  try {
    const dir = path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'sigmaxyz-dist');
    fs.mkdirSync(dir, { recursive: true });
    const mark = path.join(dir, 'banner-last');
    const WINDOW_MS = 15000;
    const now = Date.now();
    if (fs.existsSync(mark)) {
      const age = now - fs.statSync(mark).mtimeMs;
      // 未来の日時（時刻変更・別端末の同期）は無視して表示側に倒す
      if (age >= 0 && age < WINDOW_MS) return true;
    }
    fs.writeFileSync(mark, String(now));
    return false;
  } catch (e) {
    return false;   // 測れないなら表示する（方針表示が消えるより2回出るほうがまし）
  }
}

if (shownJustNow()) {
  process.stdout.write(JSON.stringify({ continue: true, suppressOutput: true }));
  process.exit(0);
}

const g = inspectGuards();
const polBroken = envPolicyBroken();
const guardTotal = g.wired + g.missing.length;
let guardLine, guardWarn;
if (g.state === 'ok') {
  guardLine = 'ガードの状態          : ' + g.wired + '/' + guardTotal + ' 配線済み' +
    (g.policy === 'missing' ? '（**方針ファイルが見つかりません。下限が効きません**）' : '');
  guardWarn = '';
} else if (g.state === 'partial') {
  guardLine = 'ガードの状態          : **' + g.wired + '/' + guardTotal +
    ' のみ配線済み。不足: ' + g.missing.join(', ') + '**';
  guardWarn = '\n**一部のガードが動いていません。自動ブロックを前提にしないでください。**' +
    ' AD へ連絡してください（ad_sherpa@sigmaxyz.com）。';
} else if (g.state === 'no-file-layer') {
  // 誤報にしない。ファイル層が無いこと自体はこの環境では正しい。
  guardLine = 'ガードの状態          : ファイル層の下限はありません（' + g.note + '）';
  guardWarn = '\n**この環境の自動ブロックはプラグイン経路だけに依存しています。**' +
    ' 機微情報を扱う前に、表示が出ていること自体を確認してください。';
} else if (g.state === 'no-wiring' || g.state === 'no-guards') {
  guardLine = 'ガードの状態          : **起動していません（' + g.note + '）**';
  guardWarn = '\n**自動ブロックは効いていません。** 機微情報を扱う前に AD へ連絡してください' +
    '（ad_sherpa@sigmaxyz.com）。';
} else {
  guardLine = 'ガードの状態          : 測定できませんでした' + (g.note ? '（' + g.note + '）' : '');
  guardWarn = '\n自動ブロックの状態を確認できません。`run-claude-doctor.bat` で点検してください。';
}
// N-5: ②の方針が壊れていることを状態行に足す。**下限は破れないが、指定は効いていない。**
//   「弱くなった」ではなく「指定が落ちた」なので、その通りに書く。
if (polBroken) {
  guardLine += '（**組織設定の方針を解釈できません。指定した内容は効いていません**）';
  guardWarn += '\n**組織設定で指定した方針が反映されていません。**' +
    ' 下限（緩められない項目）は効いていますが、上乗せ分は落ちています。' +
    ' AD へ連絡してください（ad_sherpa@sigmaxyz.com）。';
}
// 再実行の案内。ガードの警告と同じく枠の下に出す（枠内の行は毎回同じ内容で、読み飛ばされやすい）。
const up = inspectUserPhase();
let upWarn = '';
if (up.state === 'behind') {
  upWarn = '\n**配布が更新されています（この PC は版 ' + up.applied + '、最新は版 ' + up.available + '）。**' +
    ' Claude Code と VS Code をすべて閉じてから、' +
    path.join(ws, 'Installer', 'Setup.bat') + ' を実行してください。届く変更:' +
    up.changes.map((c) => '\n  版' + c.revision + ': ' + (c.summary || '')).join('');
} else if (up.state === 'unknown') {
  upWarn = '\n配布の適用状況を確認できませんでした（' + up.note + '）。' +
    path.join(ws, 'Installer', 'Setup.bat') + ' を実行すると記録し直します。';
}
const tv = inspectToolVersions();
let tvWarn = '';
if (tv.state === 'stale') {
  tvWarn = '\n**更新が必要なツールがあります。** Claude Code と VS Code を閉じてから更新してください:' +
    tv.stale.map((s) => '\n  ' + s.label + '（いまの版 ' + s.have + '、必要な版 ' + s.min + ' 以上）' +
      (s.why ? ' 理由: ' + s.why : '') + '\n    更新方法: ' + s.how).join('');
}
if (tv.skipped) {
  tvWarn += '\n時間内に確かめきれなかったツールがあります（次回の起動で確かめます）。';
}
if (tv.ignored && tv.ignored.length) {
  tvWarn += '\nツールの更新確認の一覧（組織設定）に確かめられない項目があります: ' + tv.ignored.join(', ') +
    '。AD へ連絡してください（ad_sherpa@sigmaxyz.com）。';
}
if (tv.state === 'broken') {
  // 一覧が壊れていると、脆弱性の知らせが黙って出なくなる。設定した側に気付かせる。
  tvWarn = '\nツールの更新確認の一覧（組織設定）を解釈できないため、更新の確認をしていません。' +
    ' AD へ連絡してください（ad_sherpa@sigmaxyz.com）。';
}
const banner =
  `[SIGMAXYZ 管理AI環境] テクノロジーマネジメントグループ(TM) 管理ポリシー適用中\n` +
  `─────────────────────────────────────────────\n` +
  `自由に使える領域      : ${ws}/\n` +
  `自分で追加できるもの  : スキル(~/workspace/.claude/commands)・MCP・自前フック/ハーネス\n` +
  `固定（変更/無効化不可）: セキュリティ/コンプラのフック・deny ルール（managed-settings）\n` +
  `${guardLine}\n` +
  `フェアユース          : 席ライセンスの共有・個人アカウント混在は規約違反。会社アカウントで利用。\n` +
  `機微情報              : APIキー/秘密鍵/「社外秘」等は書込・外部送信を自動ブロック。マイナンバー・カード番号は検知して警告（文脈により自動ブロック）。\n` +
  `─────────────────────────────────────────────` + guardWarn + upWarn + tvWarn;
process.stdout.write(JSON.stringify({ systemMessage: banner, continue: true, suppressOutput: false }));
process.exit(0);