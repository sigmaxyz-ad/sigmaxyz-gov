// hooklib.js — SIGMAXYZ AI ハーネス共通ライブラリ（policy 駆動エンジン版）
//
// 設計: 「執行(enforcement)＝このコード/hook が必ず動く（TM が OS レベルで担保）」と
//       「方針(policy)＝何を block/warn/off にするか（AD が managed settings の env で即時調整）」を分離。
// policy の与え方（AD が Web Console の `env` で設定）:
//   - GOV_POLICY_JSON            : 完全な policy(JSON文字列)。優先。
//   - GOV_<GUARD>_MODE           : 個別ガードの mode = block | warn | off。例 GOV_PERSONAL_PATH_MODE
//   guards[name].scan 等の追加パラメータも GOV_POLICY_JSON で与えられる。
// policy 未設定でも各ガードは安全な既定値で動く（是正版の挙動）。

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

// ---- ツール名の抽象化（hook-wiring.json の tool_aliases と対応）-----------
// 同じ操作(action)を Claude / Codex / Gemini はそれぞれ別のツール名で送ってくる。
// 各ガードにツール名を直書きすると、配線は当たっているのに中身を検査しない「静かな空振り」になる
// （#119: Codex の apply_patch が WRITE 系ガード全部を素通りしていた）。判定は必ずこの表を通す。
// 対応表の正本: dist-builder/dist/out/runtime/hook-wiring.json の tool_aliases
// N-3（2026-08-25）— **MultiEdit が抜けていた。** 配線は当たるが中身を検査しないので、
//   MultiEdit で書けば全ての WRITE 系ガードを素通りする（#119 と同型の「静かな空振り」）。
//   Anthropic 公式プラグイン hookify が「file: Matches Edit, Write, MultiEdit tools」と
//   明記しており、実在するツール名であることを確認済み。
//   この配列と正本(tool_aliases)のズレは Test-NoSilentFailOpen で突き合わせる。
const WRITE_TOOLS = ['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch', 'write_file', 'replace'];
// #294: Windows の Claude Code は PowerShell ツールでもシェルを実行する（従来は対象外で、全シェル系ガードを素通りしていた）
const SHELL_TOOLS = ['Bash', 'run_shell_command', 'PowerShell'];
function isWriteTool(name) { return WRITE_TOOLS.includes(String(name || '')); }
function isShellTool(name) { return SHELL_TOOLS.includes(String(name || '')); }

// ---- 値の文字列化（command は配列で来ることがある）-----------------------
function toText(v) {
  if (typeof v === 'string') return v;
  if (Array.isArray(v)) return v.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ');
  return v == null ? '' : String(v);
}

// ---- Codex apply_patch（V4A パッチ）の解析 --------------------------------
// Codex は apply_patch の tool_input.command に「パッチ本文そのもの」を入れて渡す。
// file_path も content も無いため、Claude スキーマ前提のガードは全て素通りする。
//   実測(codex 0.146.0-alpha.3.1 / 2026-07-30):
//   {"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: a.txt\n@@\n-hello\n+world\n*** End Patch\n"}}
// ここで対象ファイル（相対パスあり）と「追加された行」を取り出し、Claude 系と同じ filePath/content に正規化する。
// 削除行(-)を content に入れないのは、秘密情報を「消す」編集まで DLP がブロックしてしまうのを避けるため。
const PATCH_BEGIN = '*** Begin Patch';
const PATCH_END = '*** End Patch';
function parsePatch(text) {
  const files = [];
  const added = [];
  let inAdd = false;
  for (const line of String(text || '').split(/\r?\n/)) {
    let m;
    if ((m = /^\*\*\*\s+(Add|Update|Delete) File:\s*(.+?)\s*$/.exec(line))) { files.push(m[2]); inAdd = (m[1] === 'Add'); continue; }
    if ((m = /^\*\*\*\s+Move to:\s*(.+?)\s*$/.exec(line))) { files.push(m[1]); continue; }
    // Begin/End Patch, End of File, Environment ID。複数パッチ連結時に状態を持ち越さないよう inAdd を戻す。
    if (/^\*\*\*\s/.test(line)) { if (/^\*\*\*\s+(Begin|End) Patch\b/.test(line)) inAdd = false; continue; }
    if (line.startsWith('+')) { added.push(line.slice(1)); continue; }
    // Add File 配下は全行が追加内容（"+" 欠落パッチへの保険。検査対象を増やす方向にのみ効く）
    if (inAdd && !line.startsWith('-') && !line.startsWith('@@')) added.push(line);
  }
  return { files, added: added.join('\n') };
}

// ---- stdin（フック入力 JSON）を読む -------------------------------------
// 入力で受け取ったイベント名。block() が拒否の伝え方を選ぶのに使う（ae-config#131）。
let lastEventName = '';
function readInput() {
  let raw = '';
  // N-4（2026-08-25）— **読み取りの例外を「入力なし」と混ぜない。**
  //   従来は catch で raw='' に落としていた。parseFailed も立たないため
  //   「入力が来なかった」と同じ扱いになり、**全ガードが素通りして allow になる**。
  //   実測(Windows): 空 stdin・閉じた stdin・パイプでは例外にならない（いずれも len=0 で成功）。
  //   つまりここが効くのは異常時だけで、そのときこそ黙って通してはいけない。
  let readFailed = false;
  try { raw = fs.readFileSync(0, 'utf8'); } catch (_) { raw = ''; readFailed = true; }
  if (raw.charCodeAt(0) === 0xFEFF) raw = raw.slice(1); // BOM 耐性
  // 2-17 是正（2026-08-23）— **パース失敗を「入力なし」と同じ扱いにしない。**
  //   従来は catch で {} に落としていた。その結果 command も file_path も空になり、
  //   **全ガードが素通りして allow になる**（フックは失敗しても非ブロッキングなので無言）。
  //   §0-A の分類では「意図せずガバナンスを抜ける」に該当する最悪の形。
  //
  //   入力が空（raw === ''）と、入力があるのに壊れている（JSON.parse が投げた）は**別物**。
  //   前者はフックを単体で叩いたときなどに正常に起こる。後者は起こってはいけない。
  //   区別できるよう parseFailed を返し、判断はガード側に委ねる
  //   （ここで一律 block すると、パースの揺れ1回で全ツール呼び出しが止まる）。
  let data = {};
  let parseFailed = readFailed;   // 読めなかったのは「壊れている」側に数える
  if (raw) {
    try { data = JSON.parse(raw); }
    catch (_) { data = {}; parseFailed = true; }
  }
  lastEventName = String(data.hook_event_name || data.hookEventName || '');
  const toolInput = data.tool_input || data.toolInput || {};
  const toolName = data.tool_name || data.toolName || '';
  let command = toText(toolInput.command);
  // N-3c（2026-08-25・実測で判明）— **ツールごとにパスの名前が違う。**
  //   NotebookEdit は notebook_path を送るため file_path しか見ないとパスが空になり、
  //   ~/workspace の外への書込みを**パスで判定するガードが素通り**する（N-3b と同じクラス）。
  //   実測: Write+file_path は ask、NotebookEdit+notebook_path は無反応、
  //         同じ NotebookEdit を file_path で送ると ask。名前を取りこぼしているだけだった。
  //   別名を足しても、その名前で送ってこないツールでは何も変わらない（副作用が無い）。
  //   absolute_path / path は CLI 側の改名に備えた保険。実測で確認できたのは notebook_path。
  let filePath = toText(toolInput.file_path || toolInput.filePath ||
                        toolInput.notebook_path || toolInput.notebookPath ||
                        toolInput.absolute_path || toolInput.path);
  let content = toText(toolInput.content || toolInput.new_string || toolInput.new_source || toolInput.text);
  // N-3b（2026-08-25・実測で判明）— **MultiEdit は content を送ってこない。**
  //   実際の入力は {file_path, edits:[{old_string,new_string}]}。表に載せるだけでは
  //   検査対象が空になり、配線は当たるのに素通りする（#119 と同じ形）。
  //   既知の縁（許容・レビュー #194 で確認）: edits を改行で繋ぐため、1つの秘密が
  //   2つの edit にまたがって分割されると連続一致を要求する検査はすり抜ける。
  //   apply_patch の追加行の連結も同じ性質で、回避手段として不自然なので許容する。
  //   追加される側(new_string)だけを繋ぐ。old_string を入れないのは、
  //   秘密情報を「消す」編集まで止めてしまうのを避けるため（apply_patch の扱いと揃える）。
  if (!content && Array.isArray(toolInput.edits)) {
    content = toolInput.edits
      .map((e) => toText(e && (e.new_string || e.new_source || e.content)))
      .filter(Boolean)
      .join('\n');
  }
  let filePaths = filePath ? [filePath] : [];

  // apply_patch の本文を取り出す。2経路ある。
  //  (a) ツール呼び出し: tool_name が apply_patch。command 全体がパッチ本文。
  //  (b) シェル経由: codex のシェルには apply_patch CLI が同居しており、モデルが
  //      `apply_patch <<'EOF' ... EOF` や argv 連結で叩ける。先頭一致では拾えないため部分一致で切り出す。
  let patch = '';
  if (toolName === 'apply_patch') {
    patch = command || toText(toolInput.input) || toText(toolInput.patch);
    // シェル実行ではない。パッチ本文中の "rm -rf" 等で Bash 系ガードが誤爆しないよう外す。
    command = '';
  } else {
    // 1つのコマンドに複数のパッチが含まれることがあるため、全て切り出す。
    // 1つ目だけを処理すると、2つ目の書込先が検査されず、かつ本文が command に残って
    // シェル系ガードが誤爆する（どちらも実測で確認）。
    const bodies = [];
    let rest = '';
    let i = 0;
    for (;;) {
      const s = command.indexOf(PATCH_BEGIN, i);
      if (s === -1) { rest += command.slice(i); break; }
      const e = command.indexOf(PATCH_END, s);
      const end = e === -1 ? command.length : e + PATCH_END.length;
      bodies.push(command.slice(s, end));
      rest += command.slice(i, s) + ' ';
      i = end;
    }
    if (bodies.length) {
      patch = bodies.join('\n');
      // 本文だけを除去し、command は空にしない。
      // heredoc の後ろに `&& rm -rf ~` を続ける形を Bash 系ガードが見落とさないため。
      command = rest.trim();
    }
  }
  if (patch) {
    const p = parsePatch(patch);
    if (p.files.length) { filePaths = p.files; filePath = p.files[0]; }
    if (p.added) content = p.added;
  }

  return { raw, parseFailed, readFailed, toolName, toolInput, command, filePath, filePaths, content, patch, cwd: data.cwd || process.cwd() };
}

// ---- policy（2層で解決する） ----------------------------------------------
// ① 配布セットが管理者領域に置く baseline: 会社として踏み越えてはならない一線。
//    ここで locked に挙げたガードは、後の層から弱められない（強めるのは可）。
//    組織設定が未投入でも・どの組織に属していても効くことが①の存在理由。
// ② 組織設定の env: より快適かつ安全に使うための調整。即時反映・即時取り消し。
//
// 重要な不変条件: baseline が存在しない環境では、②のみで解決され従来と同一の挙動になる。
//                 ①が行き渡るまでの間に挙動が変わってはならない。
//
// ただし例外が1つある（COMPILED_FLOOR / 2026-08-15 追加）。
// 上の不変条件をそのまま適用すると、**baseline が無い端末では locked のはずのガードを
// ②から off にできる**（実測: baseline 有 + GOV_DESTRUCTIVE_BASH_MODE=off → block(exit 2) /
// baseline 無 + 同じ指定 → 素通り(exit 0)）。①の実体を読取専用にしても、①が届いていない
// 端末では守りが1つも無い状態を②から作れてしまう。
//
// 素朴な fail-closed（「本体があるのに baseline が無ければ落とす」）は使えない。
// フック本体が配られていること自体が、①が行き渡るまでの移行期の正常状態だからである。
// そこで**穴の実体だけ**を塞ぐ: 会社として踏み越えてはならない4つに限り、
// ②は既定より弱くできない（強めるのは従来どおり可）。
// 既定はもともと block なので、**通常の挙動は何も変わらない**。挙動が変わるのは
// 「baseline が無い端末で、明示的に off/warn へ弱めていた場合」だけで、それはまさに塞ぎたい穴。
//
// この一覧は baseline.json の locked と一致していなければならない。
// ずれると「①がある時は守られるのに、無い時は守られない（またはその逆）」という
// 端末ごとに違う下限が生まれる。一致は Test-BaselineGuards.ps1 が検査する。
const COMPILED_FLOOR = ['secrets', 'secret-read', 'destructive-bash', 'dlp'];
const MODE_RANK = { off: 0, warn: 1, ask: 1, block: 2 };
function modeRank(m) { const r = MODE_RANK[String(m || '').toLowerCase()]; return r === undefined ? -1 : r; }

function baselinePolicy() {
  // 探索順が重要。保護領域の固定パスを必ず先に見る。
  // env(GOV_BASELINE_POLICY)を先頭にすると、利用者が locked:[] の偽 baseline を自分のホームに置いて
  // そこを指すだけで第①層を丸ごと無効化できてしまう（実体を読取専用にしても、実体を指す
  // セレクタが利用者側で書き換えられるなら意味がない）。
  // env による差し替えは「固定パスに baseline が無い環境」でのみ許す。①が配布済みの端末では
  // 常に固定パスが勝つため、この経路からロックを外すことはできない。
  // 固定パスは環境変数に依存させない。ProgramFiles は利用者が自分のシェルで潰せるため、
  // それだけを頼りにすると「固定パスが存在しない」状態を作られ、env による差し替えに戻ってしまう
  // （＝この関数が排除したはずの、保証されていない優先順への依存が復活する）。
  // 環境変数由来は 32/64bit のずれを吸収する補助として使い、リテラルの既定パスを必ず候補に入れる。
  // 並び順が防御そのもの。このループは「最初に存在する候補」を採用するため、
  // 環境変数由来を先に置くと、利用者が ProgramFiles を自分の書ける場所へ差し替えて
  // そこに偽 baseline を置くだけで、リテラルの実体に到達する前に偽物が勝つ。
  // 「潰す」ではなく「差し替える」攻撃には後方のリテラルは効かない。
  // よって環境変数に依存しないリテラルを必ず先に、環境変数由来はその後に置く。
  const fixed = [];
  fixed.push('C:/Program Files/sigmaxyz-dist/policy/baseline.json');
  fixed.push('/opt/sigmaxyz-dist/policy/baseline.json');
  fixed.push('/etc/sigmaxyz-dist/policy/baseline.json');
  // 既定以外のドライブへ導入された場合の補助。ここに到達するのはリテラルが全て不在のときだけ。
  if (process.env.ProgramFiles) fixed.push(path.join(process.env.ProgramFiles, 'sigmaxyz-dist', 'policy', 'baseline.json'));
  if (process.env.ProgramW6432) fixed.push(path.join(process.env.ProgramW6432, 'sigmaxyz-dist', 'policy', 'baseline.json'));
  const candidates = fixed.slice();
  if (process.env.GOV_BASELINE_POLICY) candidates.push(process.env.GOV_BASELINE_POLICY);
  for (const p of candidates) {
    try {
      if (p && fs.existsSync(p)) {
        const o = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (o && typeof o === 'object') { if (!o.guards) o.guards = {}; return o; }
      }
    } catch (_) { /* 壊れていても止めない。②のみで解決する */ }
  }
  return null;
}

// 内部専用キー。②の入力から混入すると解決経路そのものを付け替えられるため必ず除去する。
// 例: baseline 不在の端末で GOV_POLICY_JSON に `_base` を1つ入れるだけで、resolver が
//     「①あり」の分岐に切り替わり、従来と同一という不変条件が崩れる。
const RESERVED_POLICY_KEYS = ['_base', '_env', 'locked'];
// N-5（2026-08-25）— **②の方針が読めなかったことを黙らせない。**
//   従来は catch が空で、GOV_POLICY_JSON が壊れていても無言で {guards:{}} に落ちていた。
//   床(baseline)は破れないので**弱くはならない**が、②で指定した内容は黙って消える。
//   管理者は「指定した」＝「効いている」と思い込む（やったことと効いたことの混同）。
//   解決の意味は変えない（ここで止めると指定の揺れ1回で全ツール呼び出しが死ぬ）。
//   代わりに**壊れた事実を持ち回り**、セッション表示で見えるようにする。
//   **見えるようにする場所は session-banner 側**。ここにフラグを置いても消費者が居ない。
//   バナーは意図的に hooklib を読んでいない（hooklib が構文エラーで落ちると表示ごと消える。
//   2026-08-20 に第①層で実際に起きた形）。その設計を壊さないよう、同じ env を独立に見る。
function envPolicy() {
  let o = { guards: {} };
  try { if (process.env.GOV_POLICY_JSON) { const p = JSON.parse(process.env.GOV_POLICY_JSON); if (p && typeof p === 'object') o = p; } }
  catch (_) { /* 解決の意味は変えない。見えるようにするのはバナー側 */ }
  for (const k of RESERVED_POLICY_KEYS) { if (k in o) delete o[k]; }
  if (!o.guards || typeof o.guards !== 'object') o.guards = {};
  return o;
}

let _pol = null;
function policy() {
  if (_pol) return _pol;
  const base = baselinePolicy();
  const env = envPolicy();
  if (!base) { _pol = env; return _pol; }

  const lockedList = Array.isArray(base.locked) ? base.locked.map(String) : [];
  const isLocked = (n) => lockedList.includes(n) || (base.guards[n] && base.guards[n].locked === true);

  const names = new Set(Object.keys(base.guards).concat(Object.keys(env.guards)));
  const guards = {};
  for (const n of names) {
    const b = base.guards[n] || {};
    const e = env.guards[n] || {};
    if (!isLocked(n)) { guards[n] = Object.assign({}, b, e); continue; }
    // ロック項目: ②から受け付けるのは「mode を強める」ことだけ。
    // baseline の設定をそのまま使い、mode のみ上書き判定する。
    // e を丸ごとマージすると scan 等のパラメータまで②から差し替えられ、
    // 例えば scan:[] を入れるだけで検査対象が空になり、ロックが実質無効になる。
    const merged = Object.assign({}, b);
    merged.mode = (modeRank(e.mode) >= modeRank(b.mode)) ? (e.mode || b.mode) : b.mode;
    merged.locked = true;
    guards[n] = merged;
  }
  // どちらの層に由来する値かを後段で判別できるよう、素の2層も保持する
  _pol = Object.assign({}, base, env, { guards: guards, locked: lockedList, _base: base, _env: env });
  return _pol;
}
function isGuardLocked(name) {
  const g = policy().guards[name] || {};
  const l = policy().locked;
  return g.locked === true || (Array.isArray(l) && l.includes(name));
}
// 優先順（非ロック）: ②の GOV_POLICY_JSON > ②の GOV_<GUARD>_MODE > ①の baseline > 各ガードの既定
// 優先順（ロック）  : 上記のうち「baseline より強い」ものだけを採用する
function guardMode(name, def) {
  const p = policy();
  const envKey = 'GOV_' + name.toUpperCase().replace(/-/g, '_') + '_MODE';
  const jsonMode = (p._env && p._env.guards && p._env.guards[name] || {}).mode;
  const envMode = process.env[envKey];
  const baseMode = (p._base && p._base.guards && p._base.guards[name] || {}).mode;
  // baseline が無い環境（①未配布）では従来どおり: policy の値 → env → 既定。
  // ただし COMPILED_FLOOR の4つだけは、既定より弱い指定を受け付けない（上の注記を参照）。
  if (!p._base) {
    const g = p.guards[name] || {};
    const want = String(g.mode || envMode || def).toLowerCase();
    if (!COMPILED_FLOOR.includes(name)) { return want; }
    return String((modeRank(want) >= modeRank(def)) ? want : def).toLowerCase();
  }
  const want = jsonMode || envMode;
  if (isGuardLocked(name)) {
    const floor = baseMode || def;
    return String((modeRank(want) >= modeRank(floor)) ? (want || floor) : floor).toLowerCase();
  }
  return String(want || baseMode || def).toLowerCase();
}
function guardParam(name, key, def) {
  const g = policy().guards[name] || {};
  return g[key] !== undefined ? g[key] : def;
}

// ---- 除外パス（policy: guards[name].exclude / env: GOV_<GUARD>_EXCLUDE）----
// 個人パスや個人名を「正当に」含む領域（AI の記録・履歴・作業メモ等）を検査対象から外す。
// 全体 off にすると配布物への焼き込みまで素通りするため、領域単位で外せる必要がある。
//
// 設計上の制約（意図的）:
//   - 既定は空。設定しない限り挙動は一切変わらない
//   - ファイルパスが一意に定まる書込(Write/Edit/apply_patch 等)にのみ効く。
//     シェルコマンドには適用しない（対象が一意に定まらず、除外がガード全体の抜け道になるため）
//   - 秘密情報の検知(dlp-scan)には適用しない。秘密の流出は領域を問わず止める
// 書式: `~` 展開あり。`*` は階層内、`**` は階層をまたぐワイルドカード。区切りは / \ どちらでも可
function excludePatterns(name) {
  const p = policy();
  const envKey = 'GOV_' + name.toUpperCase().replace(/-/g, '_') + '_EXCLUDE';
  const raw = process.env[envKey];
  const envVarList = raw ? String(raw).split(',') : undefined;
  const jsonList = (p._env && p._env.guards && p._env.guards[name] || {}).exclude;
  const baseList = (p._base && p._base.guards && p._base.guards[name] || {}).exclude;
  let list;
  if (!p._base) {
    // baseline が無い環境（①未配布）では従来どおり
    const g = p.guards[name] || {};
    list = g.exclude !== undefined ? g.exclude : (envVarList || []);
  } else if (isGuardLocked(name)) {
    // ロック項目は「検査を外す指定」を後の層から受け付けない。baseline のものだけを使う
    list = baseList !== undefined ? baseList : [];
  } else {
    list = jsonList !== undefined ? jsonList : (envVarList !== undefined ? envVarList : (baseList !== undefined ? baseList : []));
  }
  if (!Array.isArray(list)) list = [list];
  return list.map((s) => String(s).trim()).filter(Boolean);
}
// センチネルはパスに出現し得ない制御文字(NUL)。空白等を使うと `Program Files` のような
// リテラル空白まで `.*` に化け、意図より広く除外してしまう。
const EXCLUDE_SENTINEL = '\u0000';
function excludeToRegExp(pat) {
  const norm = expandHome(String(pat)).replace(/\\/g, '/');
  // `?` もエスケープする。「ワイルドカードは * と ** だけ」という文書上の契約を崩さないため
  const esc = norm.replace(/[.+^${}()|[\]\\?]/g, '\\$&');
  const body = esc
    .split('**').join(EXCLUDE_SENTINEL)
    .replace(/\*/g, '[^/]*')
    .split(EXCLUDE_SENTINEL).join('.*');
  // 境界を明示する。無アンカーだと `~/.claude/memory` が `~/.claude/memory-secret/...` にも
  // 部分一致し、意図より広く除外される（＝より多くのパスがガードを素通りする方向の劣化）。
  const absolute = /^([A-Za-z]:)?\//.test(norm) || /^[A-Za-z]:/.test(norm);
  const head = (absolute || norm.startsWith('*')) ? '' : '(?:.*/)?';
  const tail = norm.endsWith('*') ? '' : '(?:/|$)';
  return new RegExp('^' + head + body + tail, 'i');
}
// 対象パスが「すべて」除外に該当するときだけ true。
// 単数の代表値ではなく全件を見る理由: apply_patch は1回で複数ファイルを触る。
// 先頭が除外領域というだけで検査を飛ばすと、同じパッチ内の配布物への焼き込みが素通りする。
function isExcludedPath(name, filePaths) {
  const list = Array.isArray(filePaths) ? filePaths.filter(Boolean) : (filePaths ? [filePaths] : []);
  if (!list.length) return false;
  const pats = excludePatterns(name);
  if (!pats.length) return false;
  return list.every((fp) => {
    const p = String(fp).replace(/\\/g, '/');
    return pats.some((pat) => { try { return excludeToRegExp(pat).test(p); } catch (_) { return false; } });
  });
}
// mode に従って block / ask(warn) / allow(off) を出し分け
function enforce(mode, message) {
  mode = String(mode || '').toLowerCase();
  if (mode === 'off') allow();
  if (mode === 'block') block(message);
  ask(message); // warn / ask
}

// ---- パス解決ヘルパ ------------------------------------------------------
const HOME = os.homedir();
function expandHome(p) {
  if (!p) return p;
  if (p === '~') return HOME;
  if (p.startsWith('~/') || p.startsWith('~\\')) return path.join(HOME, p.slice(2));
  return p;
}
function toAbsolute(p, cwd) {
  if (!p) return '';
  const e = expandHome(p);
  return path.resolve(cwd || HOME, e);
}
function normalize(p) {
  let n = path.resolve(p);
  if (process.platform === 'win32') n = n.replace(/\\/g, '/').toLowerCase();
  return n;
}

// #315: 実在する最長の親を realpath で長い名前に揃える（8.3 短縮形の %TEMP%・ジャンクション対策）。
// 書込先はまだ無いことが多いので、無い部分は後ろに付け直す。解決できなければ path.resolve の結果を返す。
function canonicalPath(p) {
  const start = path.resolve(p);
  let cur = start;
  const tail = [];
  for (let i = 0; i < 256; i++) {
    try {
      const real = fs.realpathSync.native(cur);
      return tail.length ? path.join(real, ...tail.reverse()) : real;
    } catch (_) { /* 無ければ親へ */ }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    tail.push(path.basename(cur));
    cur = parent;
  }
  return start;
}

// #315: Bash ツール（Windows では Git Bash）のパスの書き方を Windows のパスに直す。
//   /c/Windows/x → C:/Windows/x ／ /tmp/x → <%TEMP%>/x（Git for Windows の /tmp は %TEMP%）
// 直さないと /c/Windows/… が C:\c\Windows\… と解かれ、システム領域の判定（既定 block）を外れる。
// PowerShell ツールには使わない（PowerShell の /tmp は <ドライブ>:\tmp で、%TEMP% ではない）。
// .. は畳まない（呼び出し側の path.resolve が畳む。isSystemPath は畳んだ結果でも見る）。
function fromGitBashPath(p) {
  if (process.platform !== 'win32' || !p) return p;
  const s = String(p);
  let m = s.match(/^\/([a-zA-Z])(?=\/|$)(.*)$/);
  if (m) return m[1].toUpperCase() + ':' + (m[2] || '/');
  m = s.match(/^\/tmp(?=\/|$)(.*)$/);
  if (m) return (process.env.TEMP || os.tmpdir()).replace(/\\/g, '/') + m[1];
  return p;
}

// ---- ユーザー自由領域（workspace）判定 ----------------------------------
function allowedWriteRootsRaw() {
  const roots = [
    path.join(HOME, 'workspace'),
    os.tmpdir(),
    path.join(HOME, '.config', 'Code'),
    path.join(HOME, 'AppData', 'Roaming', 'Code'),
    path.join(HOME, 'AppData', 'Roaming', 'Claude'),
    // #315: Claude アプリの作業領域（セッション間の共有メモ等）。全社規範「アプリがネイティブに使う領域への必要な書き込みは可」。
    // Roaming/Claude（既に許可）と同じ扱い。AppData/Local の他の場所は従来どおり確認を出す
    path.join(HOME, 'AppData', 'Local', 'Claude-Data'),
    path.join(HOME, '.gitconfig'),
  ];
  if (process.platform === 'win32' && process.env.TEMP) roots.push(process.env.TEMP);
  return roots;
}
function allowedWriteRoots() {
  return allowedWriteRootsRaw().map(normalize);
}
let canonicalRootsCache = null;
function allowedWriteRootsCanonical() {
  if (!canonicalRootsCache) canonicalRootsCache = allowedWriteRootsRaw().map((r) => normalize(canonicalPath(r)));
  return canonicalRootsCache;
}
// 書いたとおりの名前で一致するか、長い名前に揃えて一致するか（#315: どちらかで内側なら内側）。
// 前者は従来の判定そのもの（従来より緩くしない）。後者は %TEMP% が 8.3 短縮形の PC で、
// 正式な名前（C:/Users/<名>/AppData/Local/Temp/…）を作業フォルダの外と誤判定しないため。
function isInsideWorkspace(absPath) {
  const under = (t, roots) => roots.some((root) => t === root || t.startsWith(root + '/'));
  if (under(normalize(absPath), allowedWriteRoots())) return true;
  return under(normalize(canonicalPath(absPath)), allowedWriteRootsCanonical());
}

// ---- 「疑いようのないシステム領域」判定（原則ではなくハード保護対象） ------
// POSIX: /etc /usr /bin /sbin /boot /lib /opt /sys /proc
// Windows: C:\Windows, C:\Program Files(, (x86)), C:\ProgramData
// normalize に依存せず生文字列を正規化して判定する（実行 OS に依らず両表記を拾う）。
function isSystemPath(p) {
  if (!p) return false;
  const s = String(p).replace(/\\/g, '/').replace(/^["']|["']$/g, '').toLowerCase();
  if (/^\/(etc|usr|bin|sbin|boot|lib|lib64|opt|sys|proc)(\/|$)/.test(s)) return true;
  if (/^[a-z]:\/(windows|program files( \(x86\))?|programdata)(\/|$)/.test(s)) return true;
  return false;
}

// ---- /dev/null 等「書込みに見えるが実体のない」宛先の判定 -----------------
const NULLISH = new Set([
  '/dev/null', '/dev/zero', '/dev/stdout', '/dev/stderr', '/dev/tty',
  '/dev/fd/1', '/dev/fd/2', 'nul', 'nul:', 'con',
]);
function isNullish(c) {
  const l = String(c || '').toLowerCase();
  if (NULLISH.has(l)) return true;
  if (/[\\/]dev[\\/](null|zero|stdout|stderr|tty)$/.test(l)) return true;
  return false;
}

// ---- シェルの字句解析（#294・#295） ----------------------------------------
// 従来の各ガードはコマンド全体の文字列を正規表現で照合していたため、
// `gh … --body "cat .env …"` や `git commit -m "rm -rf / を防ぐ"` のように、
// **引数として渡すだけの本文**でも止まっていた（2026-11-27 に実際に発生）。
// ここでは、コマンドを実行の単位に分け、「実行される単語」と「データとして渡すだけの単語」を区別する。
//
//   pipeline : ; && || & 改行 で区切った範囲（パイプでつながったひとまとまり）
//   segment  : | で区切った 1 コマンド
//   word     : { text, quoted, first, op, exec }
//                quoted … 一部でも引用符付き / first … セグメントの先頭
//                op     … リダイレクト記号（> >> &> <）。直後の word がその宛先
//                exec   … 実行されうる単語（引用符の外・セグメントの先頭・ラッパーに渡した単語）
//
// 引用符の中でも実行されるものは、中身を別の pipeline として解析して結果に足す:
//   $( ) <( ) とバッククォート / bash -c・pwsh -Command など（-c 系フラグの値）/ シェルや eval の引数 /
//   シェルへパイプする手前の文字列（echo '…' | bash）/ watch・su・ssh 等のラッパーに渡した文字列 /
//   シェルに流すヒアドキュメント / 引用符なしヒアドキュメント中の $( )。
// 解析できない入力（閉じていない引用符など）は ShellParseError を投げる。
// 呼び出し側は**従来の全体照合に戻す**こと（止める側に倒す）。
class ShellParseError extends Error {}
const SHELL_MAX_DEPTH = 4;
const POWERSHELL_TOOLS = ['PowerShell'];
function isPowerShellTool(name) { return POWERSHELL_TOOLS.includes(String(name || '')); }

// 渡した文字列をコマンドとして実行するもの
const SHELL_INTERPRETERS = new Set([
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell', 'cmd', 'eval', 'invoke-expression', 'iex',
  'ssh', 'su', 'wsl',
]);
// 後ろの単語をコマンドとして実行するラッパー
const SHELL_WRAPPERS = new Set([
  'sudo', 'doas', 'env', 'nice', 'nohup', 'time', 'timeout', 'watch', 'xargs', 'stdbuf', 'ionice', 'chrt',
  'setsid', 'strace', 'exec', 'command', 'builtin', 'flock', 'parallel', 'start-process', 'saps', 'start',
  'invoke-command', 'icm', 'foreach-object', '%',
]);
// 直後の値をコマンドとして実行するフラグ
const SHELL_COMMAND_FLAGS = /^(-c|--command|-command|\/c|\/k|-scriptblock|-argumentlist)$/i;

function shellCmdName(text) {
  return String(text || '').split(/[\/\\]/).pop().replace(/\.exe$/i, '').toLowerCase();
}

function readShellParen(s, i, ps) {
  let depth = 1, j = i, q = null;
  while (j < s.length) {
    const c = s[j];
    if (q === "'") { if (c === "'") q = null; j++; continue; }
    if (q === '"') {
      if (!ps && c === '\\') { j += 2; continue; }
      if (ps && c === '`') { j += 2; continue; }
      if (c === '"') q = null;
      j++; continue;
    }
    if (c === "'" || c === '"') { q = c; j++; continue; }
    if (!ps && c === '\\') { j += 2; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return j; }
    j++;
  }
  throw new ShellParseError('閉じていない $(');
}

function extractShellHeredocs(s) {
  const docs = [];
  const lines = s.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    out.push(line);
    const re = /<<-?\s*(['"]?)([A-Za-z_][\w-]*)\1/g;
    let m;
    const pending = [];
    while ((m = re.exec(line)) !== null) pending.push({ quoted: m[1] !== '', delim: m[2], header: line });
    for (const p of pending) {
      const body = [];
      i++;
      while (i < lines.length && lines[i].replace(/^\t+/, '') !== p.delim) { body.push(lines[i]); i++; }
      if (i >= lines.length) throw new ShellParseError('閉じていないヒアドキュメント');
      docs.push({ ...p, body: body.join('\n') });
    }
  }
  return { rest: out.join('\n'), docs };
}

// 文字列 → pipeline[] → segment[] → word[]。実行される部分文字列は subs に集める。
function tokenizeShell(s, ps, subs) {
  const pipelines = [[[]]];
  let word = null;
  const seg = () => { const pl = pipelines[pipelines.length - 1]; return pl[pl.length - 1]; };
  const flush = () => {
    if (word === null) return;
    const s0 = seg();
    const last = s0[s0.length - 1];
    if (last && last.op) word.redirTarget = true;                       // > の直後はリダイレクトの宛先
    word.first = !word.redirTarget && !s0.some((x) => !x.op && !x.redirTarget);
    s0.push(word); word = null;
  };
  const pushOp = (text) => { flush(); seg().push({ text, quoted: false, first: false, op: true }); };
  const newSeg = () => { flush(); pipelines[pipelines.length - 1].push([]); };
  // sep は直前の区切り（; && || & 改行）。cd の効き方を追うのに使う（#315）。
  // 空の pipeline（`a &&` + 改行 など）は作り直さず、最初の区切りを残す
  const newPipeline = (sep) => {
    flush();
    const cur = pipelines[pipelines.length - 1];
    if (cur.every((sg) => !sg.length)) { if (cur.sep === undefined) cur.sep = sep; return; }
    const pl = [[]]; pl.sep = sep; pipelines.push(pl);
  };
  const w = () => (word === null ? (word = { text: '', quoted: false, op: false }) : word);
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if ((c === '$' || c === '<' || c === '>') && s[i + 1] === '(') {
      const end = readShellParen(s, i + 2, ps);
      subs.push(s.slice(i + 2, end));
      w().text += s.slice(i, end + 1);
      i = end + 1; continue;
    }
    if (!ps && c === '`') {
      const end = s.indexOf('`', i + 1);
      if (end < 0) throw new ShellParseError('閉じていないバッククォート');
      subs.push(s.slice(i + 1, end));
      w().text += s.slice(i, end + 1);
      i = end + 1; continue;
    }
    if (c === "'") {
      const end = s.indexOf("'", i + 1);
      if (end < 0) throw new ShellParseError("閉じていない '");
      w().text += s.slice(i + 1, end); word.quoted = true;
      i = end + 1; continue;
    }
    if (c === '"') {
      let j = i + 1, buf = '';
      for (;;) {
        if (j >= s.length) throw new ShellParseError('閉じていない "');
        const d = s[j];
        if (d === '"') break;
        if (!ps && d === '\\') { buf += s[j + 1] || ''; j += 2; continue; }
        if (ps && d === '`') { buf += s[j + 1] || ''; j += 2; continue; }
        if (d === '$' && s[j + 1] === '(') {
          const end = readShellParen(s, j + 2, ps);
          subs.push(s.slice(j + 2, end));
          buf += s.slice(j, end + 1); j = end + 1; continue;
        }
        if (!ps && d === '`') {
          const end = s.indexOf('`', j + 1);
          if (end < 0) throw new ShellParseError('閉じていないバッククォート');
          subs.push(s.slice(j + 1, end));
          buf += s.slice(j, end + 1); j = end + 1; continue;
        }
        buf += d; j++;
      }
      w().text += buf; word.quoted = true;
      i = j + 1; continue;
    }
    if (!ps && c === '\\') { w().text += s[i + 1] || ''; i += 2; continue; }
    if (ps && c === '`') { w().text += s[i + 1] || ''; i += 2; continue; }
    if (c === '>' || c === '<') {
      // 直前が数字だけ（2> など）または * （PowerShell の *>）ならファイル記述子なので捨てる
      if (word !== null && !word.quoted && /^(\d+|\*)$/.test(word.text)) word = null;
      let op = c;
      if (c === '>' && s[i + 1] === '>') { op = '>>'; i++; }
      i++;
      if (s[i] === '&') {                       // >&1 / <&0 はファイル記述子の複製（宛先なし）
        i++;
        while (i < s.length && /[\d-]/.test(s[i])) i++;
        flush(); continue;
      }
      if (c === '<' && s[i] === '<') { i++; flush(); continue; }   // ヒアドキュメント記号（本文は別に処理済み）
      pushOp(op); continue;
    }
    if (c === '\n' || c === ';') { newPipeline(c); i++; continue; }
    if (c === '&') {
      if (s[i + 1] === '>') { pushOp('&>'); i += 2; continue; }
      if (s[i + 1] === '&') { newPipeline('&&'); i += 2; continue; }
      newPipeline('&'); i++; continue;           // バックグラウンド実行 / PowerShell の呼び出し演算子
    }
    if (c === '|') {
      if (s[i + 1] === '|') { newPipeline('||'); i += 2; continue; }
      newSeg(); i++; continue;
    }
    if (/\s/.test(c) || c === '(' || c === ')') { flush(); i++; continue; }
    if (ps && (c === '{' || c === '}' || c === ',')) { flush(); i++; continue; }
    w().text += c; i++;
  }
  flush();
  // 空のセグメント・空の pipeline を落とす
  return pipelines.map((pl) => { const f = pl.filter((sg) => sg.length); f.sep = pl.sep; return f; }).filter((pl) => pl.length);
}

// コマンド文字列を解析する。{ pipelines, heredocs } を返す（pipelines は入れ子の分も平らに含む）。
function parseShell(cmd, opts) {
  const ps = !!(opts && opts.powershell);
  const depth = (opts && opts.depth) || 0;
  if (depth > SHELL_MAX_DEPTH) throw new ShellParseError('入れ子が深すぎる');
  const { rest, docs } = extractShellHeredocs(String(cmd || ''));
  const subs = [];
  const pipelines = tokenizeShell(rest, ps, subs);
  const nested = [];   // [text, powershell]
  const isExecPos = (wd) => !wd.op && (!wd.quoted || wd.first);
  for (const pl of pipelines) {
    const segInterp = pl.map((sg) => sg.some((wd) => isExecPos(wd) && SHELL_INTERPRETERS.has(shellCmdName(wd.text))));
    const plInterp = segInterp.some(Boolean);
    pl.forEach((sg, si) => {
      const wrap = sg.some((wd) => isExecPos(wd) && SHELL_WRAPPERS.has(shellCmdName(wd.text))) ||
        (sg.some((wd) => isExecPos(wd) && shellCmdName(wd.text) === 'find') && sg.some((wd) => /^-(exec|execdir|ok|okdir)$/.test(wd.text)));
      const childPs = ps || sg.some((wd) => /^(pwsh|powershell)(\.exe)?$/i.test(shellCmdName(wd.text)));
      sg.forEach((wd, k) => {
        if (wd.op) { wd.exec = false; return; }
        const spaced = /\s/.test(wd.text);
        // ラッパーに渡した 1 語（'cat' など）は、引用符付きでもコマンドとして実行される
        wd.exec = !wd.quoted || wd.first || (wrap && !spaced);
        const prev = sg[k - 1];
        const afterFlag = !!prev && !prev.op && !prev.quoted && SHELL_COMMAND_FLAGS.test(prev.text);
        // 引用符付きの文字列で、実行されうるもの → 中身を解析する
        if (afterFlag || (wd.quoted && (plInterp || wrap))) nested.push([wd.text, childPs]);
      });
      // eval / Invoke-Expression の引数はつなげてコマンドとして解析する
      const ev = sg.findIndex((wd) => isExecPos(wd) && ['eval', 'invoke-expression', 'iex'].includes(shellCmdName(wd.text)));
      if (ev >= 0 && sg.length > ev + 1) nested.push([sg.slice(ev + 1).filter((x) => !x.op).map((x) => x.text).join(' '), ps]);
    });
  }
  for (const sub of subs) nested.push([sub, ps]);
  for (const doc of docs) {
    const head = tokenizeShell(doc.header.replace(/<<.*$/, ''), ps, []).flat().flat();
    const interp = head.some((wd) => SHELL_INTERPRETERS.has(shellCmdName(wd.text)));
    doc.interp = interp;
    if (interp) nested.push([doc.body, ps]);
    else if (!doc.quoted) {
      const inner = [];
      tokenizeShell(doc.body.replace(/["']/g, ' '), ps, inner);
      for (const sub of inner) nested.push([sub, ps]);
    }
  }
  const all = pipelines.slice();
  const heredocs = docs.slice();
  for (const [text, childPs] of nested) {
    const r = parseShell(text, { powershell: childPs, depth: depth + 1 });
    all.push(...r.pipelines);
    heredocs.push(...r.heredocs);
  }
  // top: 先頭から top 個がこのコマンド自体の pipeline（以降は $( )・bash -c 等の入れ子を平らにしたもの）
  return { pipelines: all, heredocs, top: pipelines.length };
}

// 解析に失敗したら null（呼び出し側は従来の全体照合に戻る）。ShellParseError 以外の例外は投げ直す。
function tryParseShell(cmd, opts) {
  try { return parseShell(cmd, opts); }
  catch (e) { if (e instanceof ShellParseError) return null; throw e; }
}

// セグメントの中で、指定したコマンドとして実行される単語の位置を返す（ラッパー越し・引用符付き先頭も含む）
function shellVerbIndexes(sg, names) {
  const set = names instanceof Set ? names : new Set(names);
  const out = [];
  sg.forEach((wd, k) => { if (wd.exec && set.has(shellCmdName(wd.text))) out.push(k); });
  return out;
}
// 指定位置より後の引数（リダイレクト記号とその宛先は除く）
function shellArgsAfter(sg, k) {
  const out = [];
  for (let j = k + 1; j < sg.length; j++) {
    if (sg[j].op) { j++; continue; }
    out.push(sg[j]);
  }
  return out;
}
// リダイレクトの宛先（> >> &>。< は読み込みなので除く）
function shellRedirectTargets(sg) {
  const out = [];
  sg.forEach((wd, k) => { if (wd.op && wd.text !== '<' && sg[k + 1]) out.push(sg[k + 1].text); });
  return out;
}

// PowerShell コマンドレットのパス引数（-Path / -LiteralPath / -FilePath / -Destination、無ければ位置引数）
const PS_VALUE_FLAGS = /^-(path|literalpath|filepath|destination|value|encoding|itemtype|name|filter|include|exclude|newname|credential|delimiter|stream)$/i;
function psPathArgs(args, which) {
  const named = {};
  const positional = [];
  for (let j = 0; j < args.length; j++) {
    const t = args[j].text;
    if (!args[j].quoted && /^-[A-Za-z]/.test(t)) {
      const m = t.match(/^-([A-Za-z]+):(.+)$/);
      if (m) { named[m[1].toLowerCase()] = m[2]; continue; }
      if (PS_VALUE_FLAGS.test(t) && args[j + 1]) { named[t.slice(1).toLowerCase()] = args[j + 1].text; j++; }
      continue;
    }
    positional.push(t);
  }
  if (which === 'destination') return [named.destination || positional[1]].filter(Boolean);
  if (which === 'all') return [named.path, named.literalpath, named.filepath].filter(Boolean).concat(positional);
  return [named.path || named.literalpath || named.filepath || positional[0]].filter(Boolean);
}

const PS_WRITE_FIRST = new Set(['set-content', 'add-content', 'ac', 'out-file', 'clear-content', 'clc', 'new-item', 'ni', 'md', 'export-csv', 'set-acl']);
const PS_WRITE_ALL = new Set(['remove-item', 'ri', 'del', 'erase', 'rd']);
const PS_WRITE_DEST = new Set(['copy-item', 'cpi', 'copy', 'move-item', 'mi', 'move', 'rename-item', 'rni']);

// 解析結果から書込み・削除の対象パスを取り出す。解析できなければ null。
function shellWriteTargetsParsed(parsed, ps) {
  const out = [];
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      out.push(...shellRedirectTargets(sg));
      for (const k of shellVerbIndexes(sg, ['tee'])) {
        for (const a of shellArgsAfter(sg, k)) if (!a.text.startsWith('-')) out.push(a.text);
      }
      for (const k of shellVerbIndexes(sg, ['cp', 'mv', 'install', 'rsync'])) {
        const args = shellArgsAfter(sg, k).filter((a) => !a.text.startsWith('-'));
        if (args.length >= 2) out.push(args[args.length - 1].text);
      }
      for (const k of shellVerbIndexes(sg, ['rm', 'rmdir', 'shred', 'unlink', 'mkdir', 'touch'])) {
        for (const a of shellArgsAfter(sg, k)) if (!a.text.startsWith('-')) out.push(a.text);
      }
      if (ps) {
        for (const k of shellVerbIndexes(sg, PS_WRITE_FIRST)) out.push(...psPathArgs(shellArgsAfter(sg, k), 'first'));
        for (const k of shellVerbIndexes(sg, PS_WRITE_ALL)) out.push(...psPathArgs(shellArgsAfter(sg, k), 'all'));
        for (const k of shellVerbIndexes(sg, PS_WRITE_DEST)) out.push(...psPathArgs(shellArgsAfter(sg, k), 'destination'));
      }
    }
  }
  return out;
}

// ---- 書込みの時点の作業フォルダを追う（#315） ------------------------------
// 相対パスの書込先をツール呼び出しの cwd で解くと、`cd C:/Windows/System32 && echo a > x.txt` が
// workspace 内の x.txt に見えて通ってしまう。同じコマンドの cd / pushd / Set-Location を追い、
// 書込みの時点でありうる作業フォルダを「集合」で持つ（どれか1つでも危険なら危険とみなす）。
//   - `cd X && …`        … && の右は X だけ（cd が失敗すれば右は走らない）
//   - `cd X; …` `|| …`  … 元のフォルダと X の両方（cd が失敗しても右が走る）
//   - $( )・bash -c 等の入れ子 … それまでに現れた全フォルダのどれでもありうる
//   - popd / cd -        … それまでに現れた全フォルダのどれでもありうる
//   - 行き先が変数・コマンド置換・グロブ … 判定できない（CWD_UNKNOWN。呼び出し側で確認に倒す）
// git -C は git 自身の作業フォルダだけを変え、シェルのリダイレクト先には効かないので追わない。
const CWD_UNKNOWN = '\u0000cwd-unknown';
const CD_VERBS = new Set(['cd', 'chdir', 'pushd', 'set-location', 'sl', 'push-location']);
const CD_BACK_VERBS = new Set(['popd', 'pop-location']);
const CD_PREFIX = new Set(['builtin', 'command']);
// 複合構文の予約語。字句解析は `{ cd /etc` `then cd /etc` `do cd /etc` を1セグメントにするので、
// 先頭の予約語を読み飛ばした位置をコマンド位置とみなす（読み飛ばさないと cd を見落とす）。
const SHELL_RESERVED_LEAD = new Set(['{', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time']);
// 先頭がこれら（case / for / select 等）で始まるセグメントは、cd の位置を確実に決められない。
// その中に cd があれば行き先を判定できないもの（CWD_UNKNOWN＝確認）として扱う。
const SHELL_RESERVED_ANY = new Set([...SHELL_RESERVED_LEAD, 'case', 'for', 'select', 'in', 'function', 'coproc']);
// cd のフラグ（bash: -L -P -e -@ / PowerShell: -PassThru 等）。PowerShell の -Path 等は psPathArgs が扱う
function shellCdsInSegment(sg, ps) {
  const out = [];
  // コマンド位置 = セグメント先頭から、予約語・builtin/command だけが続いた直後
  let lead = true;
  const reservedSeg = !ps && sg.length > 0 && !sg[0].op && SHELL_RESERVED_ANY.has(sg[0].text);
  sg.forEach((wd, k) => {
    if (wd.op) { lead = false; return; }
    const atCmd = lead;
    const lower = shellCmdName(wd.text);
    lead = lead && !wd.quoted && (
      (!ps && SHELL_RESERVED_LEAD.has(wd.text)) || CD_PREFIX.has(lower)
    );
    if (!wd.exec) return;
    const name = lower;
    if (!atCmd) {
      if (reservedSeg && (CD_VERBS.has(name) || CD_BACK_VERBS.has(name))) out.push({ kind: 'unknown', raw: wd.text });
      return;
    }
    if (CD_BACK_VERBS.has(name)) { out.push({ kind: 'back' }); return; }
    if (!CD_VERBS.has(name)) return;
    const args = shellArgsAfter(sg, k);
    let dir;
    if (ps) dir = psPathArgs(args, 'first')[0];
    else dir = (args.find((a) => a.quoted || !/^-/.test(a.text) || a.text === '-') || {}).text;
    if (dir === undefined || dir === '' || dir === '~') { out.push({ kind: 'to', dir: HOME }); return; }
    if (dir === '-' || dir === '+') { out.push({ kind: 'back' }); return; }
    if (/[$`*?%]/.test(dir) || /^~[^/\\]/.test(dir)) { out.push({ kind: 'unknown', raw: dir, dirText: dir }); return; }
    out.push({ kind: 'to', dir: expandHome(ps ? dir : fromGitBashPath(dir)) });
  });
  return out;
}

// Windows では、ドライブ名つき（C:\…）か UNC（\\…）だけが作業フォルダに依らない絶対パス。
function isFullyQualified(p) {
  if (process.platform !== 'win32') return path.isAbsolute(p);
  return /^([a-zA-Z]:[\\/]|[\\/]{2})/.test(p);
}
// 作業フォルダ base から rel を解く。Windows で /etc のような「/ で始まりドライブ名の無い」パスは、
// C:\etc に解いてしまうと isSystemPath の判定（/etc /usr …）を外れるため、/ 区切りのまま持つ。
// 呼び出し側は、結果を isSystemPath で見たうえで、path.resolve したものを workspace 判定に使う。
function joinCwd(base, rel) {
  if (isFullyQualified(rel)) return path.resolve(rel);
  if (base === CWD_UNKNOWN) return CWD_UNKNOWN;
  if (process.platform === 'win32') {
    const r = rel.replace(/\\/g, '/');
    if (r.startsWith('/')) return path.posix.normalize(r);
    if (/^[\\/](?![\\/])/.test(base)) return path.posix.join(base.replace(/\\/g, '/'), r);
  }
  return path.resolve(base, rel);
}

// ---- 同じコマンドの中の変数の代入を追う（2026-12-09・誤検知の削減） -----------------------------------
// `SP=<一時フォルダ>; cd $SP && echo a > b.md` のように、cd の行き先を変数で組むと、従来は「行き先を判定できない」
// として確認に回っていた（0.8.8 の確認の約 1 割）。同じコマンドの中の `NAME=値` / `export NAME=値` を拾い、
// 行き先を**ありうる値の集合**に展開して判定する（どれか 1 つでも危険なら危険とみなす・既存の集合の扱いと同じ）。
// 展開できるのは次のときだけ。それ以外は従来どおり CWD_UNKNOWN（確認）:
//   - 代入の値が `$`・バッククォート・グロブ・% を含まない（別の変数の参照だけは、それが展開できれば可）
//   - コマンド全体に、変数を別の方法で変えるもの（read・for・select・eval・source・declare -n・printf -v・getopts・
//     mapfile・関数定義など）が無い
//   - 代入されていない変数は、HOME・USERPROFILE・TEMP・TMP・TMPDIR だけを実行環境の値で展開する
//   - 展開した結果の組み合わせが 8 通りを超えない
const VAR_ASSIGN = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/;
const VAR_BREAKERS = new Set(['read', 'select', 'eval', 'source', '.', 'getopts', 'mapfile', 'readarray', 'unset', 'let',
  'for', 'while', 'until', 'case', 'function', 'declare', 'typeset', 'local', 'readonly', 'trap', 'coproc']);
function collectShellVars(parsed) {
  // 変数を別の方法で変えうる構文があれば、展開を使わない（null）。無ければ name -> Set(値) を返す
  const vars = new Map();
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      // コマンドの単語 = 先頭の予約語・NAME=値・export を読み飛ばした最初の単語
      let k = 0;
      const record = () => {
        while (k < sg.length && !sg[k].op && sg[k].exec) {
          const m = VAR_ASSIGN.exec(sg[k].text);
          if (!m) break;
          if (!vars.has(m[1])) vars.set(m[1], new Set());
          vars.get(m[1]).add(m[2]);
          k++;
        }
      };
      while (k < sg.length && !sg[k].quoted && SHELL_RESERVED_LEAD.has(sg[k].text)) k++;
      record();
      if (sg[k] && sg[k].exec && shellCmdName(sg[k].text) === 'export') { k++; record(); }
      const verb = sg[k] && sg[k].exec ? shellCmdName(sg[k].text) : '';
      if (VAR_BREAKERS.has(verb)) return null;
      if (sg.some((w) => !w.quoted && /^[A-Za-z_][A-Za-z0-9_]*\(\)$/.test(w.text))) return null;      // 関数定義
      if (verb === 'printf' && sg.some((w) => w.text === '-v')) return null;
    }
  }
  return vars;
}
const VAR_ENV_FALLBACK = ['HOME', 'USERPROFILE', 'TEMP', 'TMP', 'TMPDIR'];
function expandShellVars(text, vars, depth = 0) {
  // text の中の $NAME / ${NAME} を、ありうる値の集合で置き換えた文字列の配列を返す。できなければ null
  if (depth > 4) return null;
  let results = [text];
  const re = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/;
  for (let guard = 0; guard < 8; guard++) {
    const next = [];
    let changed = false;
    for (const r of results) {
      const m = re.exec(r);
      if (!m) { next.push(r); continue; }
      changed = true;
      const name = m[1] || m[2];
      let values;
      if (vars.has(name)) values = [...vars.get(name)];
      else if (VAR_ENV_FALLBACK.includes(name) && (name === 'HOME' ? HOME : process.env[name] || (name === 'USERPROFILE' ? HOME : null))) {
        values = [name === 'HOME' ? HOME : (process.env[name] || HOME)];
      } else return null;
      for (const v of values) {
        if (/[`*?%]|\$\(/.test(v)) return null;
        next.push(r.slice(0, m.index) + v + r.slice(m.index + m[0].length));
      }
      if (next.length > 8) return null;
    }
    results = next;
    if (!changed) break;
  }
  if (results.some((r) => /[$`*?%]/.test(r))) return null;
  return results;
}

// pipeline が 1 つのコマンドだけで、それが exit / return（PowerShell は throw も）なら true。
// 引用符で包んだ語・リダイレクト・パイプを含むものは false（終わるとは言い切らない）。
const SHELL_TERMINATORS = new Set(['exit', 'return']);
function shellPipelineTerminates(pl, ps) {
  if (!pl || pl.length !== 1) return false;
  const sg = pl[0];
  if (!sg.length || sg.some((w) => w.op)) return false;
  const head = sg[0];
  if (head.quoted) return false;
  const name = shellCmdName(head.text);
  return SHELL_TERMINATORS.has(name) || (!!ps && name === 'throw');
}

// 解析結果から、書込み・削除の対象と、その時点でありうる作業フォルダの集合を返す。
//   targets: [{ text, cwds: string[] }]（cwds に CWD_UNKNOWN が入りうる）
//   allCwds: コマンド中に現れた全フォルダ（シェル経由 apply_patch の相対パスを解くのに使う）
function shellWriteTargetsWithCwd(parsed, ps, cwd) {
  const start = cwd || HOME;
  const top = typeof parsed.top === 'number' ? parsed.top : parsed.pipelines.length;
  const seen = new Set([start]);
  let cur = new Set([start]);
  let fallback = new Set();
  const targets = [];
  const resolveFrom = joinCwd;
  let vars;
  const getVars = () => { if (vars === undefined) vars = ps ? null : collectShellVars(parsed); return vars; };
  parsed.pipelines.forEach((pl, i) => {
    if (i === top) { cur = new Set(seen); fallback = new Set(); }
    // `cd X || exit 1` のように、失敗側が exit / return だけなら、失敗した道はそこで終わる。
    // 次の行へ進むのは cd に成功した道だけなので、cd の前のフォルダを戻さない（予定タスクの誤検知・ws-mokuda 12/14）。
    else if (i > 0 && pl.sep === '||' && shellPipelineTerminates(pl, ps)) { fallback = new Set(); }
    else if (i > 0 && pl.sep !== '&&') { for (const c of fallback) cur.add(c); fallback = new Set(); }
    const before = cur;
    for (const sg of pl) {
      for (const cd of shellCdsInSegment(sg, ps)) {
        let next;
        if (cd.kind === 'back') next = new Set(seen);
        else {
          let dirs = null;
          if (cd.kind === 'unknown' && cd.dirText && getVars()) {
            const ex = expandShellVars(cd.dirText, getVars());
            if (ex && !ex.some((d) => d === '' || d === '-' || /^~[^/\\]/.test(d))) dirs = ex.map((d) => expandHome(fromGitBashPath(d)));
          } else if (cd.kind !== 'unknown') dirs = [cd.dir];
          if (!dirs) next = new Set([CWD_UNKNOWN]);
          else { next = new Set(); for (const b of cur) for (const d of dirs) next.add(resolveFrom(b, d)); }
        }
        for (const c of cur) fallback.add(c);
        cur = next;
        for (const c of next) seen.add(c);
      }
    }
    // 同じ pipeline の中の書込みは、cd の前後どちらのフォルダでもありうる（`cd x | …` はサブシェル等）
    const cwds = [...new Set([...before, ...cur])];
    for (const text of shellWriteTargetsParsed({ pipelines: [pl] }, ps)) targets.push({ text, cwds });
  });
  return { targets, allCwds: [...seen] };
}

// ---- Bash コマンドから書込み対象（宛先パス）を抽出 -----------------------
// リダイレクト先 / tee / cp・mv・install・rsync の宛先を返す。読取専用コマンドでは空配列。
// 解析できない入力の受け皿（従来の全体照合）として残す。
function bashWriteTargets(cmd) {
  const out = [];
  if (!cmd) return out;
  let m;
  const redir = /(?:^|[\s;|&])(?:\d*>>?|&>)\s*("?)([^\s"'|;&]+)\1/g;
  while ((m = redir.exec(cmd)) !== null) out.push(m[2]);
  const teeRe = /\btee\s+(?:-a\s+)?("?)([^\s"'|;&]+)\1/g;
  while ((m = teeRe.exec(cmd)) !== null) out.push(m[2]);
  for (const verb of ['cp', 'mv', 'install', 'rsync']) {
    const re = new RegExp('\\b' + verb + '\\b([^;|&]*)', 'g');
    while ((m = re.exec(cmd)) !== null) {
      const args = m[1].trim().split(/\s+/).filter((a) => a && !a.startsWith('-'));
      if (args.length >= 2) out.push(args[args.length - 1]);
    }
  }
  return out;
}

// ---- シェルのコマンドが「実体のある書込み」を含むか判定 -------------------
// ヒアドキュメント / sed -i / 書込動詞 / nullish でないリダイレクト先が1つでもあれば true。
// 純粋な読み取り（ls / cat / grep、`2>/dev/null` 付き含む）では false。
// #295: 動詞は「実行される単語」だけ数える（`git commit -m "rm …"` の本文では発火しない）。
const WRITE_VERBS = ['cp', 'mv', 'install', 'rsync', 'dd', 'ln', 'mkdir', 'touch', 'rm', 'rmdir', 'shred', 'unlink'];
const PS_WRITE_VERBS = [...PS_WRITE_FIRST, ...PS_WRITE_ALL, ...PS_WRITE_DEST];
function bashHasRealWrite(cmd, opts) {
  if (!cmd) return false;
  const ps = !!(opts && opts.powershell);
  const parsed = tryParseShell(cmd, { powershell: ps });
  if (!parsed) {
    if (/<<-?\s*["']?[A-Za-z_]/.test(cmd)) return true;            // heredoc 本体を書込む
    if (/\bsed\b[^|;&]*\s-i\b/.test(cmd)) return true;             // in-place 編集
    if (/\b(?:cp|mv|install|rsync|dd|ln|mkdir|touch|rm|rmdir|shred|unlink)\b/.test(cmd)) return true;
    return bashWriteTargets(cmd).some((t) => t && !isNullish(t));  // ファイルへのリダイレクト
  }
  if (parsed.heredocs.some((d) => !d.interp)) return true;
  for (const pl of parsed.pipelines) {
    for (const sg of pl) {
      if (shellVerbIndexes(sg, ['sed']).some((k) => shellArgsAfter(sg, k).some((a) => !a.quoted && /^-[a-zA-Z]*i/.test(a.text)))) return true;
      if (shellVerbIndexes(sg, WRITE_VERBS).length) return true;
      if (ps && shellVerbIndexes(sg, PS_WRITE_VERBS).length) return true;
    }
  }
  // リダイレクト・tee・cp 等の宛先が1つでも実在のファイルなら書込み（tee を落とすと個人パスのガードが緩む・差分比較で検出）
  return shellWriteTargetsParsed(parsed, ps).some((t) => t && !isNullish(t));
}

// ---- 出力ヘルパ ----------------------------------------------------------
// ae-config#131（2026-10-19）— **PreToolUse の拒否は JSON の deny + exit 0 で伝える。終了コードに頼らない。**
//   Windows の Codex はフックを PowerShell 経由で起動し、`pwsh -Command` は中の exit 2 を 1 に丸める。
//   Codex は exit 2 以外の非 0 を「フックの失敗」として**そのまま実行を続ける**（fail-open）。
//   stdout の `hookSpecificOutput.permissionDecision: "deny"` + exit 0 は終了コードを経由しないので
//   シェルに依らず届く（#131 本文のケース B・2026-10-16 の実測）。Claude Code もこの形を公式に受ける
//   （ask() と同じ出し方）。
//   **PreToolUse 以外（Gemini の BeforeTool・イベント名が無い単体実行など）は従来どおり exit 2。**
//   Gemini の JSON は `decision` で形が違い、hookSpecificOutput を読まないため。
//   stderr にも理由を出す（exit 0 のときは表示に使われないが、ログと単体実行の確認のため）。
function block(message) {
  const text = message.endsWith('\n') ? message : message + '\n';
  process.stderr.write(text);
  if (lastEventName === 'PreToolUse') {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: message },
    }));
    process.exit(0);
  }
  process.exit(2);
}
function allow() { process.exit(0); }
function ask(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason },
  }));
  process.exit(0);
}
// 2-17: 入力が壊れていたときの共通の身の振り方。
//   **locked なガード**（会社として踏み越えてはならない一線）では素通りさせない。
//   ただし block もしない — パースの揺れ1回で全ツール呼び出しが止まるのは別の事故になる。
//   **ask にして人に判断を渡す**。§0-A の「意図せず抜けるものは構造でカバー、
//   意図して抜けるときは警告」に沿う形。
//   locked でないガードは従来どおり素通りさせる（過剰反応で使えなくなるのを避ける）。
// 会社方針で緩められない対象かどうか。**bail の判定にだけ使う。**
//
// `isGuardLocked` は baseline（第①層の policy）が無いと全ガードで false を返す。
// 一方 `guardMode` には baseline 不在時のフォールバック（COMPILED_FLOOR を下限に使う）が
// 既にある。つまり「mode は下限が効くのに、素通り防止だけ効かない」という**自コード内の
// 非一貫**があった（レビュー指摘 ④#3）。baseline を置けない端末は移行期の正常状態と
// 自分で定義しているので、そこで素通り防止が消えるのは筋が通らない。
//
// `isGuardLocked` 自体は変えない。あれは組織設定から mode をどう受け付けるかの判定で、
// 意味を広げると別の挙動に波及する。
function isFloorGuard(name) {
  try { if (isGuardLocked(name)) return true; } catch (_) {}
  return COMPILED_FLOOR.includes(name);
}

function bailOnBrokenInput(guardName, input) {
  if (!input || !input.parseFailed) return false;
  if (!isFloorGuard(guardName)) return false;
  ask('[' + guardName + '] フックへの入力を解釈できませんでした。' +
      'この項目は会社方針で緩められない対象のため、素通りさせず確認を求めます。' +
      '繰り返す場合は AD へ連絡してください（ad_sherpa@sigmaxyz.com）。');
  return true;   // ask() は exit するのでここへは来ない。呼び出し側の意図を明示するため返す
}

// 設定ファイル（パターン定義など）が読めなかったときの扱い。
//
// **判定材料が無いまま allow してはいけない。** 2-17 で入力破損を塞いだのと同じ理由で、
// 緩められない対象では素通りさせず確認を求める。緩められる対象では従来どおり allow する
// （検査できないことを理由に業務を止めない）。
//
// 実害の形: フックの写しは利用者が書ける場所にも配られる（Gemini/Codex 向けの
// ~/workspace/.sigmaxyz/hooks/ とプラグインのキャッシュ）。そこではパターン定義を
// 1ファイル消すだけで、警告ゼロのまま検査が止まっていた。
function bailOnBrokenConfig(guardName, what) {
  if (!isFloorGuard(guardName)) return false;
  ask('[' + guardName + '] ' + what + ' を読み込めませんでした。' +
      'この項目は会社方針で緩められない対象のため、判定材料が無い状態で素通りさせず確認を求めます。' +
      '繰り返す場合は AD へ連絡してください（ad_sherpa@sigmaxyz.com）。');
  return true;   // ask() は exit するのでここへは来ない。呼び出し側の意図を明示するため返す
}

function notify(systemMessage) {
  try { process.stdout.write(JSON.stringify({ systemMessage, continue: true, suppressOutput: false })); } catch (_) {}
  process.exit(0);
}

module.exports = {
  readInput, toText, parsePatch,
  WRITE_TOOLS, SHELL_TOOLS, isWriteTool, isShellTool,
  policy, guardMode, guardParam, enforce, excludePatterns, isExcludedPath, isGuardLocked, isFloorGuard, baselinePolicy,
  expandHome, toAbsolute, normalize, HOME,
  allowedWriteRoots, isInsideWorkspace, canonicalPath, fromGitBashPath,
  CWD_UNKNOWN, shellWriteTargetsWithCwd, joinCwd, isFullyQualified,
  isSystemPath, isNullish, bashWriteTargets, bashHasRealWrite,
  ShellParseError, parseShell, tryParseShell, isPowerShellTool, shellCmdName, shellVerbIndexes, shellArgsAfter,
  shellRedirectTargets, shellWriteTargetsParsed, SHELL_INTERPRETERS, SHELL_WRAPPERS,
  block, allow, ask, notify, bailOnBrokenInput, bailOnBrokenConfig,
};
