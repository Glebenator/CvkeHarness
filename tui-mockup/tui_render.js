// Character-cell TUI layout & rendering engine mirroring internal/tui (Lip Gloss + Bubble Tea), in My Design Language.

window.TUI_RENDER = (function () {
  'use strict';

  const DATA = window.TUI_DATA;

  // ---------- Span & Line Primitives ----------

  function sp(text, cls, act) {
    return { text: String(text == null ? '' : text), cls: cls || '', act: act || '' };
  }

  function strWidth(s) {
    return Array.from(String(s || '')).length;
  }

  function lineWidth(spans) {
    let w = 0;
    for (let i = 0; i < spans.length; i++) w += strWidth(spans[i].text);
    return w;
  }

  function clipDisplay(s, maxW) {
    s = String(s || '');
    if (maxW <= 0) return '';
    const chars = Array.from(s);
    if (chars.length <= maxW) return s;
    if (maxW === 1) return '…';
    return chars.slice(0, maxW - 1).join('') + '…';
  }

  function padTo(s, width) {
    const w = strWidth(s);
    return w >= width ? s : s + ' '.repeat(width - w);
  }

  function cap(s) {
    s = String(s || '');
    return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
  }

  function clampLine(spans, maxW) {
    if (maxW <= 0) return [];
    const out = [];
    let used = 0;
    for (let i = 0; i < spans.length; i++) {
      const seg = spans[i];
      if (!seg || !seg.text) continue;
      const chars = Array.from(seg.text);
      if (used + chars.length <= maxW) {
        out.push(seg);
        used += chars.length;
      } else {
        const rem = maxW - used;
        if (rem > 0) {
          out.push(sp(chars.slice(0, rem).join(''), seg.cls, seg.act));
          used += rem;
        }
        break;
      }
    }
    return out;
  }

  function clipSpans(spans, maxW) {
    if (lineWidth(spans) <= maxW) return spans;
    if (maxW <= 1) return clampLine(spans, maxW);
    const cut = clampLine(spans, maxW - 1);
    const last = cut.length ? cut[cut.length - 1] : sp('');
    cut.push(sp('…', last.cls, last.act));
    return cut;
  }

  function padLine(spans, width, fillCls) {
    const clamped = clampLine(spans, width);
    const w = lineWidth(clamped);
    if (w < width) clamped.push(sp(' '.repeat(width - w), fillCls || ''));
    return clamped;
  }

  // Spans that already carry their own background keep it; everything else gets bgCls layered on.
  const KEEP_BG = /\bt-(chip|btn|cursor|tab-active|diff|banner|sunken|surface|selected|field|badge|bg-)/;

  function onBg(spans, bgCls) {
    return spans.map((s) => (KEEP_BG.test(s.cls || '') ? s : sp(s.text, (s.cls || 't-body') + ' ' + bgCls, s.act)));
  }

  function fillRow(spans, width, bgCls) {
    return padLine(onBg(clampLine(spans, width), bgCls), width, bgCls);
  }

  function selRow(spans, width) {
    return fillRow(spans, width, 't-bg-sel');
  }

  function joinSpans(parts, sepSpan) {
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      if (i > 0 && sepSpan) out.push(sp(sepSpan.text, sepSpan.cls, sepSpan.act));
      const p = parts[i];
      if (Array.isArray(p)) out.push(...p);
      else out.push(p);
    }
    return out;
  }

  // Left content with right-aligned spans in `width` cells; right side is dropped before left is cut short.
  function lr(left, right, width) {
    const rw = right && right.length ? lineWidth(right) : 0;
    const lw = lineWidth(left);
    if (rw === 0) return clipSpans(left, width);
    if (lw + 2 + rw <= width) return [...left, sp(' '.repeat(width - lw - rw)), ...right];
    const room = width - rw - 2;
    if (room >= Math.min(24, Math.floor(width / 2))) return [...clipSpans(left, room), sp('  '), ...right];
    return clipSpans(left, width);
  }

  function withRightSpans(leftSpans, rightSpans, indentStr, width) {
    if (!rightSpans || rightSpans.length === 0) return [clampLine(leftSpans, width)];
    const lw = lineWidth(leftSpans);
    const rw = lineWidth(rightSpans);
    if (lw + 2 + rw + 2 <= width) {
      const gap = width - 2 - lw - rw;
      return [clampLine([...leftSpans, sp(' '.repeat(gap)), ...rightSpans], width)];
    }
    return [clampLine(leftSpans, width), clampLine([sp(indentStr), ...rightSpans], width)];
  }

  // Mirrors ansi.Wrap via sanitize.go wrapPlain: word-wraps while keeping leading
  // indentation and interior spacing; spaces at a break are dropped; long words hard-wrap.
  function wrapPlain(text, width) {
    width = Math.max(1, width);
    const rawLines = String(text == null ? '' : text).replace(/\t/g, '    ').split('\n');
    const out = [];
    for (const raw of rawLines) {
      const tokens = raw.match(/ +|[^ ]+/g) || [];
      let cur = '';
      let curW = 0;
      let pend = '';
      let hasWord = false;
      const flush = () => {
        out.push(cur.replace(/ +$/, ''));
        cur = '';
        curW = 0;
      };
      for (const tok of tokens) {
        if (tok[0] === ' ') {
          pend += tok;
          continue;
        }
        const tw = strWidth(tok);
        const pw = strWidth(pend);
        if (curW + pw + tw <= width) {
          cur += pend + tok;
          curW += pw + tw;
          pend = '';
          hasWord = true;
          continue;
        }
        if (!hasWord && pw < width) {
          cur = pend;
          curW = pw;
        } else if (curW > 0) {
          flush();
        }
        pend = '';
        if (curW + tw <= width) {
          cur += tok;
          curW += tw;
          hasWord = true;
          continue;
        }
        let chars = Array.from(tok);
        while (chars.length > 0) {
          const room = Math.max(1, width - curW);
          cur += chars.slice(0, room).join('');
          curW += Math.min(room, chars.length);
          chars = chars.slice(room);
          if (chars.length > 0) flush();
        }
        hasWord = true;
      }
      if (!hasWord) {
        out.push(Array.from(raw).slice(0, width).join(''));
        continue;
      }
      out.push(cur.replace(/ +$/, ''));
    }
    return out.length ? out : [''];
  }

  function wrapRows(indent, cls, text, width) {
    const avail = Math.max(8, width - strWidth(indent));
    return wrapPlain(text, avail).map((l) => [sp(indent), sp(l, cls)]);
  }

  // Label column + wrapped value; continuation lines align under the value column.
  function kvRows(indent, label, labelW, value, valCls, width, opt) {
    opt = opt || {};
    const act = opt.act || '';
    const head = indent + padTo(label, labelW);
    const col = strWidth(head);
    const avail = Math.max(8, width - col);
    const first = [sp(indent), sp(padTo(label, labelW), opt.labelCls || 't-muted', act)];
    if (opt.valueSpans) {
      first.push(...opt.valueSpans);
      return [opt.right ? lr(first, opt.right, width) : clipSpans(first, width)];
    }
    let lines = wrapPlain(value, avail);
    if (opt.maxLines && lines.length > opt.maxLines) {
      lines = lines.slice(0, opt.maxLines);
      const li = lines.length - 1;
      lines[li] = clipDisplay(lines[li], avail - 1) + (strWidth(lines[li]) >= avail ? '' : '…');
      if (strWidth(lines[li]) > avail) lines[li] = clipDisplay(lines[li], avail);
    }
    first.push(sp(lines[0], valCls, act));
    const out = [opt.right ? lr(first, opt.right, width) : first];
    for (const l of lines.slice(1)) out.push([sp(' '.repeat(col)), sp(l, valCls, act)]);
    return out;
  }

  function shortID(s) {
    s = String(s || '').trim();
    return s.length > 12 ? s.slice(0, 12) : s;
  }

  function formatRemDuration(ms) {
    const sec = Math.max(0, Math.round(ms / 1000));
    if (sec >= 60 && sec % 60 === 0) return Math.floor(sec / 60) + 'm';
    if (sec >= 60) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
    return sec + 's';
  }

  function fmtK(n) {
    if (n >= 1000000) return (n / 1000000).toFixed(1).replace(/\.0$/, '') + 'M';
    if (n >= 1000) return (n / 1000).toFixed(1).replace(/\.0$/, '') + 'k';
    return String(n);
  }

  function formatUsage(u) {
    if (!u || (u.inputTokens === 0 && u.outputTokens === 0)) return '';
    return 'tokens ' + fmtK(u.inputTokens) + ' in · ' + fmtK(u.outputTokens) + ' out';
  }

  function pluralLines(n) {
    return n === 1 ? '1 line' : n + ' lines';
  }

  function rule(width, plain, indent) {
    indent = indent || 0;
    return [sp(' '.repeat(indent)), sp((plain ? '-' : '─').repeat(Math.max(0, width - indent * 2)), 't-border')];
  }

  function ptr(sel, plain) {
    if (!sel) return sp('  ');
    return plain ? sp('> ', 't-body') : sp('▸ ', 't-accent');
  }

  function chip(text, kind, plain, act) {
    if (plain) return sp('[' + text + ']', 't-body', act);
    return sp(' ' + text + ' ', kind === 'muted' ? 't-surface-muted' : 't-chip-' + kind, act);
  }

  function btn(label, act, plain, danger) {
    return plain ? sp('[ ' + label + ' ]', 't-body', act) : sp(' ' + label + ' ', danger ? 't-btn-danger' : 't-btn', act);
  }

  function plainTonePrefix(tone) {
    if (tone === 'ok') return 'ok: ';
    if (tone === 'danger') return 'error: ';
    if (tone === 'warn') return 'warning: ';
    return '';
  }

  function isProdLabel(e) {
    return e === 'prod' || e === 'production' || e.startsWith('prod-') || e.endsWith('-prod');
  }

  function envDisplay(t) {
    const env = String((t && t.environment) || '').trim();
    if (!env) return { text: 'environment not set', prod: false, set: false };
    if (isProdLabel(env.toLowerCase())) return { text: 'Production', prod: true, set: true };
    return { text: cap(env) + (t.verified ? '' : ' (unverified)'), prod: false, set: true };
  }

  // ---------- Box & Modal Placement (lipgloss.Border + lipgloss.Place) ----------

  function borderChars(kind, plain) {
    if (kind === 'double') return { tl: '╔', tr: '╗', bl: '╚', br: '╝', h: '═', v: '║' };
    if (plain) return { tl: '+', tr: '+', bl: '+', br: '+', h: '-', v: '|' };
    if (kind === 'rounded') return { tl: '╭', tr: '╮', bl: '╰', br: '╯', h: '─', v: '│' };
    return { tl: '┌', tr: '┐', bl: '└', br: '┘', h: '─', v: '│' };
  }

  function renderBox(contentLines, innerW, borderKind, borderCls, padX, padY, fillCls, plain) {
    padX = padX || 0;
    padY = padY || 0;
    const ch = borderChars(borderKind, plain);
    const totalInner = innerW + padX * 2;
    const padSp = () => sp(' '.repeat(padX), fillCls || '');
    const out = [];
    out.push([sp(ch.tl + ch.h.repeat(totalInner) + ch.tr, borderCls)]);
    for (let i = 0; i < padY; i++) out.push([sp(ch.v, borderCls), sp(' '.repeat(totalInner), fillCls || ''), sp(ch.v, borderCls)]);
    for (const ln of contentLines) {
      const padded = fillCls ? fillRow(ln, innerW, fillCls) : padLine(ln, innerW);
      out.push([sp(ch.v, borderCls), ...(padX ? [padSp()] : []), ...padded, ...(padX ? [padSp()] : []), sp(ch.v, borderCls)]);
    }
    for (let i = 0; i < padY; i++) out.push([sp(ch.v, borderCls), sp(' '.repeat(totalInner), fillCls || ''), sp(ch.v, borderCls)]);
    out.push([sp(ch.bl + ch.h.repeat(totalInner) + ch.br, borderCls)]);
    return out;
  }

  function placeCenter(boxLines, width, height, dimBackdrop) {
    const bh = boxLines.length;
    const bw = bh > 0 ? lineWidth(boxLines[0]) : 0;
    const topPad = Math.max(0, Math.floor((height - bh) / 2));
    const leftPad = Math.max(0, Math.floor((width - bw) / 2));
    const rightPad = Math.max(0, width - leftPad - bw);
    const bgCls = dimBackdrop ? 't-dim' : '';
    const emptyRow = dimBackdrop ? [sp(' '.repeat(width), bgCls)] : [];
    const out = [];
    for (let i = 0; i < topPad && out.length < height; i++) out.push(emptyRow);
    for (let i = 0; i < bh && out.length < height; i++) {
      const row = [
        ...(leftPad ? [sp(' '.repeat(leftPad), bgCls)] : []),
        ...boxLines[i],
        ...(rightPad && dimBackdrop ? [sp(' '.repeat(rightPad), bgCls)] : []),
      ];
      out.push(clampLine(row, width));
    }
    while (out.length < height) out.push(emptyRow);
    return out;
  }

  function railRule(cols, activeStart, activeLen, plain, indent) {
    indent = indent || 0;
    const w = Math.max(1, cols - indent * 2);
    const h = plain ? '-' : '─';
    const heavy = plain ? '=' : '━';
    const relStart = Math.max(0, Math.min(w, (activeStart || 0) - indent));
    const relLen = Math.max(0, Math.min(w - relStart, activeLen || 0));
    const out = indent ? [sp(' '.repeat(indent))] : [];
    if (relLen <= 0) {
      out.push(sp(h.repeat(w), 't-border'));
      return out;
    }
    if (relStart > 0) out.push(sp(h.repeat(relStart), 't-border'));
    out.push(sp(heavy.repeat(relLen), 't-rail-accent'));
    const rem = w - relStart - relLen;
    if (rem > 0) out.push(sp(h.repeat(rem), 't-border'));
    return out;
  }

  function titledRule(title, rightText, cols, plain, indent, titleCls) {
    indent = indent == null ? 2 : indent;
    const h = plain ? '-' : '─';
    const leftPart = [sp(' '.repeat(indent)), sp(title, titleCls || 't-bold'), sp(' ')];
    const rightPart = rightText ? [sp(' '), sp(rightText, 't-muted'), sp(' '.repeat(indent))] : [sp(' '.repeat(indent))];
    const used = lineWidth(leftPart) + lineWidth(rightPart);
    const dashN = Math.max(1, cols - used);
    return clipSpans([...leftPart, sp(h.repeat(dashN), 't-border'), ...rightPart], cols);
  }

  function panelize(rows, cols, plain) {
    if (plain) return rows;
    const w = Math.max(4, cols - 2);
    const pad = [sp(' '.repeat(w), 't-bg-surface')];
    return [pad, ...rows, pad].map((r) => [sp(' '), ...fillRow(clampLine(r, w), w, 't-bg-surface'), sp(' ')]);
  }

  function fitHeight(lines, height) {
    const out = lines.slice(0, height);
    while (out.length < height) out.push([]);
    return out;
  }

  // ---------- 1. Status Bar (status.go) ----------

  function connTone(connId) {
    return (DATA.CONN_STATES[connId] || DATA.CONN_STATES.NotSetUp);
  }

  function profileTitle(id) {
    const p = DATA.SECURITY_PROFILES.find((x) => x.id === id);
    return p ? p.title : cap(id || 'reasonable');
  }

  // Priority drop, one row at every width: 0 full · 1 no environment text · 2 no "reads ask first" ·
  // 3 no "Profile" label · 4 no taint count · 5 no profile name · 6 host clipped to fit ·
  // 7 short safety words · 8 no host. Production, sandbox off, session blocked, taint and the
  // connection word are never dropped.
  function renderStatusBar(state, cols, plain) {
    const info = state.status;
    const t = info.target || {};
    const host = String(t.host || '').trim() || 'localhost';
    const env = envDisplay(t);
    const sbxOn = !!(info.sandbox && info.sandbox.available);
    const sbxNote = state.config && state.config.sandboxInteractive === 'required' ? 'reads are blocked' : 'reads ask first';
    const taintN = (info.taint || []).length;
    const st = connTone(info.conn);

    const build = (level, hostText) => {
      const short = level >= 7;
      const showHost = level < 8;
      if (plain) {
        const parts = [];
        let hostPart = showHost ? hostText : '';
        if (env.prod) hostPart += (hostPart ? ' ' : '') + (short ? '[Prod]' : '[Production]');
        else if (level < 1 && showHost) hostPart += ' · ' + env.text;
        if (hostPart) parts.push(hostPart);
        parts.push(sbxOn ? (short ? 'Sandbox' : 'Sandbox: on') : (short ? 'no sandbox' : 'Sandbox: off') + (level < 2 ? ', ' + sbxNote : ''));
        if (info.blocked) parts.push(short ? 'error: blocked' : 'error: session blocked');
        else if (level < 5) parts.push((level < 3 ? 'Profile: ' : '') + profileTitle(info.profile));
        if (taintN > 0) parts.push((short ? 'tainted' : 'warning: tainted') + (level < 4 && taintN > 1 ? ' (' + taintN + ')' : ''));
        parts.push(plainTonePrefix(st.tone) + st.label);
        return { left: [sp(' ' + parts.join(level >= 7 ? '  ' : ' | '), 't-body')], right: [] };
      }
      const sep = level >= 3 ? '  ' : '   ';
      const segs = [];
      const hostSeg = [];
      if (showHost) hostSeg.push(sp(hostText, 't-sunken-bold'));
      if (env.prod) {
        if (hostSeg.length) hostSeg.push(sp(' ', 't-sunken'));
        hostSeg.push(chip(short ? 'Prod' : 'Production', 'danger', false));
      } else if (level < 1 && showHost) hostSeg.push(sp(' · ' + env.text, 't-sunken-muted'));
      if (hostSeg.length) segs.push(hostSeg);
      const sbxSeg = sbxOn
        ? [sp('●', 't-sunken-ok'), sp(short ? ' Sandbox' : ' Sandbox on', 't-sunken')]
        : [sp('●', 't-sunken-warn'), sp(short ? ' No sandbox' : ' Sandbox off', 't-sunken')];
      if (!sbxOn && level < 2) sbxSeg.push(sp(' · ' + sbxNote, 't-sunken-muted'));
      segs.push(sbxSeg);
      if (info.blocked) segs.push([chip(short ? 'Blocked' : 'Session blocked', 'danger', false)]);
      else if (level < 5) {
        const ps = [];
        if (level < 3) ps.push(sp('Profile ', 't-sunken-muted', 'open-profile-picker'));
        ps.push(sp(profileTitle(info.profile), 't-sunken', 'open-profile-picker'));
        segs.push(ps);
      }
      if (taintN > 0) segs.push([chip('▲ Tainted' + (level < 4 && taintN > 1 ? ' (' + taintN + ')' : ''), 'warn', false)]);
      const left = [sp(' ', 't-sunken'), ...joinSpans(segs, sp(sep, 't-sunken'))];
      const dotCls = st.tone === 'ok' ? 't-sunken-ok' : st.tone === 'warn' ? 't-sunken-warn' : st.tone === 'danger' ? 't-sunken-err' : 't-sunken-muted';
      const right = [sp(st.tone === 'muted' ? '○' : '●', dotCls, 'open-conn'), sp(' ' + st.label, st.tone === 'muted' ? 't-sunken-muted' : 't-sunken', 'open-conn'), sp(' ', 't-sunken')];
      return { left, right };
    };
    const fits = (b) => lineWidth(b.left) + (b.right.length ? 2 + lineWidth(b.right) : 0) <= cols;
    const emit = (b) => {
      if (plain) return padLine(clipSpans(b.left, cols), cols, '');
      const lw = lineWidth(b.left);
      const rw = lineWidth(b.right);
      if (lw + 2 + rw <= cols) return [...b.left, sp(' '.repeat(cols - lw - rw), 't-sunken'), ...b.right];
      return padLine(clipSpans([...b.left, sp('  ', 't-sunken'), ...b.right], cols), cols, 't-sunken');
    };
    for (let level = 0; level <= 8; level++) {
      let h = host;
      if (level === 6 || level === 7) {
        const rest = build(level, '');
        const avail = cols - lineWidth(rest.left) - (rest.right.length ? 2 + lineWidth(rest.right) : 0);
        if (avail < 6) continue;
        h = clipDisplay(host, Math.min(strWidth(host), avail));
      }
      const b = build(level, h);
      if (fits(b) || level === 8) return emit(b);
    }
    return [];
  }

  // ---------- 2. Tab Bar with integrated underline rail ----------

  function renderTabBar(state, cols, plain) {
    const pendingCount = DATA.pendingApprovals(state).length;
    const tabsDef = [
      { id: 'chat', num: '1', name: 'Chat' },
      { id: 'approvals', num: '2', name: 'Approvals', badge: pendingCount > 0 ? String(pendingCount) : '' },
      { id: 'jobs', num: '3', name: 'Jobs' },
      { id: 'config', num: '4', name: 'Config' },
    ];
    const left = [sp('  ')];
    let activeStart = 0;
    let activeLen = 0;
    tabsDef.forEach((t, i) => {
      const active = state.activeView === t.id;
      const act = 'tab:' + t.id;
      if (i > 0) left.push(sp(plain ? '  ' : '   '));
      const startCol = lineWidth(left);
      if (plain) {
        const txt = `${t.num} ${t.name}` + (t.badge ? ` (${t.badge})` : '');
        left.push(sp(active ? '[' + txt + ']' : txt, 't-body', act));
        if (active) {
          activeStart = startCol;
          activeLen = strWidth(txt) + 2;
        }
        return;
      }
      if (active) {
        left.push(sp(t.num + ' ', 't-accent', act), sp(t.name, 't-bold', act));
        if (t.badge) left.push(sp(' '), sp(' ' + t.badge + ' ', 't-chip-warn', act));
        activeStart = startCol;
        activeLen = lineWidth(left) - startCol;
      } else {
        left.push(sp(t.num + ' ', 't-subtle', act), sp(t.name, 't-muted', act));
        if (t.badge) left.push(sp(' '), sp(' ' + t.badge + ' ', 't-chip-muted', act));
      }
    });
    const model = String(state.status.model || '').trim();
    let line = clampLine(left, cols);
    if (model) {
      const right = plain
        ? [sp(model, 't-muted', 'open-conn'), sp(' ')]
        : [sp('◆ ', 't-accent-plain', 'open-conn'), sp(model, 't-muted', 'open-conn'), sp('  ')];
      const gap = cols - lineWidth(left) - lineWidth(right);
      if (gap >= 2) line = [...left, sp(' '.repeat(gap)), ...right];
    }
    return { line, activeStart, activeLen };
  }

  // ---------- 3. Footer (shell.go) ----------

  function getActiveHints(state) {
    if (state.modals.length > 0) {
      const top = state.modals[state.modals.length - 1];
      if (top.type === 'confirm') {
        if (top.clipped) return [{ k: 'n', l: 'Cancel' }];
        return [{ k: 'y', l: top.confirmLabel || 'Confirm' }, { k: 'n', l: 'Cancel' }];
      }
      if (top.type === 'approval') {
        const card = top.pending.request.card;
        if (top.tooSmall) return [{ k: 'Ctrl+R', l: 'Reject' }, { k: 'Esc', l: 'Cancel turn' }];
        const scroll = [{ k: '↑↓', l: 'Scroll' }, { k: 'Ctrl+U/D', l: 'Page' }];
        if (top.pending.blockedReason || approvalExpired(top.pending)) {
          return [{ k: 'r', l: 'Dismiss' }, { k: 'Esc', l: 'Cancel turn' }, ...scroll];
        }
        if (card.tier !== 2) {
          return [{ k: 'a', l: 'Approve once' }, { k: 'r', l: 'Reject' }, { k: 'Esc', l: 'Cancel turn' }, { k: '↑↓', l: 'Scroll' }, { k: 'Ctrl+E', l: 'Effects' }];
        }
        if (!card.salientTarget) return [{ k: 'r', l: 'Reject' }, { k: 'Esc', l: 'Cancel turn' }, ...scroll, { k: 'Ctrl+E', l: 'Effects' }];
        return [{ k: 'Enter', l: 'Confirm' }, { k: 'Ctrl+R', l: 'Reject' }, { k: 'Esc', l: 'Cancel turn' }, ...scroll, { k: 'Ctrl+E', l: 'Effects' }];
      }
    }
    if (state.inline && state.inline.type === 'help') {
      return [{ k: '↑↓', l: 'Scroll' }, { k: 'Ctrl+U/D', l: 'Half page' }, { k: 'Esc', l: 'Close' }];
    }
    if (state.inline && state.inline.type === 'inspect') {
      return [{ k: '↑↓', l: 'Scroll' }, { k: 'R', l: 'Restore' }, { k: 'Esc', l: 'Back' }];
    }
    if (state.activeView === 'chat') {
      const c = state.chat;
      if (c.running) return [{ k: 'Esc', l: 'Cancel turn' }, { k: 'Ctrl+U/D', l: 'Scroll' }, { k: '[ ]', l: 'Tools' }, { k: 'Ctrl+E', l: 'Expand' }];
      if (c.transcriptFocus) return [{ k: '↑↓', l: 'Scroll' }, { k: '[ ]', l: 'Tools' }, { k: 'e', l: 'Expand' }, { k: 'G', l: 'Bottom' }, { k: 'i', l: 'Type' }];
      if (c.block.kind === 'not_connected') return [{ k: 'Enter', l: 'Connect a model' }, { k: 'e', l: 'Edit config.yaml' }, { k: 'Tab', l: 'Next tab' }, { k: '?', l: 'Help' }];
      if (c.block.kind === 'broken') return [{ k: 'Enter', l: 'Fix connection' }, { k: 'Ctrl+U/D', l: 'Scroll' }, { k: 'Tab', l: 'Next tab' }, { k: '?', l: 'Help' }];
      if (paletteOpen(state)) return [{ k: '↑↓', l: 'Choose' }, { k: 'Enter', l: 'Run' }, { k: 'Esc', l: 'Dismiss' }];
      return [
        { k: 'Enter', l: 'Send' },
        { k: 'Shift+Enter', l: 'Newline' },
        { k: '/', l: 'Commands' },
        { k: '/help', l: 'Help' },
        { k: 'Ctrl+U/D', l: 'Scroll' },
        { k: '[ ]', l: 'Tools' },
      ];
    }
    if (state.activeView === 'approvals') {
      if (DATA.pendingApprovals(state).length === 0) return [{ k: '1-4', l: 'Tabs' }, { k: '?', l: 'Help' }, { k: 'q', l: 'Quit' }];
      return [{ k: '↑↓', l: 'Select' }, { k: 'Enter', l: 'Open card' }, { k: '1-4', l: 'Tabs' }, { k: '?', l: 'Help' }];
    }
    if (state.activeView === 'jobs') {
      const h = [{ k: '←→', l: 'Section' }, { k: '↑↓', l: 'Select' }];
      if (state.jobs.section === 0) h.push({ k: 'x', l: 'Run job now' }, { k: 'p', l: 'Pause' });
      else if (state.jobs.section === 1) h.push({ k: 'Enter', l: 'Open card' });
      else h.push({ k: 'i', l: 'Inspect' }, { k: 'R', l: 'Restore' });
      h.push({ k: 'r', l: 'Refresh' }, { k: '?', l: 'Help' });
      return h;
    }
    if (state.activeView === 'config') {
      const conn = state.configView.conn;
      if (conn.open) {
        if (conn.loading) return [{ k: 'Esc', l: 'Back' }];
        if (conn.mode === 'providers') return [{ k: '↑↓', l: 'Choose' }, { k: 'Enter', l: 'Continue' }, { k: 'Esc', l: 'Back' }];
        if (conn.mode === 'repair') return [{ k: '←→', l: 'Choose' }, { k: 'Enter', l: conn.repairSel === 0 ? 'Start fresh' : 'Edit config.yaml' }, { k: 'Esc', l: 'Back' }];
        if (conn.mode === 'key') return [{ k: '↑↓', l: 'Choose' }, { k: 'Enter', l: connKeyEnterLabel(conn) }, { k: 'Esc', l: 'Back' }];
        if (conn.listOpen) return [{ k: '↑↓', l: 'Choose' }, { k: 'Enter', l: 'Use model' }, { k: 'Esc', l: 'Cancel' }];
        if (conn.editingBaseURL) return [{ k: 'Enter', l: 'Use URL' }, { k: 'Esc', l: 'Cancel' }];
        const focus = connNormFocus(conn);
        let label = focus === 'provider' ? 'Change provider' : 'Edit';
        if (focus === 'save') label = 'Save changes';
        else if (focus === 'discard') label = 'Discard changes';
        else if (focus === 'action') label = conn.saveResult.action;
        const h = [{ k: '↑↓', l: 'Move' }, { k: 'Enter', l: label }];
        if (conn.saveResult && conn.saveResult.goChat) h.push({ k: '1', l: 'Go to chat' });
        h.push({ k: 'Esc', l: 'Back' });
        return h;
      }
      if (state.configView.picker && state.configView.picker.open) {
        return [{ k: '↑↓', l: 'Choose' }, { k: 'Enter', l: 'Review change' }, { k: 'Esc', l: 'Close' }];
      }
      return [{ k: 'c', l: 'Connection' }, { k: 'p', l: 'Profile' }, { k: 'r', l: 'Refresh' }, { k: 'd', l: 'Passing checks' }, { k: '↑↓', l: 'Scroll' }, { k: '?', l: 'Help' }];
    }
    return [];
  }

  function renderFooter(state, cols, plain) {
    const hints = getActiveHints(state);
    const usageStr = formatUsage(state.chat.usage);
    const compact = cols < 96;
    const sepText = plain ? ' | ' : '  ';
    const bgCls = plain ? '' : 't-sunken';
    const lblCls = plain ? 't-key-label' : 't-sunken-muted';
    const layout = (budget) => {
      const left = [sp(' ', bgCls)];
      let leftW = 1;
      let count = 0;
      for (const h of hints) {
        const keyTxt = plain || compact ? h.k : ' ' + h.k + ' ';
        const iw = strWidth(keyTxt) + 1 + strWidth(h.l);
        const addW = iw + (count > 0 ? strWidth(sepText) : 0);
        if (leftW + addW > budget) break;
        if (count > 0) left.push(sp(sepText, plain ? 't-subtle' : 't-sunken-muted'));
        const act = h.k === '?' || h.k === '/help' ? 'open-help' : '';
        left.push(sp(keyTxt, plain ? 't-key' : 't-keycap', act), sp(' ' + h.l, lblCls, act));
        leftW += addW;
        count++;
      }
      return { left, leftW, count };
    };
    const rightW = strWidth(usageStr);
    if (rightW > 0) {
      const withUsage = layout(cols - rightW - 4);
      if (withUsage.count === hints.length) {
        return [
          ...withUsage.left,
          sp(' '.repeat(cols - withUsage.leftW - rightW - 1), bgCls),
          sp(usageStr, plain ? 't-muted' : 't-sunken-muted'),
          sp(' ', bgCls),
        ];
      }
    }
    return padLine(clampLine(layout(cols - 1).left, cols), cols, bgCls);
  }

  // ---------- 4. Chat (chat.go) ----------

  const SPIN_DOTS = ['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷'];
  const SPIN_PLAIN = ['|', '/', '-', '\\'];

  function slashMatches(input) {
    const s = String(input || '');
    if (!s.startsWith('/') || /\s/.test(s)) return [];
    const q = s.toLowerCase();
    return DATA.SLASH_COMMANDS.filter((c) => c.cmd.startsWith(q));
  }

  function paletteOpen(state) {
    const c = state.chat;
    return (
      !c.running &&
      !c.transcriptFocus &&
      c.block.kind === 'ready' &&
      !c.paletteDismissed &&
      !(state.inline) &&
      slashMatches(c.input).length > 0
    );
  }

  function toolOutcome(t, plain, spinFrame) {
    if (t.running) {
      const frames = plain ? SPIN_PLAIN : SPIN_DOTS;
      return { glyph: frames[(spinFrame || 0) % frames.length], word: 'running', cls: 't-accent-plain' };
    }
    switch (t.status) {
      case 'ok': return { glyph: '✓', word: '', cls: 't-ok' };
      case 'failed': return { glyph: '✗', word: 'failed' + (t.detail ? ': ' + t.detail : ''), cls: 't-err' };
      case 'denied': return { glyph: '✗', word: 'denied by policy', cls: 't-err' };
      case 'refused': return { glyph: '✗', word: 'refused', cls: 't-err' };
      case 'rejected': return { glyph: '✗', word: 'rejected', cls: 't-warn' };
      case 'deferred': return { glyph: '✗', word: 'skipped, approval required', cls: 't-warn' };
      case 'cancelled': return { glyph: '✗', word: 'cancelled', cls: 't-warn' };
      case 'skipped': return { glyph: '✗', word: 'not run', cls: 't-warn' };
      case 'crashed': return { glyph: '✗', word: 'crashed, outcome unknown', cls: 't-err' };
      default: return { glyph: '✗', word: 'error', cls: 't-err' };
    }
  }

  function renderToolLines(t, toolIdx, selected, cols, plain, spinFrame) {
    const act = 'tool:' + toolIdx;
    const o = toolOutcome(t, plain, spinFrame);
    const pillCls = o.cls === 't-ok' ? 't-chip-ok' : o.cls === 't-err' ? 't-chip-danger' : o.cls === 't-warn' ? 't-chip-warn' : 't-chip-neutral';
    const left = [
      selected && plain ? sp('> ', 't-body', act) : sp('  ', '', act),
      sp(t.expanded ? '▾ ' : '▸ ', selected ? 't-accent' : 't-subtle', act),
      plain ? sp(o.glyph + ' ', o.cls, act) : sp(' ' + o.glyph + ' ', pillCls, act),
      sp(' ', '', act),
      sp(t.name, 't-bold', act),
    ];
    if (t.summary) left.push(sp('  ', '', act), sp(t.summary, 't-muted', act));
    if (o.word) left.push(sp(' · ' + o.word, o.cls, act));
    const right = [];
    if (t.taint) right.push(plain ? sp('warning: untrusted', 't-warn', act) : sp(' ▲ untrusted ', 't-chip-warn', act));
    if (t.confinement === 'unconfined') {
      if (right.length) right.push(sp(' ', ''));
      right.push(plain ? sp('unconfined', 't-warn', act) : sp(' unconfined ', 't-chip-warn', act));
    } else if (t.confinement === 'confined') {
      if (right.length) right.push(sp(' · ', 't-subtle'));
      right.push(sp('confined', 't-subtle', act));
    }
    if (!t.running && (t.lines || 0) > 0) {
      if (right.length) right.push(sp(' · ', 't-subtle'));
      right.push(sp(pluralLines(t.lines) + (t.truncated ? ', truncated' : ''), 't-muted', act));
    }
    let row = lr(left, right, cols - 2);
    if (selected && !plain) row = selRow(row, cols);
    const out = [row];
    if (!t.expanded) return out;

    const cardInnerW = Math.max(20, Math.min(cols - 8, 76));
    const kvLines = [];
    const add = (k, v, cls) => {
      if (v) kvLines.push(...kvRows('', k, 13, v, cls || 't-body', cardInnerW));
    };
    add('Summary', t.summary);
    add('Confinement', t.confinement || 'n/a', t.confinement === 'unconfined' ? 't-warn' : 't-body');
    add('Decision', t.decision || 'none');
    add('Approval', t.unapproved);
    if (!t.running) {
      add('Outcome', (t.status || 'ok') + (t.detail ? ': ' + t.detail : ''), o.cls);
      add('Output', `${t.bytes || 0} bytes · ${pluralLines(t.lines || 0)}${t.truncated ? ', truncated' : ''}`);
      add('Taint', t.taint ? 'untrusted: ' + t.taint : 'clean', t.taint ? 't-warn' : 't-muted');
    }
    const cardBox = renderBox(kvLines, cardInnerW, 'rounded', 't-border', 1, 0, 't-bg-surface', plain);
    cardBox.forEach((r) => out.push(clampLine([sp('    '), ...r], cols)));
    return out;
  }

  function renderChatCore(state, cols, height, plain) {
    const c = state.chat;
    const ready = c.block.kind === 'ready';
    const compInnerH = height < 12 ? 1 : 2;
    const compH = compInnerH + 2;
    const measure = Math.max(16, Math.min(cols - 6, 72));

    // Broken banner: one full-width danger row, wrapping only when the reason can't fit.
    const banner = [];
    if (c.block.kind === 'broken') {
      const mark = plain ? 'error: ' : '✗ ';
      const text = "Can't connect: " + (c.block.cause || "the saved connection doesn't work");
      const action = plain ? [btn('Fix connection', 'open-conn', true)] : [sp('Fix connection', 't-banner-danger-act', 'open-conn')];
      const aw = lineWidth(action);
      const room = cols - 2 - strWidth(mark) - aw - 4;
      const lines = wrapPlain(text, Math.max(12, room));
      lines.forEach((l, i) => {
        const left = [sp(' '), sp(i === 0 ? mark : ' '.repeat(strWidth(mark)), 't-banner-danger-icon'), sp(l, 't-banner-danger')];
        const row = i === lines.length - 1 ? lr(left, [...action, sp(' ')], cols) : left;
        banner.push(fillRow(row, cols, 't-bg-danger'));
      });
      banner.push([]);
    }

    // Inline slash palette, directly above the composer.
    const palette = [];
    if (paletteOpen(state)) {
      const matches = slashMatches(c.input);
      const sel = Math.min(Math.max(0, c.paletteSel || 0), matches.length - 1);
      c.paletteSel = sel;
      const maxRows = Math.max(1, Math.min(6, matches.length, height - compH - banner.length - 5));
      const start = Math.min(Math.max(0, sel - maxRows + 1), matches.length - maxRows);
      const boxW = Math.max(20, Math.min(cols - 4, 64));
      const inner = boxW - 2;
      const h = plain ? '-' : '─';
      const cnt = ` ${sel + 1} of ${matches.length} `;
      const ttl = ' Commands ';
      const dash = Math.max(1, inner - 1 - strWidth(ttl) - strWidth(cnt) - 1);
      const tl = plain ? '+' : '╭';
      const tr = plain ? '+' : '╮';
      palette.push([sp('  '), sp(tl + h, 't-border-control'), sp(ttl, 't-muted-bold'), sp(h.repeat(dash), 't-border-control'), sp(cnt, 't-muted'), sp(h + tr, 't-border-control')]);
      for (let i = start; i < start + maxRows; i++) {
        const m = matches[i];
        const isSel = i === sel;
        const act = 'palette:' + i;
        const row = [sp(' '), ptr(isSel, plain), sp(padTo(m.cmd, 13), isSel ? 't-accent' : 't-body', act), sp(m.desc, isSel ? 't-body' : 't-muted', act)];
        const v = plain ? '|' : '│';
        const fillCls = isSel ? 't-bg-sel' : 't-bg-surface';
        const body = plain ? padLine(clipSpans(row, inner), inner) : fillRow(clipSpans(row, inner), inner, fillCls);
        palette.push([sp('  '), sp(v, 't-border-control'), ...body, sp(v, 't-border-control')]);
      }
      palette.push([sp('  '), sp((plain ? '+' : '╰') + h.repeat(inner) + (plain ? '+' : '╯'), 't-border-control')]);
    }

    const hasStatusRow = c.running || c.hasNewOutput || c.transcriptFocus || c.holdNote;
    const vh = Math.max(1, height - compH - banner.length - palette.length - (hasStatusRow ? 1 : 0));

    let lines = [];
    const toolRanges = [];
    if (c.block.kind === 'not_connected') {
      const content = [];
      const blockW = Math.max(16, Math.min(cols - 4, 58));
      const pad = ' '.repeat(Math.max(2, Math.floor((cols - blockW) / 2)));
      if (!plain) {
        content.push([sp(pad), sp('◖ ◗', 't-apricot'), sp('  '), sp('CvkeHarness', 't-bold')]);
        content.push([sp(pad), sp('    ' + 'Operations agent with an approval gate', 't-muted')]);
        content.push([]);
      }
      content.push([sp(pad), sp('Connect a model to start', 't-bold')]);
      content.push(...wrapRows(pad, 't-muted', 'Use an API key or a local LM Studio server. Approvals, Jobs and Config already work without a model.', pad.length + blockW));
      content.push([]);
      const priBtn = plain
        ? btn('Connect a model', 'open-conn', true)
        : sp(' Connect a model  ↵ ', 't-btn', 'open-conn');
      const secBtn = plain
        ? sp('[ Edit config.yaml ]', 't-body', 'chat-edit-note')
        : sp(' Edit config.yaml ', 't-btn-subtle', 'chat-edit-note');
      content.push(clipSpans([sp(pad), priBtn, sp('  '), secBtn], cols));
      if (c.editNote) {
        content.push([]);
        content.push(...wrapRows(pad, 't-muted', `Edit ${state.config.path}, then press r on the Config tab.`, pad.length + blockW));
      }
      if (vh >= content.length + 5) {
        content.push([]);
        content.push([sp(pad), sp((plain ? '-' : '─').repeat(blockW), 't-border')]);
        content.push(clipSpans([sp(pad), sp(plain ? 'ok: ' : '● ', 't-ok'), sp('Routine reads run inside the sandbox', 't-muted')], cols));
        content.push(clipSpans([sp(pad), sp(plain ? 'warning: ' : '▲ ', 't-warn'), sp('Changes ask for confirmation with an Effect Card', 't-muted')], cols));
      }
      const padTop = Math.max(0, Math.floor((vh - content.length) * 0.42));
      for (let i = 0; i < padTop; i++) lines.push([]);
      lines.push(...content);
    } else if (c.items.length === 0 && c.block.kind === 'broken') {
      lines = [[]];
    } else if (c.items.length === 0) {
      lines.push([]);
      lines.push(...wrapRows('  ', 't-muted', 'Type a request and press Enter. Reads run in the sandbox right away; anything that changes the system asks first.', Math.min(cols, measure + 2)));
    } else {
      let toolCounter = 0;
      for (let i = 0; i < c.items.length; i++) {
        const it = c.items[i];
        if (i > 0 && !(c.items[i - 1].kind === 'tool' && it.kind === 'tool')) lines.push([]);
        if (it.kind === 'user') {
          const wrapped = wrapPlain(it.text, measure);
          if (plain) {
            lines.push([sp('  '), sp('You', 't-muted-bold')]);
            for (const wl of wrapped) lines.push([sp('    '), sp(wl, 't-body')]);
          } else {
            const boxW = Math.min(cols - 4, Math.max(24, Math.min(measure + 4, Math.max(...wrapped.map(strWidth), 12) + 4)));
            lines.push([sp('  '), ...fillRow([sp('  '), sp('You', 't-muted-bold')], boxW, 't-bg-surface')]);
            for (const wl of wrapped) {
              lines.push([sp('  '), ...fillRow([sp('  '), sp(wl, 't-body')], boxW, 't-bg-surface')]);
            }
          }
        } else if (it.kind === 'assistant') {
          lines.push(plain ? [sp('  '), sp('Assistant', 't-muted-bold')] : [sp('  '), sp('◆ ', 't-accent'), sp('Assistant', 't-bold')]);
          for (const wl of wrapPlain(it.text, measure)) lines.push([sp('    '), sp(wl, 't-body')]);
        } else if (it.kind === 'notice' || it.kind === 'error') {
          const isErr = it.kind === 'error';
          const mark = plain ? (isErr ? 'error: ' : 'warning: ') : isErr ? '✗ ' : '▲ ';
          const ind = '  ' + ' '.repeat(strWidth(mark));
          wrapPlain(it.text, measure).forEach((wl, idx) => {
            lines.push(idx === 0 ? [sp('  '), sp(mark, isErr ? 't-err-bold' : 't-warn-bold'), sp(wl, isErr ? 't-err' : 't-body')] : [sp(ind), sp(wl, isErr ? 't-err' : 't-body')]);
          });
        } else if (it.kind === 'approval') {
          const a = it.approval;
          let mark = plain ? 'warning: ' : '▲ ';
          let markCls = 't-warn-bold';
          let text = 'Waiting for approval: ' + a.action;
          let act = 'open-approval:' + a.reqID;
          let tail = [sp(' · ', 't-muted', act), sp('Open card', 't-accent-plain', act)];
          if (a.outcome) {
            act = '';
            tail = [];
            if (a.outcome === 'approved once') {
              mark = plain ? 'ok: ' : '✓ ';
              markCls = 't-ok-bold';
              text = 'Approved once: ' + a.action;
            } else {
              mark = plain ? 'warning: ' : '✗ ';
              text = cap(a.outcome) + ': ' + a.action;
            }
          }
          lines.push(clipSpans([sp('  '), sp(mark, markCls, act), sp(text, 't-body', act), ...tail], cols));
        } else if (it.kind === 'tool') {
          const tIdx = toolCounter++;
          const startLn = lines.length;
          lines.push(...renderToolLines(it.tool, tIdx, tIdx === c.selectedTool, cols, plain, c.spinFrame));
          toolRanges[tIdx] = [startLn, lines.length];
        }
      }
    }

    const maxOff = Math.max(0, lines.length - vh);
    c._maxOff = maxOff;
    c._vh = vh;
    if (c.revealTool && toolRanges[c.selectedTool]) {
      const rng = toolRanges[c.selectedTool];
      let off = c.follow ? maxOff : Math.min(Math.max(0, c.scrollOffset), maxOff);
      if (rng[0] < off) off = rng[0];
      else if (rng[1] > off + vh) off = Math.min(maxOff, rng[1] - vh);
      c.scrollOffset = off;
      c.follow = off >= maxOff;
    }
    c.revealTool = false;
    if (c.follow) {
      c.scrollOffset = maxOff;
      c.hasNewOutput = false;
    } else {
      c.scrollOffset = Math.min(Math.max(0, c.scrollOffset), maxOff);
    }
    const visible = fitHeight(lines.slice(c.scrollOffset, c.scrollOffset + vh), vh);

    const statusRow = [];
    if (hasStatusRow) {
      const parts = [];
      if (c.running) {
        const frames = plain ? SPIN_PLAIN : SPIN_DOTS;
        const spin = frames[c.spinFrame % frames.length];
        let actText = 'Thinking…';
        if (c.cancelling) actText = c.cancelText || 'Cancelling turn.';
        else if (c.activeToolName) {
          actText = 'Running ' + c.activeToolName + (c.activeToolSummary ? ': ' + clipDisplay(c.activeToolSummary, Math.max(12, Math.floor(cols / 2))) : '');
        }
        parts.push([sp(spin + ' ', 't-accent-plain'), sp(actText, 't-accent-plain')]);
      } else if (c.transcriptFocus) {
        parts.push([sp('Browsing the transcript · i or Esc to type', 't-muted')]);
      }
      if (c.holdNote) parts.push([sp('Waiting for the save to finish.', 't-muted')]);
      if (c.hasNewOutput) parts.push([sp('↓ New output below (Ctrl+G)', 't-accent-plain', 'chat-bottom')]);
      statusRow.push(clipSpans([sp('  '), ...joinSpans(parts, sp('  ·  ', 't-subtle'))], cols));
    }

    // Composer: rounded box with active accent glow and sleek bottom-border hint.
    const innerW = Math.max(4, cols - 4);
    const active = !c.running && !c.transcriptFocus && ready;
    const borderCls = active ? 't-accent-border' : 't-border';
    const fill = active ? 't-bg-surface' : 't-bg-sunken';
    const placeholder =
      c.running ? (c.cancelling ? c.cancelText || 'Cancelling turn.' : 'Waiting for the response... (Esc cancels)')
      : c.block.kind === 'not_connected' ? 'Connect a model to start chatting'
      : c.block.kind === 'broken' ? 'Fix the connection to send'
      : 'Ask something... (/ for commands)';
    const promptCls = active ? 't-accent' : 't-muted';
    const compLines = [];
    if (c.input) {
      const rawIn = c.input.split('\n');
      const slice = rawIn.slice(Math.max(0, rawIn.length - compInnerH));
      for (let i = 0; i < compInnerH; i++) {
        const txt = slice[i] || '';
        const maxTxt = Math.max(1, innerW - 4);
        const shown = strWidth(txt) > maxTxt ? '…' + Array.from(txt).slice(-(maxTxt - 1)).join('') : txt;
        const row = [sp(i === 0 ? ' › ' : '   ', promptCls), sp(shown, 't-body')];
        if (i === slice.length - 1 && active) row.push(sp(' ', 't-cursor t-cursor-blink'));
        compLines.push(row);
      }
    } else {
      const ph = clipDisplay(placeholder, Math.max(1, innerW - 4));
      const row = [sp(' › ', promptCls)];
      if (active && !plain) row.push(sp(ph.charAt(0) || ' ', 't-cursor t-cursor-blink'), sp(ph.slice(1), 't-muted'));
      else row.push(sp(ph, 't-muted'));
      compLines.push(row);
      for (let i = 1; i < compInnerH; i++) compLines.push([]);
    }
    const compBox = renderBox(compLines, innerW, 'rounded', borderCls, 0, 0, fill, plain).map((r) => [sp(' '), ...r]);
    if (!plain && active && innerW >= 36) {
      const rightHint = ' Enter ↵ send · Shift+Enter newline ';
      const leftHint = state.status.model ? ' ' + clipDisplay(state.status.model, 24) + ' ' : '';
      const dashAvail = innerW - 2 - strWidth(leftHint) - strWidth(rightHint);
      if (dashAvail >= 2) {
        compBox[compBox.length - 1] = [
          sp(' '),
          sp('╰─', borderCls),
          ...(leftHint ? [sp(leftHint, 't-muted')] : []),
          sp('─'.repeat(dashAvail), borderCls),
          sp(rightHint, 't-muted'),
          sp('─╯', borderCls),
        ];
      }
    }

    return fitHeight([...banner, ...visible, ...statusRow, ...palette, ...compBox], height);
  }

  const RAIL_MIN_COLS = 116;
  const RAIL_W = 34;

  function chatRailLines(state, height, plain) {
    const st = state.status;
    const t = st.target || {};
    const env = envDisplay(t);
    const sbx = st.sandbox || {};
    const innerW = RAIL_W - 3;
    const labelW = 11;
    const out = [];
    const head = (text, right, rightAct) => {
      const left = [sp(text, 't-muted-bold')];
      out.push(right ? lr(left, [sp(right, 't-accent-plain', rightAct)], innerW) : left);
    };
    const kv = (label, valSpans, act) => {
      const vs = valSpans.map((x) => (act && !x.act ? sp(x.text, x.cls, act) : x));
      out.push(clipSpans([sp(padTo(label, labelW), 't-muted', act), ...vs], innerW));
    };
    const dot = (tone) => {
      if (plain) return sp('');
      return sp(tone === 'muted' ? '○ ' : '● ', tone === 'ok' ? 't-ok' : tone === 'warn' ? 't-warn' : tone === 'danger' ? 't-err' : 't-subtle');
    };

    head('Session');
    kv('Target', [sp(t.local ? 'this machine' : String(t.host || 'localhost'), 't-bold')]);
    if (env.prod) kv('Env', [plain ? sp('Production', 't-body') : sp(' Production ', 't-chip-danger')]);
    else kv('Env', [sp(env.text, env.set ? 't-body' : 't-muted')]);
    const mech = sbx.mechanism === 'seatbelt' ? 'Seatbelt' : sbx.mechanism ? cap(sbx.mechanism) : '';
    kv('Sandbox', sbx.available ? [dot('ok'), sp('On' + (mech ? ' · ' + mech : ''), 't-body')] : [dot('warn'), sp('Off', 't-warn')]);
    kv('Profile', [sp(profileTitle(st.profile), 't-body')], 'open-profile-picker');
    if (st.policyHash) kv('Policy', [sp(shortID(st.policyHash), 't-muted')]);

    const tools = state.chat.items.filter((i) => i.kind === 'tool').map((i) => i.tool);
    const denied = tools.filter((x) => x.status === 'denied' || x.status === 'refused' || x.status === 'rejected').length;
    const failed = tools.filter((x) => !x.running && x.status && !['ok', 'denied', 'refused', 'rejected'].includes(x.status)).length;
    const taintN = (st.taint || []).length + tools.filter((x) => x.taint).length;
    const pending = DATA.pendingApprovals(state).length;
    out.push([]);
    head('Activity');
    kv('Tools', [sp(String(tools.length), 't-bold'), sp(tools.length === 1 ? ' call' : ' calls', 't-muted')]);
    if (denied) kv('Denied', [sp(String(denied), 't-err')]);
    if (failed) kv('Failed', [sp(String(failed), 't-warn')]);
    kv('Taint', taintN ? [dot('warn'), sp(taintN === 1 ? '1 source' : taintN + ' sources', 't-warn')] : [dot('muted'), sp('Clean', 't-muted')]);
    if (pending) kv('Approvals', [dot('warn'), sp(pending + ' pending', 't-body'), sp(plain ? ' >' : ' ›', 't-accent-plain')], 'tab:approvals');
    else kv('Approvals', [dot('muted'), sp('None pending', 't-muted')]);

    const u = state.chat.usage || { inputTokens: 0, outputTokens: 0 };
    out.push([]);
    head('Tokens');
    kv('In', [sp(fmtK(u.inputTokens || 0), 't-body')]);
    kv('Out', [sp(fmtK(u.outputTokens || 0), 't-body')]);
    const v = plain ? '|' : '│';
    return fitHeight(out, height).map((r) => [sp(v, 't-border'), sp(' '), ...clampLine(r, innerW), sp(' '.repeat(Math.max(0, innerW - lineWidth(clampLine(r, innerW))))), sp(' ')]);
  }

  function renderChatView(state, cols, height, plain) {
    const c = state.chat;
    const useRail = cols >= RAIL_MIN_COLS && height >= 18 && c.block.kind !== 'not_connected';
    if (!useRail) return renderChatCore(state, cols, height, plain);
    const full = renderChatCore(state, cols, height, plain);
    const compH = (height < 12 ? 1 : 2) + 2;
    const mainW = cols - RAIL_W;
    const main = renderChatCore(state, mainW, height, plain);
    const upperH = height - compH;
    const rail = chatRailLines(state, upperH, plain);
    const out = [];
    for (let i = 0; i < upperH; i++) out.push([...padLine(main[i] || [], mainW), ...rail[i]]);
    return [...out, ...full.slice(upperH)];
  }

  // ---------- 5. Approvals (approvals_view.go) ----------

  function sourceText(src) {
    if (!src || src === 'session') return 'from Chat';
    if (src.startsWith('job:')) return 'from job ' + src.slice(4);
    if (src === 'scheduled') return 'from Jobs';
    if (src === 'recovery') return 'from Recovery';
    return 'from ' + src;
  }

  function approvalRight(it, now) {
    if (it.blockedReason) return sp(/polic/i.test(it.blockedReason) ? 'Policy changed' : 'Blocked', 't-warn-bold');
    if (it.expiresAt > 0) {
      const rem = Math.round((it.expiresAt - now) / 1000) * 1000;
      if (rem <= 0) return sp('Expired', 't-err-bold');
      return sp(formatRemDuration(rem) + ' left', rem <= 30000 ? 't-warn-bold' : 't-muted');
    }
    return null;
  }

  function targetMeta(card) {
    const t = card.target || {};
    const parts = [];
    if (t.local) parts.push('this machine');
    else if (t.host) parts.push(t.host);
    const env = envDisplay(t);
    if (!t.local && env.set) parts.push(env.text);
    if (card.taint && card.taint.length) parts.push('Tainted');
    return parts;
  }

  // Two scannable lines per item; the selected item fills the full width.
  function twoLineItem(o, cols, plain) {
    const { sel, act, tier, title, right, meta } = o;
    const c = tier === 2 ? chip('High-risk', 'danger', plain, act) : chip('Approve once', 'warn', plain, act);
    const chipW = 14;
    const gap = sp(' '.repeat(Math.max(1, chipW - strWidth(c.text) + 1)), '', act);
    const line1 = lr([sp('  '), ptr(sel, plain), c, gap, sp(title, 't-body', act)], right ? [right, sp('  ')] : [], cols);
    const line2 = clipSpans([sp(' '.repeat(4 + chipW + 1)), sp(meta, 't-muted', act)], cols);
    if (sel && !plain) return [selRow(line1, cols), selRow(line2, cols)];
    return [line1, line2];
  }

  function renderApprovalsView(state, cols, height, plain) {
    const items = DATA.pendingApprovals(state);
    if (items.length === 0) {
      const rows = [[]];
      rows.push([sp('  '), sp('No approvals pending', 't-bold')]);
      rows.push(...wrapRows('  ', 't-muted', 'When an action needs confirmation, its Effect Card appears here.', cols));
      return fitHeight(rows, height);
    }
    const sel = Math.min(Math.max(0, state.approvals.selected), items.length - 1);
    state.approvals.selected = sel;
    const now = Date.now();

    const showPreview = cols >= 100 && height >= 16;
    const preview = [];
    if (showPreview) {
      const card = items[sel].request.card;
      const req = items[sel].request;
      const t = card.target || {};
      const env = envDisplay(t);
      const w = cols - 4;
      preview.push(lr([sp('  '), sp([card.action, card.summary].filter(Boolean).join(' · '), 't-bold')], [sp(plain ? 'Enter opens' : '↵ Enter opens', 't-muted'), sp('  ')], w + 2));
      preview.push(...kvRows('  ', 'Target', 15, (t.local ? 'this machine (' + (t.host || 'localhost') + ')' : t.host || 'unknown host') + (env.set && !t.local ? ' · ' + env.text : ''), 't-body', w, { maxLines: 1 }));
      const rev = card.reversibility;
      const revCls = rev === 'irreversible' ? 't-err' : rev === 'recoverable' ? 't-ok' : rev === 'reversible' ? 't-body' : 't-warn';
      preview.push(...kvRows('  ', 'Reversibility', 15, card.reversibilityText || 'Reversible', revCls, w, { maxLines: 1 }));
      if (card.command) preview.push(...kvRows('  ', 'Command', 15, card.command.split('\n')[0], 't-body', w, { maxLines: 1 }));
      if (req.reason) preview.push(...kvRows('  ', 'Reason', 15, req.reason, 't-muted', w, { maxLines: 1 }));
      const panel = panelize(preview.splice(0), cols, plain);
      if (plain) preview.push(titledRule('Selected card', '', cols, plain, 2, 't-muted-bold'));
      else preview.push([]);
      preview.push(...panel);
    }

    const listH = height - preview.length;
    const head = [[], lr([sp('  '), sp(`Pending approvals (${items.length})`, 't-bold')], [], cols)];
    head.push([sp('  '), sp('Press Enter to open the Effect Card', 't-muted')], []);
    const avail = Math.max(2, listH - head.length);
    const per = 3;
    const maxItems = Math.max(1, Math.floor((avail + 1) / per));
    const start = items.length <= maxItems ? 0 : Math.min(Math.max(0, sel - maxItems + 1), items.length - maxItems);
    const end = Math.min(items.length, start + maxItems);
    if (items.length > maxItems) {
      head[2] = [sp('  '), sp(`Press Enter to open the Effect Card · ${start + 1}-${end} of ${items.length}`, 't-muted')];
    }
    const rows = head.slice();
    for (let i = start; i < end; i++) {
      const it = items[i];
      const card = it.request.card;
      const meta = targetMeta(card);
      meta.push(sourceText(it.source));
      if (i > start) rows.push([]);
      rows.push(...twoLineItem({
        sel: i === sel,
        act: 'open-approval-idx:' + i,
        tier: card.tier,
        title: [card.action || 'action', card.summary].filter(Boolean).join(' · '),
        right: approvalRight(it, now),
        meta: meta.join(' · '),
      }, cols, plain));
    }
    return [...fitHeight(rows, listH), ...preview].map((r) => clampLine(r, cols));
  }

  // ---------- 6. Jobs (jobs_view.go) ----------

  function formatCompactDur(ms) {
    const sec = Math.floor(ms / 1000);
    if (sec < 60) return Math.max(1, sec) + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
    return Math.floor(sec / 86400) + 'd';
  }

  function formatRelativeAge(ts, now) {
    if (!ts) return 'unknown';
    const d = Math.round((now - ts) / 1000) * 1000;
    if (d < 0) return 'just now';
    return formatCompactDur(d) + ' ago';
  }

  function windowStart(sel, maxVis, total) {
    if (total <= maxVis || sel < maxVis) return 0;
    return Math.min(sel - maxVis + 1, total - maxVis);
  }

  function breakerMeter(b, plain) {
    const ratio = Math.max(b.llmRuns / Math.max(1, b.runsPerHour), b.tokens / Math.max(1, b.tokensPerHour));
    const total = 10;
    const cells = b.openUntil ? total : Math.max(0, Math.min(total, Math.round(ratio * total)));
    const cls = b.openUntil ? 't-err-bold' : ratio >= 0.75 ? 't-warn-bold' : 't-ok';
    const out = plain
      ? [sp('[' + '#'.repeat(cells) + '-'.repeat(total - cells) + '] ', 't-body')]
      : [sp('━'.repeat(cells), cls), sp('─'.repeat(total - cells), 't-border'), sp('  ')];
    out.push(sp(`${b.llmRuns}/${b.runsPerHour} runs`, 't-body'), sp(' · ', 't-subtle'), sp(`${fmtK(b.tokens)}/${fmtK(b.tokensPerHour)} tokens`, 't-muted'));
    if (b.openUntil) out.push(sp('  '), chip('Open until ' + b.openUntil, 'danger', plain));
    return out;
  }

  function jobChip(job, plain) {
    if (!job.enabled) return chip('Paused', 'muted', plain);
    if (job.state === 'waiting_approval') return chip('Waiting', 'warn', plain);
    if (job.pinStatus === 'needs_repin') return chip('Needs repin', 'warn', plain);
    if (job.state === 'failed') return chip('Failed', 'danger', plain);
    if (job.state === 'running') return chip('Running', 'ok', plain);
    return chip(cap(job.state || 'idle'), 'muted', plain);
  }

  function recoveryChip(status, plain) {
    if (status === 'committed') return chip('Committed', 'ok', plain);
    if (status === 'outcome_unknown') return chip('Outcome unknown', 'warn', plain);
    if (status === 'failed') return chip('Failed', 'danger', plain);
    return chip(cap(String(status || '').replace(/_/g, ' ')), 'muted', plain);
  }

  function fpStr(fp) {
    return !fp || !fp.exists ? 'absent' : `${shortID(fp.sha256) || 'no digest'} (${fp.bytes} B)`;
  }

  function renderJobsView(state, cols, height, plain) {
    const jv = state.jobs;
    const snap = jv.snap;
    const now = Date.now();
    const rows = [];
    const unavailable = !!snap.schedulerErr;

    const bannerRow = (icon, text, kind) => {
      const bg = kind === 'danger' ? 't-bg-danger' : 't-bg-warn';
      const iconCls = kind === 'danger' ? 't-banner-danger-icon' : 't-banner-warn-icon';
      const textCls = kind === 'danger' ? 't-banner-danger' : 't-banner-warn';
      const mark = plain ? (kind === 'danger' ? 'error: ' : 'warning: ') : icon + ' ';
      const ind = ' ' + ' '.repeat(strWidth(mark));
      return wrapPlain(text, Math.max(12, cols - strWidth(ind) - 1)).map((l, i) =>
        fillRow(i === 0 ? [sp(' '), sp(mark, iconCls), sp(l, textCls)] : [sp(ind), sp(l, textCls)], cols, bg)
      );
    };

    if (unavailable) rows.push(...bannerRow('✗', 'Scheduler unavailable: ' + snap.schedulerErr, 'danger'));
    else if (snap.loaded && !snap.daemonRunning) rows.push(...bannerRow('▲', 'Scheduler daemon is not running. Start with: cvkeharness daemon run', 'warn'));
    else if (snap.loaded) {
      rows.push(clipSpans([sp('  '), sp(plain ? 'ok: ' : '● ', 't-ok'), sp(`Scheduler daemon running · ${snap.activeLeases} active lease${snap.activeLeases === 1 ? '' : 's'} · ${snap.queueDepth} queued`, 't-muted')], cols));
    } else if (snap.backendMissing) {
      rows.push(clipSpans([sp('  '), sp('State store unavailable. Jobs, runs and recovery need it.', 't-muted')], cols));
    } else {
      rows.push([sp('  '), sp('Loading scheduler state…', 't-muted')]);
    }
    if (snap.loadErr) rows.push(...wrapRows('  ', 't-err', (plain ? 'error: ' : '✗ ') + 'Load error: ' + snap.loadErr, cols - 2));
    if (jv.notice) {
      const isErr = jv.notice.startsWith('Error:');
      rows.push(clipSpans([sp('  '), sp(plain ? (isErr ? 'error: ' : 'ok: ') : isErr ? '✗ ' : '✓ ', isErr ? 't-err' : 't-ok'), sp(jv.notice.replace(/^Error:\s*/, ''), isErr ? 't-err' : 't-body')], cols));
    }
    rows.push([]);

    // Sub-tabs with integrated underline rail
    const secs = [
      { label: 'Scheduled', count: snap.jobs.length },
      { label: 'Blocked', count: snap.blocked.length },
      { label: 'Recovery', count: snap.recovery.length },
    ];
    const tabRow = [sp('  ')];
    let subStart = 2;
    let subLen = 0;
    secs.forEach((sec, i) => {
      const active = jv.section === i;
      const act = 'jobs-sec:' + i;
      if (i > 0) tabRow.push(sp('   '));
      const stCol = lineWidth(tabRow);
      if (plain) {
        const txt = `${sec.label} (${sec.count})`;
        tabRow.push(sp(active ? '[' + txt + ']' : txt, 't-body', act));
        if (active) { subStart = stCol; subLen = strWidth(txt) + 2; }
      } else {
        tabRow.push(sp(sec.label, active ? 't-bold' : 't-muted', act), sp(' ' + sec.count, active ? 't-accent' : 't-subtle', act));
        if (active) { subStart = stCol; subLen = lineWidth(tabRow) - stCol; }
      }
    });
    rows.push(clipSpans(tabRow, cols));
    rows.push(railRule(cols, subStart, subLen, plain, 2));

    const bodyH = height - rows.length;
    const body = [];
    if (unavailable) {
      body.push(...wrapRows('  ', 't-muted', "Jobs can't load until the scheduler is available.", cols - 2));
    } else if (jv.section === 0) {
      if (snap.jobs.length === 0) {
        body.push(...wrapRows('  ', 't-muted', 'No scheduled jobs. Add one with: cvkeharness jobs add --name ... --schedule "every 15m" --prompt ...', cols - 2));
      } else {
        const selIdx = Math.min(Math.max(0, jv.sel[0]), snap.jobs.length - 1);
        jv.sel[0] = selIdx;
        const nameW = Math.min(24, Math.max(...snap.jobs.map((j) => strWidth(j.name)))) + 2;
        const showSched = cols >= 80;
        const schedW = Math.min(18, Math.max(...snap.jobs.map((j) => strWidth(j.schedule)))) + 2;
        const maxList = Math.max(2, Math.min(snap.jobs.length, Math.floor(bodyH / 3)));
        const start = windowStart(selIdx, maxList, snap.jobs.length);
        for (let i = start; i < Math.min(snap.jobs.length, start + maxList); i++) {
          const job = snap.jobs[i];
          const isSel = i === selIdx;
          const act = 'jobs-row:0:' + i;
          const ch = jobChip(job, plain);
          ch.act = act;
          const left = [sp('  '), ptr(isSel, plain), sp(padTo(clipDisplay(job.name, nameW - 2), nameW), 't-body', act), ch, sp(' '.repeat(Math.max(1, 14 - strWidth(ch.text))))];
          if (showSched) left.push(sp(padTo(clipDisplay(job.schedule, schedW - 2), schedW), 't-muted', act));
          const nextTxt = job.enabled ? 'next ' + job.nextRunText : 'paused';
          let row = lr(left, [sp(nextTxt, 't-muted', act), sp('  ')], cols);
          if (isSel && !plain) row = selRow(row, cols);
          body.push(row);
        }
        if (snap.jobs.length > maxList) body.push([sp('    '), sp(`${start + 1}-${Math.min(snap.jobs.length, start + maxList)} of ${snap.jobs.length}`, 't-subtle')]);
        const cur = snap.jobs[selIdx];
        body.push(plain ? rule(cols, plain, 2) : []);
        const detStart = body.length;
        body.push(lr([sp('  '), sp(cur.name, 't-bold')], [sp(cur.schedule + ' · last ' + cur.lastRunText, 't-muted'), sp('  ')], cols - 2));
        const roomy = bodyH >= 20;
        const w = cols - 4;
        const det = (label, val, cls, opt) => {
          if (!val && !(opt && opt.valueSpans)) return;
          body.push(...kvRows('    ', label, 14, val, cls || 't-body', w, Object.assign({ maxLines: roomy ? 2 : 1 }, opt || {})));
        };
        det('Prompt', cur.prompt);
        if (cur.pinnedPolicyHash) {
          const current = !snap.currentPolicyHash || cur.pinnedPolicyHash === snap.currentPolicyHash;
          det('Policy pin', shortID(cur.pinnedPolicyHash) + (current ? ' · current' : ' · outdated, needs repin'), current ? 't-body' : 't-warn');
        }
        det('Tools', String(cur.toolAllowlist || '').split(',').join(', '));
        if (cur.probeUnreadable) det('Probe', (plain ? 'warning: ' : '▲ ') + 'Unreadable probe pin. Repin the job.', 't-warn');
        else det('Probe', cur.probe);
        det('Last probe', cur.lastProbe, 't-muted');
        if (cur.breaker) det('Breaker', '', '', { valueSpans: breakerMeter(cur.breaker, plain) });
        det('Last summary', cur.lastSummary);
        body.push(...panelize(body.splice(detStart), cols, plain));
      }
    } else if (jv.section === 1) {
      if (snap.blocked.length === 0) {
        body.push(...wrapRows('  ', 't-muted', 'No blocked approvals. When an unattended job needs confirmation, it shows up here.', cols - 2));
      } else {
        const selIdx = Math.min(Math.max(0, jv.sel[1]), snap.blocked.length - 1);
        jv.sel[1] = selIdx;
        const maxItems = Math.max(1, Math.floor((bodyH + 1) / 3));
        const start = windowStart(selIdx, maxItems, snap.blocked.length);
        const end = Math.min(snap.blocked.length, start + maxItems);
        for (let i = start; i < end; i++) {
          const b = snap.blocked[i];
          const card = b.approval.request.card;
          let right;
          if (b.policyChanged) right = sp('Policy changed', 't-warn-bold');
          else if (approvalExpired(b.approval, now)) right = sp('Expired', 't-err-bold');
          else right = approvalRight(b.approval, now);
          const meta = ['asked ' + formatRelativeAge(b.createdAt, now), ...targetMeta(card)];
          if (i > start) body.push([]);
          body.push(...twoLineItem({
            sel: i === selIdx,
            act: 'jobs-row:1:' + i,
            tier: card.tier,
            title: b.jobName + ' · ' + (card.summary || card.action || ''),
            right,
            meta: meta.join(' · '),
          }, cols, plain));
        }
        if (snap.blocked.length > maxItems && body.length < bodyH) body.push([sp('    '), sp(`${start + 1}-${end} of ${snap.blocked.length}`, 't-subtle')]);
      }
    } else {
      if (snap.loaded && !snap.recoveryConfigured) {
        body.push(...wrapRows('  ', 't-muted', snap.recoveryNote || 'Recovery is off. Add a recovery: section with authorized roots to config.yaml to turn it on.', cols - 2));
      } else if (snap.recovery.length === 0) {
        body.push([sp('  '), sp('No recovery operations recorded yet.', 't-muted')]);
      } else {
        const selIdx = Math.min(Math.max(0, jv.sel[2]), snap.recovery.length - 1);
        jv.sel[2] = selIdx;
        const maxList = Math.max(2, Math.min(snap.recovery.length, Math.floor(bodyH / 3)));
        const start = windowStart(selIdx, maxList, snap.recovery.length);
        for (let i = start; i < Math.min(snap.recovery.length, start + maxList); i++) {
          const r = snap.recovery[i];
          const isSel = i === selIdx;
          const act = 'jobs-row:2:' + i;
          const ch = recoveryChip(r.status, plain);
          ch.act = act;
          const left = [sp('  '), ptr(isSel, plain), sp(padTo(shortID(r.id), 14), 't-body', act), ch, sp(' '.repeat(Math.max(1, 18 - strWidth(ch.text)))), sp(r.entries.length === 1 ? '1 path' : r.entries.length + ' paths', 't-muted', act)];
          let row = lr(left, [sp(r.updatedAgo, 't-muted', act), sp('  ')], cols);
          if (isSel && !plain) row = selRow(row, cols);
          body.push(row);
        }
        if (snap.recovery.length > maxList) body.push([sp('    '), sp(`${start + 1}-${Math.min(snap.recovery.length, start + maxList)} of ${snap.recovery.length}`, 't-subtle')]);
        const op = snap.recovery[selIdx];
        body.push(plain ? rule(cols, plain, 2) : []);
        const detStart = body.length;
        body.push(lr([sp('  '), sp('Manifest ' + shortID(op.id), 't-bold')], [sp('i Inspect all · R Restore', 't-muted'), sp('  ')], cols - 2));
        const w = cols - 4;
        body.push(...kvRows('    ', 'Digest', 14, shortID(op.digest), 't-body', w, { maxLines: 1 }));
        if (op.updatedISO) body.push(...kvRows('    ', 'Updated', 14, op.updatedISO, 't-muted', w, { maxLines: 1 }));
        if (op.problem) body.push(...kvRows('    ', 'Problem', 14, op.problem, 't-err', w, { maxLines: 2 }));
        for (const en of op.entries) {
          body.push(clipSpans([sp('    '), sp(padTo(en.action || 'change', 14), 't-muted'), sp(en.path, 't-body')], cols));
          body.push(clipSpans([sp(' '.repeat(18)), sp(`${fpStr(en.before)} → ${fpStr(en.after)}`, 't-muted')], cols));
        }
        body.push(...panelize(body.splice(detStart), cols, plain));
      }
    }
    return fitHeight([...rows, ...fitHeight(body, Math.max(0, bodyH))], height).map((r) => clampLine(r, cols));
  }

  function renderInspectView(view, cols, height, plain) {
    const op = view.op;
    const head = [
      [sp('  '), sp('Jobs ' + (plain ? '>' : '›') + ' Recovery', 't-muted', 'inspect-back')],
      lr([sp('  '), sp('Recovery operation ' + shortID(op.id), 't-bold')], [sp('Esc to go back', 't-muted', 'inspect-back'), sp('  ')], cols),
      [],
    ];
    const w = cols - 2;
    const body = [];
    body.push(...kvRows('  ', 'Status', plain ? 14 : 13, '', '', w, { valueSpans: [recoveryChip(op.status, plain)] }));
    body.push(...kvRows('  ', 'Digest', 14, op.digest, 't-body', w));
    if (op.updatedISO) body.push(...kvRows('  ', 'Updated', 14, op.updatedISO, 't-body', w));
    if (op.problem) body.push(...kvRows('  ', 'Problem', 14, op.problem, 't-err', w));
    body.push([]);
    body.push([sp('  '), sp(`Manifest entries (${op.entries.length})`, 't-muted-bold'), sp(' · digests and sizes only', 't-muted')]);
    for (const en of op.entries) {
      body.push(clipSpans([sp('    '), sp(padTo(en.action || 'change', 10), 't-muted'), sp(en.path, 't-body')], cols));
      body.push(...kvRows('              ', 'Before', 8, fpStr(en.before), 't-muted', w));
      body.push(...kvRows('              ', 'After', 8, fpStr(en.after), 't-muted', w));
    }
    if (op.entries.length === 0) body.push([sp('    '), sp('No file entries.', 't-muted')]);
    const bodyH = Math.max(1, height - head.length);
    view.maxScroll = Math.max(0, body.length - bodyH);
    view.bodyH = bodyH;
    view.scroll = Math.min(Math.max(0, view.scroll || 0), view.maxScroll);
    return fitHeight([...head, ...body.slice(view.scroll, view.scroll + bodyH)], height).map((r) => clampLine(r, cols));
  }

  // ---------- 7. Config & Doctor (config_view.go) ----------

  const CFG_LABEL = 18;

  function renderConfigView(state, cols, height, plain) {
    if (state.configView.conn.open) return renderConnectionPage(state, cols, height, plain);
    const cv = state.configView;
    const cfg = state.config;
    const picker = cv.picker || { open: false, selected: 0 };
    const w = cols - 2;
    const rows = [[]];
    let focusLine = -1;

    rows.push(titledRule('Settings', cfg.path, cols, plain, 2, 't-bold'));
    if (cv.notice) {
      const isErr = cv.notice.startsWith('Error:');
      const mark = plain ? (isErr ? 'error: ' : 'ok: ') : isErr ? '✗ ' : '✓ ';
      rows.push(...wrapRows('  ', isErr ? 't-err' : 't-body', mark + cv.notice.replace(/^Error:\s*/, ''), w));
    }
    if (cfg.err) {
      const mark = plain ? 'error: ' : '✗ ';
      const lines = wrapPlain('Config error: ' + cfg.err.replace(/\.+$/, '') + '.', Math.max(12, cols - 22));
      lines.forEach((l, i) => {
        const left = [sp(' '), sp(i === 0 ? mark : ' '.repeat(strWidth(mark)), 't-banner-danger-icon'), sp(l, 't-banner-danger')];
        rows.push(fillRow(i === lines.length - 1 ? lr(left, [sp('c', 't-banner-danger-act', 'open-conn'), sp(' Fix connection ', 't-banner-danger', 'open-conn')], cols) : left, cols, 't-bg-danger'));
      });
    } else if (!cfg.loaded) {
      rows.push(clipSpans([sp('  '), sp(plain ? 'warning: ' : '▲ ', 't-warn-bold'), sp('No config loaded yet.', 't-body'), sp('  '), sp('c', 't-key', 'open-conn'), sp(' Connect a model', 't-accent-plain', 'open-conn')], cols));
    } else {
      rows.push([]);
      const hint = (k, l, act) => [sp(k, 't-key', act), sp(' ' + l, 't-muted', act), sp('  ')];
      rows.push(...kvRows('  ', 'Primary model', CFG_LABEL, cfg.primary, 't-body', w, { act: 'open-conn', right: hint('c', 'Edit', 'open-conn') }));
      rows.push(...kvRows('  ', 'Fast model', CFG_LABEL, cfg.fast, 't-body', w, { act: 'open-conn' }));
      rows.push(...kvRows('  ', 'Connection', CFG_LABEL, cfg.connections, 't-body', w, { act: 'open-conn', right: hint('c', 'Edit', 'open-conn') }));
      const profInfo = DATA.SECURITY_PROFILES.find((p) => p.id === state.status.profile) || DATA.SECURITY_PROFILES[1];
      rows.push(...kvRows('  ', 'Security profile', CFG_LABEL, '', '', w, {
        act: 'open-profile-picker',
        valueSpans: [sp(profInfo.title, 't-body', 'open-profile-picker'), sp(' · policy ' + shortID(state.status.policyHash), 't-muted', 'open-profile-picker')],
        right: hint('p', picker.open ? 'Close' : 'Change', 'open-profile-picker'),
      }));
      const valCol = ' '.repeat(2 + CFG_LABEL);
      if (!picker.open) {
        rows.push(...wrapRows(valCol, 't-muted', profInfo.description, w));
      } else {
        const sel = Math.min(Math.max(0, picker.selected), DATA.SECURITY_PROFILES.length - 1);
        picker.selected = sel;
        DATA.SECURITY_PROFILES.forEach((p, i) => {
          const isSel = i === sel;
          const act = 'picker:' + i;
          const on = p.id === state.status.profile;
          const radio = plain ? sp(on ? '(*) ' : '( ) ', 't-body', act) : sp(on ? '◉ ' : '○ ', on ? 't-accent' : 't-muted', act);
          const tag = on ? '  (current)' : p.recommended ? '  (recommended)' : '';
          let row = clipSpans([sp(' '.repeat(CFG_LABEL)), ptr(isSel, plain), radio, sp(p.title, isSel ? 't-bold' : 't-body', act), sp(tag, 't-muted', act)], cols);
          if (isSel) focusLine = rows.length;
          if (isSel && !plain) row = selRow(row, cols);
          rows.push(row);
          const descRows = wrapRows(' '.repeat(CFG_LABEL + 6), 't-muted', p.description, w);
          descRows.forEach((r) => r.forEach((s) => (s.act = act)));
          rows.push(...descRows);
        });
      }
      const sbMode = (m) => (m === 'required' ? 'required (blocks unconfined reads)' : 'preferred (asks before unconfined reads)');
      rows.push(...kvRows('  ', 'Sandbox', CFG_LABEL, `Interactive: ${sbMode(cfg.sandboxInteractive)} · Unattended: ${sbMode(cfg.sandboxUnattended)}`, 't-body', w));
      const mem = cfg.memoryOn ? `On · ${cfg.memoryTarget}` : 'Off. Enroll a target to turn it on: cvkeharness memory targets add';
      rows.push(...kvRows('  ', 'Memory', CFG_LABEL, mem, 't-body', w));
    }

    rows.push([]);
    rows.push(rule(cols, plain, 2));
    const rep = cv.report;
    if (cv.doctorState === 'loading') {
      rows.push([sp('  '), sp('Doctor', 't-bold'), sp('  ·  Running checks…', 't-muted')]);
    } else if (cv.doctorState === 'never' || !rep) {
      rows.push(lr([sp('  '), sp('Doctor', 't-bold'), sp('  ·  Not run yet', 't-muted')], [sp('r', 't-key'), sp(' Run checks', 't-muted'), sp('  ')], cols));
    } else {
      const s = rep.summary;
      const parts = [`${s.ok} passed`];
      if (s.warnings) parts.push(`${s.warnings} warning${s.warnings === 1 ? '' : 's'}`);
      if (s.problems) parts.push(`${s.problems} problem${s.problems === 1 ? '' : 's'}`);
      rows.push(lr(
        [sp('  '), sp(`Doctor (${rep.platform})`, 't-bold'), sp('  ·  ' + parts.join(', '), s.problems ? 't-err' : s.warnings ? 't-warn' : 't-ok')],
        [sp('r', 't-key'), sp(' Refresh', 't-muted'), sp(' · ', 't-subtle'), sp('v', 't-key'), sp(' Helpers', 't-muted'), sp('  ')],
        cols
      ));
      const note = cv.verifiedSecrets
        ? 'Also ran the exec:// and keychain:// helpers.'
        : 'Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers.';
      rows.push(...wrapRows('  ', 't-muted', note, w));
      rows.push([]);

      const bad = rep.checks.filter((c) => c.status !== 'ok').sort((a, b) => (a.status === 'problem' ? 0 : 1) - (b.status === 'problem' ? 0 : 1));
      for (const c of bad) {
        const isProb = c.status === 'problem';
        const mark = plain ? (isProb ? 'error: ' : 'warning: ') : isProb ? '✗ ' : '▲ ';
        const ind = '    ' + ' '.repeat(strWidth(mark));
        const text = c.name + ': ' + c.message;
        wrapPlain(text, Math.max(12, w - strWidth(ind))).forEach((l, i) => {
          if (i === 0 && l.startsWith(c.name + ':')) {
            rows.push([sp('    '), sp(mark, isProb ? 't-err-bold' : 't-warn-bold'), sp(c.name + ':', 't-bold'), sp(l.slice(c.name.length + 1), 't-body')]);
          } else rows.push([sp(i === 0 ? '    ' + mark : ind, i === 0 ? (isProb ? 't-err-bold' : 't-warn-bold') : ''), sp(l, 't-body')]);
        });
        if (c.nextStep) rows.push(...wrapRows(ind, 't-muted', 'Next: ' + c.nextStep, w));
      }
      const passing = rep.checks.filter((c) => c.status === 'ok');
      if (passing.length) {
        const open = !!cv.showPassing;
        rows.push(clipSpans([
          sp('    '),
          sp(open ? '▾ ' : '▸ ', 't-muted', 'doctor-toggle'),
          sp(plain ? 'ok: ' : '✓ ', 't-ok', 'doctor-toggle'),
          sp(`${passing.length} check${passing.length === 1 ? '' : 's'} passed`, 't-body', 'doctor-toggle'),
          sp(open ? '  (d to hide)' : '  (d to show all)', 't-muted', 'doctor-toggle'),
        ], cols));
        if (open) {
          let group = '';
          const nameW = Math.min(24, Math.max(...passing.map((c) => strWidth(c.name))) + 2);
          for (const c of passing) {
            if (c.group !== group) {
              group = c.group;
              rows.push([sp('      '), sp(group, 't-muted-bold')]);
            }
            const head = '        ' + padTo(c.name, nameW);
            wrapPlain(c.message, Math.max(12, w - strWidth(head))).forEach((l, i) => {
              rows.push(i === 0 ? [sp('      '), sp(plain ? '  ' : '✓ ', 't-ok'), sp(padTo(c.name, nameW), 't-body'), sp(l, 't-muted')] : [sp(' '.repeat(strWidth(head))), sp(l, 't-muted')]);
            });
          }
        }
      }
    }

    const maxScroll = Math.max(0, rows.length - height);
    cv.maxScroll = maxScroll;
    if (focusLine >= 0) {
      if (focusLine < cv.scroll + 1) cv.scroll = focusLine - 1;
      else if (focusLine > cv.scroll + height - 4) cv.scroll = focusLine - height + 4;
    }
    cv.scroll = Math.min(Math.max(0, cv.scroll), maxScroll);
    return fitHeight(rows.slice(cv.scroll, cv.scroll + height).map((r) => clampLine(r, cols)), height);
  }

  // ---------- 8. Config › Connection (connection_page.go + connection_save.go) ----------

  const LABEL_W = 16;
  const VALUE_COL = 22;
  const PROVIDER_COL = 19;
  const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

  function connProvider(p) {
    return DATA.providerByID(p.draft.providerID) || DATA.PROVIDERS[1];
  }

  function connDirty(p) {
    return JSON.stringify(p.draft) !== JSON.stringify(p.orig);
  }

  function connKeyEnterLabel(p) {
    return String(p.draft.primary || '').trim() === '' ? 'Continue' : 'Save changes';
  }

  function connFiltered(p) {
    const prov = connProvider(p);
    const typed = String(p.filter || '').trim();
    const f = typed.toLowerCase();
    const fast = p.listRow === 'fast';
    const models = p.modelsSt === 'ready' ? prov.models : [];
    const modelSet = new Set(prov.models);
    const all = [];
    const seen = new Set();
    const add = (e) => {
      if (!seen.has(e.model)) {
        seen.add(e.model);
        all.push(e);
      }
    };
    if (fast && f === '') add({ label: 'Same as primary model', model: '' });
    const cur = fast ? p.draft.fast : p.draft.primary;
    if (cur && !modelSet.has(cur)) add({ label: cur, model: cur });
    models.forEach((m) => add({ label: m, model: m }));
    if (f === '') return { entries: all, modelSet };
    const out = [];
    if (!seen.has(typed)) out.push({ label: typed, model: typed });
    all.forEach((e) => {
      if (e.label.toLowerCase().includes(f)) out.push(e);
    });
    return { entries: out, modelSet };
  }

  function connFocusables(p) {
    const prov = connProvider(p);
    const rows = [];
    if (!prov.legacy) rows.push('provider');
    if (!prov.legacy && !prov.keyless) rows.push('key');
    if (prov.editableBaseURL) rows.push('baseURL');
    rows.push('primary', 'fast', 'save');
    if (connDirty(p)) rows.push('discard');
    else if (p.saveResult && p.saveResult.action && !p.saving) rows.push('action');
    return rows;
  }

  function connNormFocus(p) {
    const rows = connFocusables(p);
    return rows.includes(p.focus) ? p.focus : rows[0];
  }

  function renderConnectionPage(state, cols, height, plain) {
    const p = state.configView.conn;
    const w = cols;
    let rows = [[]];

    const markInline = (focused) => (focused ? ptr(true, plain) : sp('  '));
    const mark = (focused) => [sp('  '), markInline(focused)];
    const radio = (on) => {
      if (plain) return sp(on ? '(*)' : '( )');
      return on ? sp('◉', 't-accent') : sp('○', 't-muted');
    };
    const statusDot = (tone, text) => {
      if (plain) return [sp(plainTonePrefix(tone) + text, 't-body')];
      if (tone === 'ok') return [sp('●', 't-ok'), sp(' ' + text, 't-body')];
      if (tone === 'warn') return [sp('●', 't-warn'), sp(' ' + text, 't-body')];
      if (tone === 'danger') return [sp('●', 't-err'), sp(' ' + text, 't-body')];
      return [sp('○ ' + text, 't-muted')];
    };
    const header = (title, extra) => {
      const sep = plain ? ' > ' : ' › ';
      const crumb = ['Config', 'Connection'].concat(extra || []).join(sep);
      return [[sp('  '), sp(crumb, 't-muted', 'conn-back')], [sp('  '), sp(title, 't-bold')]];
    };
    const fieldSpan = (text, width) => {
      width = Math.max(4, width);
      let content = text + '▏';
      const over = strWidth(content) - width;
      if (over > 0) {
        const ch = Array.from(content);
        content = '…' + ch.slice(Math.min(ch.length, over + 1)).join('');
      }
      content = padTo(content, width);
      if (plain) return sp('[' + content + ']', 't-body');
      return sp(' ' + content + ' ', 't-field');
    };
    const errorRows = (indent, text, width) => {
      const markSp = plain ? sp('error: ') : sp('✗ ', 't-err');
      const cont = indent + ' '.repeat(strWidth(markSp.text));
      return wrapPlain(text, Math.max(8, width - strWidth(cont) - 1)).map((l, i) =>
        i === 0 ? [sp(indent), markSp, sp(l, 't-err')] : [sp(cont), sp(l, 't-err')]
      );
    };
    const problemRows = () => {
      const out = [];
      for (const pr of p.problems || []) out.push(...errorRows('    ', pr, w));
      return out;
    };
    const noteRows = () => {
      const out = [];
      if (p.errNote) out.push(...errorRows('    ', p.errNote, w));
      if (p.note) out.push(...wrapRows('    ', 't-muted', p.note, w));
      return out;
    };
    const lmStatus = () => {
      if (!p.lmProbed) return [];
      return p.lmRunning ? statusDot('ok', 'Running on port 1234') : statusDot('muted', 'Not reachable at localhost:1234');
    };
    const envStatus = (name) => {
      if (!ENV_NAME_RE.test(name || '')) return ['danger', 'Not a valid variable name'];
      const prov = connProvider(p);
      const isSet = !!p.envKeys[prov.id] && (name === prov.envVar || p.envKeys[name]);
      return isSet ? ['ok', 'Set in this process'] : ['warn', 'Not set in this process'];
    };
    const connKV = (focused, label, value, valCls, right, rowKey) => {
      const act = rowKey ? 'conn-row:' + rowKey : '';
      const lines = wrapPlain(value, Math.max(8, w - VALUE_COL - 2));
      const first = [...mark(focused), sp(padTo(label, LABEL_W), 't-muted', act), sp('  '), sp(lines[0], valCls, act)];
      const indent = ' '.repeat(VALUE_COL);
      let out = [first];
      if (right && right.length && lineWidth(first) + 2 + lineWidth(right) + 2 <= w) {
        out = withRightSpans(first, right, indent, w);
        right = null;
      }
      for (const l of lines.slice(1)) out.push([sp(indent), sp(l, valCls, act)]);
      if (right && right.length) out.push([sp(indent), ...right]);
      if (focused && !plain) return out.map((r) => fillRow(r, w, 't-bg-surface'));
      return out;
    };
    const resultMark = (tone) => {
      if (plain) return sp(plainTonePrefix(tone));
      if (tone === 'ok') return sp('✓ ', 't-ok');
      if (tone === 'warn') return sp('▲ ', 't-warn');
      if (tone === 'danger') return sp('✗ ', 't-err');
      return sp('');
    };
    const resultCls = () => {
      if (p.saving || (p.saveResult && p.saveResult.tone === 'muted')) return 't-muted';
      if (p.saveResult && p.saveResult.tone === 'danger') return 't-err';
      return 't-body';
    };
    const resultLines = () => {
      if (p.saving) return { markSp: resultMark('muted'), text: 'Checking the key and saving…', action: null };
      const r = p.saveResult;
      if (!r || !r.text) return { markSp: null, text: '', action: null };
      let action = null;
      if (r.goChat) action = [sp('1', 't-key', 'tab:chat'), sp(' Go to chat', 't-accent-plain', 'tab:chat')];
      else if (r.action) action = [markInline(p.mode === 'edit' && connNormFocus(p) === 'action'), sp(r.action, 't-accent-plain', 'conn-action')];
      return { markSp: resultMark(r.tone), text: r.text, action };
    };
    const buttonRows = (line, right) => {
      const { markSp, text, action } = resultLines();
      if (!text) return withRightSpans(line, right, '    ', w);
      const cls = resultCls();
      const inline = [...line, sp('   '), markSp, sp(text, cls)];
      if (action) inline.push(sp('   '), ...action);
      let out;
      if ((!right || right.length === 0) && lineWidth(inline) + 2 <= w) {
        out = [inline];
      } else {
        out = withRightSpans(line, right, '    ', w);
        const cont = '    ' + ' '.repeat(strWidth(markSp.text));
        wrapPlain(text, Math.max(8, w - 2 - cont.length)).forEach((l, i) => {
          out.push(i === 0 ? [sp('    '), markSp, sp(l, cls)] : [sp(cont), sp(l, cls)]);
        });
        if (action) {
          const last = out[out.length - 1];
          if (lineWidth(last) + 3 + lineWidth(action) + 2 <= w) last.push(sp('   '), ...action);
          else out.push([sp(cont), ...action]);
        }
      }
      const r = p.saveResult;
      if (r && r.warn && !p.saving) {
        const m = resultMark('warn');
        const cont = '    ' + ' '.repeat(strWidth(m.text));
        wrapPlain(r.warn, Math.max(8, w - 2 - cont.length)).forEach((l, i) => {
          out.push(i === 0 ? [sp('    '), m, sp(l, 't-body')] : [sp(cont), sp(l, 't-body')]);
        });
      }
      if (r && r.note && !p.saving) out.push(...wrapRows('    ', 't-muted', r.note, w - 2));
      return out;
    };
    const selectRows = (list) => (plain ? list : list.map((r) => selRow(r, w)));

    let focusLine = 0;
    if (p.loading) {
      rows.push(...header('Connection'));
      rows.push([], [sp('    '), sp('Loading the connection…', 't-muted')]);
    } else if (p.mode === 'providers') {
      rows.push(...header('Connect a model'));
      const probs = problemRows();
      if (probs.length) rows.push([], ...probs);
      rows.push([]);
      const rightFor = (pr) => {
        if (p.envKeys[pr.id]) return statusDot('ok', 'Key found in environment');
        if (pr.id === 'lmstudio') return lmStatus();
        return [];
      };
      let single = true;
      for (const pr of DATA.PROVIDERS) {
        let need = 4 + PROVIDER_COL + strWidth(pr.description) + 2;
        const rw = lineWidth(rightFor(pr));
        if (rw > 0) need += rw + 2;
        single = single && need <= w;
      }
      DATA.PROVIDERS.forEach((pr, i) => {
        const sel = i === p.provSel;
        if (sel) focusLine = rows.length + 1;
        const act = 'conn-prov:' + i;
        const left = [...mark(sel), sp(pr.label, sel ? 't-bold' : 't-body', act)];
        let block;
        if (single) {
          left.push(sp(' '.repeat(Math.max(1, PROVIDER_COL - strWidth(pr.label)))), sp(pr.description, 't-muted', act));
          block = withRightSpans(left, rightFor(pr), '    ', w);
        } else {
          block = withRightSpans(left, rightFor(pr), '    ', w);
          block.push(...wrapPlain(pr.description, Math.max(8, w - 4)).map((l) => [sp('    '), sp(l, 't-muted', act)]));
        }
        rows.push(...(sel ? selectRows(block) : block));
      });
      rows.push([], [sp('    '), btn('Continue', 'conn-prov-continue', plain)]);
      rows.push(...noteRows());
    } else if (p.mode === 'repair') {
      rows.push(...header("Couldn't load config.yaml"));
      rows.push([]);
      rows.push(...errorRows('    ', p.loadErr || 'line 2: invalid YAML syntax', w));
      rows.push(...wrapRows('    ', 't-muted', 'Fix the file by hand, or start fresh. Saving a new connection keeps a backup of the current file.', w));
      rows.push([]);
      focusLine = rows.length;
      rows.push([sp('  '), markInline(p.repairSel === 0), btn('Start fresh', 'conn-repair:0', plain), sp('  '), markInline(p.repairSel === 1), sp('Edit config.yaml', 't-accent-plain', 'conn-repair:1')]);
      if (p.note) rows.push(...wrapRows('    ', 't-muted', p.note, w));
    } else if (p.mode === 'key') {
      const prov = connProvider(p);
      rows.push(...header('API key', [prov.label]));
      rows.push([]);
      const opts = [
        { id: 'paste', label: 'Paste key' },
        { id: 'env', label: 'Environment variable' },
        { id: 'file', label: 'File' },
      ];
      opts.forEach((opt, i) => {
        const sel = i === p.keySel;
        const on = p.draft.keyMode === opt.id;
        const act = 'conn-keyopt:' + i;
        const left = [...mark(sel), radio(on), sp(' '), sp(padTo(opt.label, 20), 't-body', act), sp('  ')];
        const col = lineWidth(left);
        const indent = ' '.repeat(col);
        const fw = Math.min(32, Math.max(8, w - col - 6));
        if (sel) focusLine = rows.length;
        let right = [];
        let below = [];
        if (opt.id === 'paste') {
          if (on) left.push(fieldSpan('•'.repeat(Math.min(p.draft.pastedLen, fw - 1)), fw));
          below = wrapRows(indent, 't-muted', 'Kept in ~/.cvkeharness/keys, never in config.yaml.', w);
        } else if (opt.id === 'env') {
          const nm = p.draft.envVar || '';
          left.push(on ? fieldSpan(nm, fw) : sp(nm, 't-body', act));
          const [tone, text] = envStatus(nm);
          right = statusDot(tone, text);
          if (tone === 'warn') below = wrapRows(indent, 't-muted', "Variables exported after the TUI started aren't visible to it.", w);
        } else {
          const fp = String(p.draft.filePath || '').trim();
          if (on) left.push(fieldSpan(fp, fw));
          else if (!fp) left.push(sp('Absolute path, ~ allowed', 't-muted', act));
          else left.push(sp(fp, 't-body', act));
          if (!fp) below = wrapRows(indent, 't-muted', 'Must be readable only by the owner (chmod 600).', w);
          if (on && fp) right = statusDot('ok', 'File found');
        }
        const head = withRightSpans(left, right, indent, w);
        rows.push(...(sel ? selectRows(head) : head));
        rows.push(...below);
      });
      rows.push([]);
      rows.push(...buttonRows([sp('    '), btn(connKeyEnterLabel(p), 'conn-key-save', plain)], []));
      rows.push(...noteRows());
    } else {
      const prov = connProvider(p);
      const focus = connNormFocus(p);
      rows.push(...header('Connection'));
      const probs = problemRows();
      if (probs.length) rows.push([], ...probs);
      rows.push([]);
      const at = (row) => {
        if (focus === row) {
          focusLine = rows.length;
          return true;
        }
        return false;
      };

      let provVal = prov.label;
      let provRight = [];
      if (prov.legacy) provVal = prov.label + ' · ' + prov.description.charAt(0).toLowerCase() + prov.description.slice(1);
      else if (prov.id === 'lmstudio' && (!p.draft.baseURL || p.draft.baseURL === prov.defaultBaseURL)) provRight = lmStatus();
      rows.push(...connKV(at('provider'), 'Provider', provVal, 't-body', provRight, prov.legacy ? '' : 'provider'));

      if (prov.keyless) {
        rows.push(...connKV(false, 'API key', 'No key needed', 't-muted', [], ''));
      } else if (!prov.legacy) {
        const focused = at('key');
        const avail = Math.max(8, w - VALUE_COL - 2);
        if (p.draft.keyMode === 'paste') {
          if (p.draft.pastedLen > 0) {
            const right = statusDot('muted', 'Checked when saved');
            const room = Math.max(8, w - VALUE_COL - 4 - lineWidth(right));
            rows.push(...connKV(focused, 'API key', '•'.repeat(Math.min(p.draft.pastedLen, 32, avail, room)), 't-body', right, 'key'));
          } else {
            rows.push(...connKV(focused, 'API key', 'Not set', 't-muted', statusDot('warn', 'Needs a key'), 'key'));
          }
        } else if (p.draft.keyMode === 'env') {
          const [tone, text] = envStatus(p.draft.envVar);
          rows.push(...connKV(focused, 'API key', p.draft.envVar || '', 't-body', statusDot(tone, text), 'key'));
        } else if (p.draft.keyMode === 'file') {
          const fp = String(p.draft.filePath || '').trim();
          rows.push(...connKV(focused, 'API key', fp || 'Not set', 't-body', fp ? statusDot('ok', 'File found') : [], 'key'));
        } else {
          rows.push(...connKV(focused, 'API key', 'Not set', 't-muted', statusDot('warn', 'Needs a key'), 'key'));
        }
      }

      if (prov.editableBaseURL) {
        const focused = at('baseURL');
        if (p.editingBaseURL) {
          rows.push([...mark(focused), sp(padTo('Base URL', LABEL_W), 't-muted'), sp('  '), fieldSpan(p.editBuf, Math.min(48, Math.max(8, w - VALUE_COL - 6)))]);
        } else if (!p.draft.baseURL) {
          rows.push(...connKV(focused, 'Base URL', 'Default', 't-muted', [], 'baseURL'));
        } else {
          rows.push(...connKV(focused, 'Base URL', p.draft.baseURL, 't-body', [], 'baseURL'));
        }
      }

      for (const rowKey of ['primary', 'fast']) {
        const focused = at(rowKey);
        let label = 'Primary model';
        let value = p.draft.primary;
        let cls = 't-body';
        if (rowKey === 'fast') {
          label = 'Fast model';
          if (!p.draft.fast) {
            value = 'Same as primary model';
            cls = 't-muted';
          } else value = p.draft.fast;
        } else if (!value) {
          value = 'Not set';
          cls = 't-muted';
        }
        if (!p.listOpen || p.listRow !== rowKey) {
          rows.push(...connKV(focused, label, value, cls, [], rowKey));
          continue;
        }
        const indent = ' '.repeat(VALUE_COL);
        const { entries, modelSet } = connFiltered(p);
        let right = [];
        if (p.modelsSt === 'ready') {
          const n = entries.filter((e) => modelSet.has(e.model)).length;
          right = [sp(`${n} of ${prov.models.length} models`, 't-muted')];
        }
        const first = [...mark(focused), sp(padTo(label, LABEL_W), 't-muted'), sp('  '), fieldSpan(p.filter, Math.min(32, Math.max(8, w - VALUE_COL - 8)))];
        rows.push(...withRightSpans(first, right, indent, w));
        if (p.modelsSt === 'loading') rows.push([sp(indent), sp('Loading models…', 't-muted')]);
        else if (p.modelsSt === 'failed') rows.push(...wrapRows(indent, 't-warn', p.modelsLine || "Couldn't load models. Type a model ID.", w));
        const maxItems = height < 26 ? 4 : 6;
        const hl = Math.min(Math.max(0, p.listIdx), Math.max(0, entries.length - 1));
        p.listIdx = hl;
        const start = Math.min(Math.max(0, hl - maxItems + 1), Math.max(0, entries.length - maxItems));
        focusLine = rows.length;
        for (let i = start; i < Math.min(entries.length, start + maxItems); i++) {
          const e = entries[i];
          const isSel = i === hl;
          if (isSel) focusLine = rows.length;
          const ecls = e.model === '' ? 't-muted' : 't-body';
          const row = clampLine([sp(indent), markInline(isSel), sp(e.label, ecls, 'conn-pick-model:' + i)], w);
          rows.push(isSel && !plain ? selRow(row, w) : row);
        }
        if (p.modelsSt === 'typeonly') rows.push(...wrapRows(indent, 't-muted', 'Type the full model ID and press Enter.', w));
        else if (p.modelsSt === 'ready') rows.push(...wrapRows(indent, 't-muted', 'Not listed? Type the full model ID and press Enter.', w));
        if (p.errNote) rows.push(...errorRows(indent, p.errNote, w));
        focusLine = Math.max(focusLine, rows.length - 1);
      }

      const profInfo = DATA.SECURITY_PROFILES.find((x) => x.id === state.status.profile) || DATA.SECURITY_PROFILES[1];
      rows.push(...connKV(false, 'Security profile', profInfo.title, 't-body', [sp('Change in Config', 't-muted', 'conn-back')], ''));
      rows.push(...wrapRows(' '.repeat(VALUE_COL), 't-muted', profInfo.description, w - 2));

      let sbxSt;
      let sbxNote;
      if (state.status.sandbox.available) {
        sbxSt = statusDot('ok', 'On (' + cap(state.status.sandbox.mechanism || 'sandbox') + ')');
        sbxNote = 'routine reads run in a read-only sandbox';
      } else if (state.config.sandboxInteractive === 'required') {
        sbxSt = statusDot('warn', 'Off');
        sbxNote = 'commands that need it are blocked';
      } else {
        sbxSt = statusDot('warn', 'Off');
        sbxNote = 'reads ask first';
      }
      const sbxHead = [...mark(false), sp(padTo('Sandbox', LABEL_W), 't-muted'), sp('  '), ...sbxSt];
      if (lineWidth(sbxHead) + 3 + strWidth(sbxNote) <= w) {
        rows.push([...sbxHead, sp(' · ' + sbxNote, 't-muted')]);
      } else {
        rows.push(sbxHead);
        rows.push(...wrapRows(' '.repeat(VALUE_COL), 't-muted', cap(sbxNote) + '.', w));
      }

      rows.push([]);
      const onButtons = focus === 'save' || focus === 'discard' || focus === 'action';
      if (onButtons) focusLine = rows.length;
      const line = [sp('  '), markInline(focus === 'save'), btn('Save changes', 'conn-save', plain)];
      let right = [];
      if (connDirty(p)) {
        line.push(sp('  '), markInline(focus === 'discard'), sp('Discard changes', 't-accent-plain', 'conn-discard'));
        right = statusDot('warn', 'Unsaved changes');
      }
      rows.push(...buttonRows(line, right));
      if (!p.listOpen) rows.push(...noteRows());
      if (onButtons) focusLine = rows.length - 1;
    }

    if (rows.length > height) {
      const start = Math.min(Math.max(0, focusLine - height + 2), rows.length - height);
      rows = rows.slice(start, start + height);
    }
    return fitHeight(rows.map((r) => clampLine(r, w)), height);
  }

  // ---------- 9. Inline Help (help as a body view, not a modal) ----------

  function renderHelpView(view, cols, height, plain) {
    const keyW = 22;
    const stacked = cols < 64;
    const w = cols - 2;
    const body = [];
    DATA.HELP_SECTIONS.forEach((sec, si) => {
      if (si > 0) body.push([]);
      body.push([sp('  '), sp(sec.title, 't-muted-bold')]);
      for (const [k, d] of sec.entries) {
        if (stacked) {
          body.push([sp('    '), sp(k, 't-key')]);
          body.push(...wrapRows('      ', 't-body', d, w));
          continue;
        }
        const head = '    ' + ' '.repeat(keyW);
        wrapPlain(d, Math.max(12, w - strWidth(head))).forEach((l, i) => {
          body.push(i === 0 ? [sp('    '), sp(padTo(clipDisplay(k, keyW - 2), keyW), 't-key'), sp(l, 't-body')] : [sp(head), sp(l, 't-body')]);
        });
      }
    });
    const bodyH = Math.max(1, height - 2);
    view.maxScroll = Math.max(0, body.length - bodyH);
    view.bodyH = bodyH;
    view.scroll = Math.min(Math.max(0, view.scroll || 0), view.maxScroll);
    const right = [];
    if (view.maxScroll > 0) {
      right.push(sp(`${view.scroll + 1}-${Math.min(body.length, view.scroll + bodyH)} of ${body.length}`, 't-subtle'), sp(' · ', 't-subtle'));
    }
    right.push(sp('Esc or ? to close', 't-muted', 'help-close'), sp('  '));
    const head = [lr([sp('  '), sp('Keyboard shortcuts', 't-bold')], right, cols), rule(cols, plain, 2)];
    return fitHeight([...head, ...body.slice(view.scroll, view.scroll + bodyH)], height).map((r) => clampLine(r, cols));
  }

  // ---------- 10. Modals (Effect Card, Confirm) ----------

  const MIN_REVIEW_BODY = 5;
  const MIN_REVIEW_W = 40;
  const MAX_TOP_REASON_LINES = 2;
  const COLLAPSED_TAINT = 3;
  const CARD_LABEL = 15;

  // Mirrors approval.ClassifyEnvironment: non-printable-ASCII or doubled spaces are suspicious.
  function classifyEnv(env) {
    const trimmed = String(env || '').trim();
    if (!trimmed) return { prod: false, suspicious: false };
    let visible = '';
    let suspicious = false;
    let prevSpace = false;
    for (const ch of Array.from(trimmed)) {
      const code = ch.codePointAt(0);
      if (ch === ' ') {
        if (prevSpace) suspicious = true;
        prevSpace = true;
        visible += ch;
        continue;
      }
      prevSpace = false;
      if (code < 0x21 || code > 0x7e) {
        suspicious = true;
        continue;
      }
      visible += ch;
    }
    return { prod: isProdLabel(visible.toLowerCase()), suspicious };
  }

  function approvalExpired(pending, now) {
    return !!pending.expiresAt && pending.expiresAt > 0 && (now || Date.now()) >= pending.expiresAt;
  }

  function approvalFrame(maxW) {
    let frameW = Math.min(Math.max(24, maxW - 2), 92);
    if (frameW + 2 > maxW) frameW = Math.max(1, maxW - 2);
    return { frameW, innerW: Math.max(16, frameW - 4) };
  }

  function reviewHeight(top, body, bottom) {
    return 2 + top + 1 + Math.min(MIN_REVIEW_BODY, body) + bottom;
  }

  function approvalMeta(card) {
    const targets = card.targets && card.targets.length ? card.targets : card.salientTarget ? [card.salientTarget] : [];
    const salient = card.salientTarget || '';
    const env = classifyEnv(card.target && card.target.environment);
    return {
      tier: card.tier,
      salient,
      targets,
      otherTargets: targets.filter((t) => t !== salient).length,
      prod: env.prod,
      suspEnv: env.suspicious,
    };
  }

  // Gutter list: `  1. text` with continuation lines under the text.
  function listRows(prefix, text, cls, w) {
    const ind = ' '.repeat(strWidth(prefix));
    return wrapPlain(text, Math.max(8, w - strWidth(prefix))).map((l, i) => [sp(i === 0 ? prefix : ind, 't-muted'), sp(l, cls)]);
  }

  function approvalSections(modal, w, plain) {
    const req = modal.pending.request;
    const card = req.card;
    const meta = approvalMeta(card);
    const isTier2 = meta.tier === 2;
    const now = Date.now();
    const expired = approvalExpired(modal.pending, now);
    const blocked = !!String(modal.pending.blockedReason || '').trim();
    const actText = [card.action, card.summary].filter(Boolean).join(' · ');
    const kv = (label, val, cls, extra) => kvRows('', label, CARD_LABEL, val, cls, w, extra);

    // Header bar (full card width), then pinned metadata.
    const top = [];
    const overflow = [];
    let remSpan = null;
    if (modal.pending.expiresAt > 0) {
      const d = Math.round((modal.pending.expiresAt - now) / 1000) * 1000;
      if (d <= 0) remSpan = sp('Expired', 't-err-bold');
      else if (d <= 30000) remSpan = sp(formatRemDuration(d) + ' left', 't-warn-bold');
      else remSpan = sp(formatRemDuration(d) + ' left', isTier2 ? 't-body' : 't-muted');
    }
    const hdrLeft = isTier2
      ? [sp(plain ? 'warning: ' : '▲ ', 't-err-bold'), sp('High-risk action', 't-bold'), sp(' · type the name to confirm', 't-body')]
      : [sp('Approval needed', 't-bold'), sp(' · approve once', 't-muted')];
    top.push({ bg: isTier2 ? 't-bg-danger' : 't-bg-surface', spans: lr(hdrLeft, remSpan ? [remSpan] : [], w) });

    if (card.taint && card.taint.length > 0) {
      const more = card.taint.length > 1 ? ` (+${card.taint.length - 1} more)` : '';
      const label = card.taint[0].label || 'untrusted input';
      const prefix = '▲ Tainted by ';
      const first = clipDisplay(label, Math.max(4, w - strWidth(prefix + more) - 2));
      top.push([chip(prefix.replace('▲ ', plain ? '' : '▲ ') + first + more, 'warn', plain, 'modal-toggle-taint')]);
      top.push([sp(clipDisplay('This session has read untrusted content. Check the request carefully.', w), 't-warn')]);
    }

    const t = card.target || {};
    let targetVal;
    if (t.local) {
      targetVal = 'this machine (' + (t.host || 'localhost') + ') · local operator action';
    } else {
      const host = t.host || 'unknown host';
      const env = t.environment || '';
      if (meta.prod) targetVal = t.verified ? `${host} (verified)` : `${host} (unverified)`;
      else if (env && t.verified) targetVal = `${host} · ${cap(env)} (verified)`;
      else if (env) targetVal = `${host} · ${env} (unverified)`;
      else if (t.verified) targetVal = `${host} (verified)`;
      else targetVal = host;
    }
    let badge = null;
    if (meta.prod) badge = chip('Production', 'danger', plain);
    else if (meta.suspEnv) badge = chip('Suspicious environment label', 'danger', plain);
    const targetSpans = [sp(targetVal, 't-body')];
    if (badge) targetSpans.push(sp('  '), badge);
    const targetLine = [sp(padTo('Target', CARD_LABEL), 't-muted'), ...targetSpans];
    if (lineWidth(targetLine) > w) {
      overflow.push(...kv('Target', targetVal + (badge ? ' ' + badge.text.trim() : ''), 't-body'));
      top.push(clipSpans(targetLine, w));
    } else top.push(targetLine);

    let revCls = 't-body';
    const rev = card.reversibility;
    if (rev === 'irreversible' || ((rev === 'unknown' || !rev) && isTier2)) revCls = 't-err-bold';
    else if (rev === 'unknown' || !rev) revCls = 't-warn';
    else if (rev === 'recoverable') revCls = 't-ok';
    const revText = card.reversibilityText || 'Reversible';
    const revRows = kv('Reversibility', revText, revCls);
    if (revRows.length > 1) {
      overflow.push(...revRows);
      top.push(clipSpans([sp(padTo('Reversibility', CARD_LABEL), 't-muted'), sp(revText, revCls)], w));
    } else top.push(revRows[0]);

    if (isTier2 && card.tier2Reasons) {
      let why = kv('Why high-risk', card.tier2Reasons, 't-err-bold');
      if (why.length > MAX_TOP_REASON_LINES) {
        overflow.push(...why);
        why = why.slice(0, MAX_TOP_REASON_LINES);
        const last = why[why.length - 1];
        why[why.length - 1] = clipSpans([...last, sp(' (full list below)', 't-muted')], w);
      }
      top.push(...why);
    }

    // Scrollable body
    const body = overflow.slice();
    const head = (text, act) => body.push([sp(text, 't-muted-bold', act)]);
    if (!isTier2 || expired || blocked) body.push(...kv('Action', actText, 't-body'));
    if (req.reason) body.push(...kv('Reason', req.reason, 't-muted'));

    const n = meta.targets.length;
    if (n > 1 || (isTier2 && n === 1 && meta.targets[0] !== meta.salient)) {
      body.push([]);
      head(n === 1 ? 'Target' : `Targets (${n}, highest risk first)`);
      meta.targets.forEach((tg, idx) => body.push(...listRows(`  ${idx + 1}. `, tg + (isTier2 && tg === meta.salient ? ' (re-type)' : ''), 't-body', w)));
    }

    if (card.taint && card.taint.length > 0) {
      body.push([]);
      head(`Tainted by (${card.taint.length})`, 'modal-toggle-taint');
      const shown = !modal.taintExpanded && card.taint.length > COLLAPSED_TAINT + 1 ? card.taint.slice(0, COLLAPSED_TAINT) : card.taint;
      shown.forEach((src, i) => body.push(...listRows(`  ${i + 1}. `, src.label || 'untrusted input', 't-warn', w)));
      const more = card.taint.length - shown.length;
      if (more > 0) body.push([sp(clipDisplay(`  +${more} more · Ctrl+T to expand`, w), 't-muted', 'modal-toggle-taint')]);
      else if (card.taint.length > COLLAPSED_TAINT + 1) body.push([sp(clipDisplay('  Ctrl+T to collapse', w), 't-muted', 'modal-toggle-taint')]);
    }

    if (card.command) {
      body.push([]);
      head('Command');
      card.command.split('\n').forEach((cl) => {
        wrapPlain(cl, Math.max(8, w - 5)).forEach((l, i) => {
          if (plain) body.push([sp(i === 0 ? '  $ ' : '    ', 't-muted'), sp(l, 't-body')]);
          else body.push([sp('  '), ...fillRow([sp(i === 0 ? ' $ ' : '   ', 't-code-accent'), sp(l, 't-code')], Math.max(8, w - 2), 't-bg-sunken')]);
        });
      });
    }

    if (card.changes && card.changes.length > 0) {
      body.push([]);
      head('Changes');
      card.changes.forEach((ch, idx) => {
        let subj = ch.subject || '';
        if (ch.via && subj) subj += ' via ' + ch.via;
        const what = [ch.action, ch.kind, subj].filter(Boolean).join(' ').trim() || 'change';
        const rowsC = listRows(`  ${idx + 1}. `, what, 't-body', ch.stateful ? w - 12 : w);
        if (ch.stateful) rowsC[0].push(sp('  '), chip('Stateful', 'danger', plain));
        body.push(...rowsC);
        let ba = '';
        if (ch.before && ch.after) ba = `${ch.before} → ${ch.after}`;
        else if (ch.before) ba = 'before: ' + ch.before;
        else if (ch.after) ba = 'after: ' + ch.after;
        if (ba) body.push(...wrapRows('     ', 't-muted', ba, w));
        if (ch.diff) {
          ch.diff.split('\n').forEach((dl) => {
            let dCls = 't-body';
            let bg = '';
            if (dl.startsWith('+') && !dl.startsWith('+++')) bg = 't-diff-add';
            else if (dl.startsWith('-') && !dl.startsWith('---')) bg = 't-diff-del';
            else if (dl.startsWith('@@')) dCls = 't-muted';
            wrapPlain(dl, Math.max(8, w - 5)).forEach((l, wi) => {
              if (plain) {
                body.push([sp('     '), sp(l, 't-body')]);
                return;
              }
              const dw = Math.max(8, w - 5);
              if (bg) {
                const sign = wi === 0 ? l.charAt(0) : ' ';
                const rest = wi === 0 ? l.slice(1) : l;
                body.push([sp('     '), sp(sign, bg + '-sign'), sp(padTo(rest, dw - 1), bg)]);
              } else {
                body.push([sp('     '), sp(padTo(l, dw), dCls === 't-muted' ? 't-code-muted' : 't-code')]);
              }
            });
          });
        }
      });
    }

    if (card.effects && card.effects.length > 0) {
      body.push([]);
      if (!modal.effectsExpanded) {
        body.push([sp('▸ ', 't-muted', 'modal-toggle-effects'), sp(`Effects (${card.effects.length})`, 't-muted-bold', 'modal-toggle-effects'), sp(' · Ctrl+E to expand', 't-muted', 'modal-toggle-effects')]);
      } else {
        body.push([sp('▾ ', 't-muted', 'modal-toggle-effects'), sp(`Effects (${card.effects.length})`, 't-muted-bold', 'modal-toggle-effects'), sp(' · Ctrl+E to collapse', 't-muted', 'modal-toggle-effects')]);
        card.effects.forEach((ef, idx) => {
          let line = ef.setting || 'unknown.effect';
          if (ef.detail) line += ': ' + ef.detail;
          if (ef.target) line += ' (' + ef.target + ')';
          body.push(...listRows(`  ${idx + 1}. `, line, 't-body', w));
        });
      }
    }

    if (req.advice) {
      body.push([]);
      head('Advisor note (model advice, untrusted)');
      req.advice.split('\n').forEach((al) => {
        wrapPlain(al, Math.max(8, w - 4)).forEach((l) => body.push([sp('  │ ', 't-muted'), sp(l, 't-muted')]));
      });
    }

    body.push([]);
    let scope = 'Single-use approval';
    if (req.grantDigest) scope += ' · binds ' + (req.grantDigest.length > 32 ? req.grantDigest.slice(0, 12) + '...' : req.grantDigest);
    body.push([sp(clipDisplay(scope, w), 't-muted')]);

    // Pinned bottom
    const bottom = [rule(w, plain)];
    const keyLine = (pairs) => {
      const out = [];
      pairs.forEach(([k, l, act], i) => {
        if (i > 0) out.push(sp(' · ', 't-subtle'));
        out.push(sp(k, 't-key', act), sp(' ' + l, 't-key-label', act));
      });
      return out;
    };
    const addKeys = (pairs) => {
      const line = keyLine(pairs);
      if (lineWidth(line) <= w) bottom.push(line);
      else wrapPlain(pairs.map(([k, l]) => k + ' ' + l).join(' · '), w).forEach((l) => bottom.push([sp(l, 't-muted')]));
    };
    if (expired) {
      bottom.push([sp(clipDisplay((plain ? 'error: ' : '✗ ') + 'Expired. This request can no longer be approved.', w), 't-err-bold')]);
      addKeys([['r', 'dismisses', 'modal-reject'], ['Esc', 'cancels the turn', 'modal-cancel']]);
    } else if (blocked) {
      bottom.push(...wrapRows('', 't-err-bold', (plain ? 'error: ' : '✗ ') + "Can't approve: " + modal.pending.blockedReason, w));
      addKeys([['r', 'rejects', 'modal-reject'], ['Esc', 'closes', 'modal-cancel']]);
    } else if (!isTier2) {
      if (plain) {
        addKeys([['a', 'approves once', 'modal-approve'], ['r / n', 'rejects', 'modal-reject'], ['Esc', 'cancels the turn', 'modal-cancel']]);
      } else {
        const bar = [
          sp(' a  Approve once ', 't-btn', 'modal-approve'),
          sp('  '),
          sp(' r  Reject ', 't-btn-subtle', 'modal-reject'),
          sp('   '),
          sp('Esc', 't-key', 'modal-cancel'),
          sp(' Cancel turn', 't-muted', 'modal-cancel'),
        ];
        if (lineWidth(bar) <= w) bottom.push(bar);
        else addKeys([['a', 'approves once', 'modal-approve'], ['r / n', 'rejects', 'modal-reject'], ['Esc', 'cancels the turn', 'modal-cancel']]);
      }
    } else if (!meta.salient) {
      bottom.push(...wrapRows('', 't-err-bold', 'Approval is off: no unambiguous target name is available to re-type.', w));
      addKeys([['r', 'rejects', 'modal-reject'], ['Esc', 'cancels the turn', 'modal-cancel']]);
    } else {
      if (actText) bottom.push(...kv('Action', actText, 't-body', { maxLines: 1 }));
      let prompt = 'Type to confirm: ' + meta.salient;
      if (meta.otherTargets === 1) prompt += ' (+1 other target, scroll to review)';
      else if (meta.otherTargets > 1) prompt += ` (+${meta.otherTargets} other targets, scroll to review)`;
      bottom.push(...wrapRows('', 't-err-bold', prompt, w));
      const typedN = strWidth(modal.input || '');
      const targetN = strWidth(meta.salient);
      let fbText = typedN > 0 ? `${typedN}/${targetN}` : 'type name';
      let fbCls = 't-muted';
      if (modal.pasteRefused) {
        fbText = 'Pasting is off here. Type the name.';
        fbCls = 't-warn-bold';
      } else if (modal.input === meta.salient) {
        fbText = plain ? 'ok: matches' : '✓ matches';
        fbCls = 't-ok-bold';
      }
      let cleanIn = modal.input || '';
      const fieldW = Math.max(8, Math.min(38, w - strWidth(fbText) - 6));
      if (strWidth(cleanIn) + 1 > fieldW) {
        let rs = Array.from(cleanIn);
        while (rs.length > 0 && strWidth('…' + rs.join('')) + 1 > fieldW) rs = rs.slice(1);
        cleanIn = '…' + rs.join('');
      }
      const field = plain ? sp(cleanIn + '_', 't-body') : sp(padTo(' ' + cleanIn + '_', fieldW), 't-code');
      bottom.push(clipSpans([sp('› ', 't-accent'), field, sp('  '), sp(fbText, fbCls)], w));

      const ready = [['Enter', 'confirms', 'modal-approve'], ['Ctrl+R', 'rejects', 'modal-reject'], ['Esc', 'cancels the turn', 'modal-cancel']];
      const unseenN = modal.unseen || 0;
      const scrollHelp = 'Read to the end to confirm (↑↓ / Ctrl+D) · Ctrl+R rejects';
      const unseenHelp = (k) => `${k} ${k === 1 ? 'line' : 'lines'} not shown yet. Scroll over them to confirm · Ctrl+R rejects`;
      const h = Math.max(1, wrapPlain(unseenHelp(100), w).length, wrapPlain(scrollHelp, w).length);
      const start = bottom.length;
      if (modal.seenAll) addKeys(ready);
      else if ((modal.scroll || 0) + (modal.lastBodyH || 0) >= (modal.seenTotal || 0) && unseenN > 0) {
        bottom.push(...wrapRows('', 't-warn-bold', unseenHelp(unseenN), w).map((r) => r.map((s) => ((s.act = 'modal-scroll-unseen'), s))));
      } else {
        bottom.push(...wrapRows('', 't-warn-bold', scrollHelp, w).map((r) => r.map((s) => ((s.act = 'modal-scroll-end'), s))));
      }
      while (bottom.length - start < h) bottom.push([]);
    }
    return { top, body, bottom, meta, isTier2 };
  }

  function markSeen(modal, layout, total, from, shown, isTier2) {
    if (!isTier2) {
      modal.seenAll = true;
      return;
    }
    if (layout !== modal.seenLayout) {
      modal.seenLayout = layout;
      if (!modal.seenAll) modal.seenLines = new Array(total).fill(false);
    }
    if (modal.seenAll) return;
    if (!Array.isArray(modal.seenLines)) modal.seenLines = new Array(total).fill(false);
    for (let i = from; i < from + shown && i < modal.seenLines.length; i++) modal.seenLines[i] = true;
    modal.seenTotal = modal.seenLines.length;
    modal.unseen = modal.seenLines.filter((x) => !x).length;
    modal.seenAll = modal.unseen === 0;
  }

  // Card rows get a one-cell margin inside the border; header rows carry their fill into that margin.
  function cardRow(r, w) {
    if (r && r.bg) return [sp(' ', r.bg), ...fillRow(r.spans, w, r.bg), sp(' ', r.bg)];
    return [sp(' '), ...padLine(r, w), sp(' ')];
  }

  function renderApprovalModal(modal, state, maxW, maxH, plain, chromeH) {
    const isTier2 = modal.pending.request.card.tier === 2;
    const borderKind = isTier2 ? 'double' : 'rounded';
    const borderCls = isTier2 ? 't-err' : 't-border-control';
    const { frameW, innerW } = approvalFrame(maxW);
    let sec = approvalSections(modal, innerW, plain);

    if (maxW < MIN_REVIEW_W || reviewHeight(sec.top.length, sec.body.length, sec.bottom.length) > maxH) {
      modal.tooSmall = true;
      const needW = Math.max(MIN_REVIEW_W, maxW);
      const needSec = approvalSections(modal, approvalFrame(needW).innerW, plain);
      const needH = reviewHeight(needSec.top.length, needSec.body.length, needSec.bottom.length) + (chromeH || 0);
      const msg = `Terminal too small to review this action. Enlarge it to at least ${needW}×${needH}.`;
      const hint = 'Approval is off · Ctrl+R rejects · Esc cancels the turn';
      const bordered = maxH >= 3 && maxW >= 8;
      const bw = bordered ? maxW - 4 : maxW;
      const bh = bordered ? maxH - 2 : maxH;
      const smallRows = [...wrapPlain(msg, bw).map((l) => [sp(l, 't-err-bold')]), ...wrapPlain(hint, bw).map((l) => [sp(l, 't-muted')])].slice(0, Math.max(0, bh));
      if (!bordered) return placeCenter(smallRows.map((r) => clampLine(r, maxW)), maxW, maxH);
      return placeCenter(renderBox(smallRows, bw, borderKind, borderCls, 1, 0, '', plain), maxW, maxH);
    }
    modal.tooSmall = false;

    const bodyH = maxH - 2 - sec.top.length - sec.bottom.length - 1;
    const maxScroll = Math.max(0, sec.body.length - bodyH);
    if (modal.scrollToEnd) modal.scroll = maxScroll;
    modal.scroll = Math.min(Math.max(0, modal.scroll || 0), maxScroll);
    modal.lastBodyH = bodyH;
    modal.maxScroll = maxScroll;
    const vis = sec.body.slice(modal.scroll, modal.scroll + bodyH);
    markSeen(modal, `${innerW}/${!!modal.effectsExpanded}/${!!modal.taintExpanded}/${sec.body.length}`, sec.body.length, modal.scroll, vis.length, isTier2);
    sec = approvalSections(modal, innerW, plain);

    const h = plain ? '-' : '─';
    let divider;
    if (sec.body.length <= vis.length) {
      divider = [sp(h.repeat(innerW), 't-border')];
    } else {
      const pos = ` lines ${modal.scroll + 1}-${modal.scroll + vis.length}/${sec.body.length} · ↑↓ / Ctrl+U·D `;
      const rem = Math.max(2, innerW - strWidth(pos));
      const leftDash = Math.floor(rem / 2);
      divider = [sp(h.repeat(leftDash), 't-border'), sp(pos, 't-muted'), sp(h.repeat(rem - leftDash), 't-border')];
    }
    const allRows = [...sec.top, divider, ...vis, ...sec.bottom].map((r) => cardRow(r, innerW));
    const box = renderBox(allRows, innerW + 2, borderKind, borderCls, 0, 0, '', plain);
    return placeCenter(box.map((r) => clampLine(r, maxW)), maxW, maxH, !plain);
  }

  function renderConfirmModal(modal, maxW, maxH, plain) {
    const cw = Math.max(16, Math.min(maxW - 8, 68));
    let rows = [[sp(clipDisplay(modal.title, cw), 't-bold')], []];
    for (const raw of modal.lines || []) {
      const m = /^(\S+ {2,})(.+)$/.exec(raw || '');
      if (!raw) rows.push([]);
      else if (m) rows.push(...kvRows('', m[1].trimEnd(), strWidth(m[1]), m[2], 't-body', cw));
      else if (/^ +/.test(raw)) {
        const ind = raw.match(/^ +/)[0];
        wrapPlain(raw.trimStart(), cw - ind.length).forEach((l) => rows.push([sp(ind), sp(l, 't-body')]));
      } else wrapPlain(raw, cw).forEach((l) => rows.push([sp(l, 't-body')]));
    }
    const label = modal.confirmLabel || 'Confirm';
    let prompt = [
      [],
      [btn(label, 'modal-confirm-yes', plain, modal.danger), sp('   '), sp('Cancel', 't-accent-plain', 'modal-cancel')],
      [sp('y', 't-key'), sp(' or ', 't-muted'), sp('Enter', 't-key'), sp(' confirms · ', 't-muted'), sp('n', 't-key'), sp(' or ', 't-muted'), sp('Esc', 't-key'), sp(' cancels', 't-muted')],
    ];
    modal.clipped = false;
    const avail = maxH - 4;
    if (rows.length + prompt.length > avail) {
      modal.clipped = true;
      const keep = Math.max(0, avail - 3);
      const kept = Math.min(keep, rows.length);
      const hidden = rows.length - kept;
      rows = rows.slice(0, kept);
      rows.push(...wrapRows('', 't-warn-bold', `${plain ? 'warning: ' : '▲ '}${hidden} more ${hidden === 1 ? 'line' : 'lines'}. Enlarge the terminal to confirm.`, cw).slice(0, 1));
      prompt = [[sp('n', 't-key', 'modal-cancel'), sp(' or ', 't-muted', 'modal-cancel'), sp('Esc', 't-key', 'modal-cancel'), sp(' cancels', 't-muted', 'modal-cancel')]];
    }
    rows.push(...prompt);
    const fit = Math.max(1, maxH - 4);
    if (rows.length > fit) rows = rows.slice(rows.length - fit);
    const box = renderBox(rows.map((r) => clipSpans(r, cw)), cw, 'rounded', 't-accent-border', 2, 1, 't-bg-surface', plain);
    return placeCenter(box.map((r) => clampLine(r, maxW)), maxW, maxH, !plain);
  }

  // ---------- Master Frame Renderer ----------

  function renderFrame(state, cols, rowsCount, plain) {
    const statusLine = renderStatusBar(state, cols, plain);
    const tabBar = renderTabBar(state, cols, plain);
    const hairline = railRule(cols, tabBar.activeStart, tabBar.activeLen, plain, 0);
    const bodyH = Math.max(1, rowsCount - 4);

    let bodyLines;
    const top = state.modals.length > 0 ? state.modals[state.modals.length - 1] : null;
    if (top && top.type === 'approval') bodyLines = renderApprovalModal(top, state, cols, bodyH, plain, rowsCount - bodyH);
    else if (top && top.type === 'confirm') bodyLines = renderConfirmModal(top, cols, bodyH, plain);
    else if (state.inline && state.inline.type === 'help') bodyLines = renderHelpView(state.inline, cols, bodyH, plain);
    else if (state.inline && state.inline.type === 'inspect') bodyLines = renderInspectView(state.inline, cols, bodyH, plain);
    else if (state.activeView === 'chat') bodyLines = renderChatView(state, cols, bodyH, plain);
    else if (state.activeView === 'approvals') bodyLines = renderApprovalsView(state, cols, bodyH, plain);
    else if (state.activeView === 'jobs') bodyLines = renderJobsView(state, cols, bodyH, plain);
    else if (state.activeView === 'config') bodyLines = renderConfigView(state, cols, bodyH, plain);
    else bodyLines = [];
    const footerLine = renderFooter(state, cols, plain);

    return [clampLine(statusLine, cols), clampLine(tabBar.line, cols), hairline, ...fitHeight(bodyLines, bodyH).map((r) => clampLine(r, cols)), clampLine(footerLine, cols)];
  }

  function escapeHTML(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function frameToHTML(frameLines) {
    let html = '';
    for (let i = 0; i < frameLines.length; i++) {
      const ln = frameLines[i];
      html += '<div class="term-line">';
      if (!ln || ln.length === 0) {
        html += ' ';
      } else {
        for (let j = 0; j < ln.length; j++) {
          const seg = ln[j];
          if (!seg.text) continue;
          const actAttr = seg.act ? ` data-act="${escapeHTML(seg.act)}"` : '';
          if (seg.cls || seg.act) html += `<span class="${escapeHTML(seg.cls)}"${actAttr}>${escapeHTML(seg.text)}</span>`;
          else html += escapeHTML(seg.text);
        }
      }
      html += '</div>';
    }
    return html;
  }

  function frameToText(frameLines) {
    return frameLines.map((ln) => (ln || []).map((s) => s.text).join('')).join('\n');
  }

  return {
    renderFrame,
    frameToHTML,
    frameToText,
    lineWidth,
    wrapPlain,
    approvalExpired,
    approvalMeta,
    connFocusables,
    connFiltered,
    connKeyEnterLabel,
    connNormFocus,
    slashMatches,
    paletteOpen,
  };
})();
